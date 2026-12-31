package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// HandlerFunc is the callback signature for per-protocol connection handling.
// The handler receives a PeekConn with the peeked bytes still available and
// context enriched with ConnID, ClientAddr, ListenerName, and Logger.
// The handler owns the connection lifetime: it must close pc when done.
type HandlerFunc func(ctx context.Context, pc *PeekConn) error

// Capacity-rejection deadlines bound the lifetime of a reject goroutine so
// a stalled or slowloris-style client cannot indefinitely tie up the
// rejection path. Worst-case lifetime is defaultRejectPeekTimeout +
// rejectWriteDeadline (~6s).
const (
	// defaultRejectPeekTimeout bounds the read used to discriminate the protocol
	// kind of an over-cap connection. Intentionally shorter than the regular
	// PeekTimeout: a rejected client must not be allowed to slowloris the
	// rejection path.
	// FullListener.rejectPeekTimeout carries the per-instance value.
	defaultRejectPeekTimeout = 1 * time.Second

	// rejectWriteDeadline bounds the 503 response write. Mirrors the
	// best-effort 5s used by writeForwardErrorResponse.
	rejectWriteDeadline = 5 * time.Second
)

// capacityRejection503Response is the HTTP/1.1 503 response written to
// HTTP/1.x and HTTP CONNECT clients that arrive while max_connections is
// already saturated. Retry-After: 5 is a literal per the v1 contract
// (configurability deferred). Connection: close because the proxy is
// closing the socket immediately after the write. Content-Length: 0 so
// no body bytes are read from client input — eliminating any chance of
// allocation from attacker-controlled data.
const capacityRejection503Response = "HTTP/1.1 503 Service Unavailable\r\n" +
	"Server: yorishiro-proxy\r\n" +
	"Content-Length: 0\r\n" +
	"Retry-After: 5\r\n" +
	"Connection: close\r\n" +
	"\r\n"

// FullListenerConfig holds parameters for constructing a FullListener.
type FullListenerConfig struct {
	// Name is used for logging and context propagation. Defaults to "default".
	Name string

	// Addr is the TCP listen address, e.g. "127.0.0.1:8080". Required.
	Addr string

	// Logger for all listener logging. When nil, slog.Default() is used.
	Logger *slog.Logger

	// PeekTimeout bounds the duration of protocol detection. Zero means
	// DefaultPeekTimeout.
	PeekTimeout time.Duration

	// MaxConnections limits concurrent in-flight connections. Zero means
	// DefaultMaxConnections. Negative values disable the limit.
	MaxConnections int

	// Handler callbacks per ProtocolKind. Each handler receives a PeekConn
	// with detection bytes still buffered and an enriched context.
	// Nil handlers cause the connection to be closed with a debug log.
	OnCONNECT HandlerFunc
	OnSOCKS5  HandlerFunc
	OnHTTP1   HandlerFunc
	OnHTTP2   HandlerFunc
	OnTCP     HandlerFunc

	// OnReject, when non-nil, is called once per connection refused
	// because MaxConnections was saturated (USK-1142). It runs on the
	// reject goroutine and must be O(1), non-blocking, and I/O-free.
	OnReject func(RejectInfo)

	// OriginalDst, when non-nil together with OnTransparent, makes the
	// listener a transparent (REDIRECT) listener (USK-1316): protocol
	// detection and the PeekTimeout deadline are skipped; each accepted
	// connection's original destination is resolved through it before a
	// byte is read, and a connection without a usable one — the resolver
	// failed, or it names an unspecified address, port 0 or the
	// connection's own local address — is closed with a Warn log and
	// OnTransparent is not called. The admitted destination reaches
	// OnTransparent via OriginalDstFromContext.
	OriginalDst OriginalDstResolver

	// OnTransparent handles every admitted connection of a transparent
	// listener (see OriginalDst).
	OnTransparent HandlerFunc
}

// FullListener accepts TCP connections, performs two-stage protocol detection,
// and dispatches to per-protocol handler callbacks. It is the connector
// package's sole listener implementation: production features include
// max_connections enforcement, peek timeout (Slowloris protection), and
// graceful shutdown.
type FullListener struct {
	name   string
	addr   string
	logger *slog.Logger

	peekTimeoutNs  atomic.Int64 // nanoseconds
	maxConnections int
	activeConns    atomic.Int64

	onCONNECT HandlerFunc
	onSOCKS5  HandlerFunc
	onHTTP1   HandlerFunc
	onHTTP2   HandlerFunc
	onTCP     HandlerFunc

	// onReject receives one RejectInfo per capacity rejection (USK-1142).
	// nil keeps the log-only behaviour.
	onReject func(RejectInfo)

	// originalDst / onTransparent are the transparent-mode resolver and
	// handler (USK-1316); both nil on an explicit-proxy listener.
	originalDst   OriginalDstResolver
	onTransparent HandlerFunc

	// now is the clock used for rejection timestamps and the Warn
	// rate limiter. Overridable in tests (before Start).
	now func() time.Time

	// rejectPeekTimeout bounds the protocol-detection read on the
	// capacity-rejection path. Initialised to defaultRejectPeekTimeout;
	// overridable in tests (before Start).
	rejectPeekTimeout time.Duration

	// rejectWarn rate-limits the capacity-rejection Warn log. Its clock
	// reads fl.now on every call so a test clock is honoured.
	rejectWarn *RejectWarnLimiter

	// origDstWarn rate-limits the transparent "no usable original
	// destination" Warn log the same way (direct clients, health checks
	// and scans must not flood it).
	origDstWarn *RejectWarnLimiter

	mu       sync.Mutex
	listener net.Listener
	ready    chan struct{}
	wg       sync.WaitGroup

	// semMu guards maxConnections so that SetMaxConnections can safely update
	// the limit while the accept loop holds an RLock across check-then-increment.
	semMu sync.RWMutex
}

// NewFullListener builds a FullListener from the given configuration.
// It does not start accepting; call Start for that.
func NewFullListener(cfg FullListenerConfig) *FullListener {
	name := cfg.Name
	if name == "" {
		name = "default"
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	peekTimeout := cfg.PeekTimeout
	if peekTimeout == 0 {
		peekTimeout = DefaultPeekTimeout
	}
	maxConns := cfg.MaxConnections
	if maxConns == 0 {
		maxConns = DefaultMaxConnections
	}

	fl := &FullListener{
		name:           name,
		addr:           cfg.Addr,
		logger:         logger,
		maxConnections: maxConns,
		onCONNECT:      cfg.OnCONNECT,
		onSOCKS5:       cfg.OnSOCKS5,
		onHTTP1:        cfg.OnHTTP1,
		onHTTP2:        cfg.OnHTTP2,
		onTCP:          cfg.OnTCP,
		onReject:       cfg.OnReject,
		originalDst:    cfg.OriginalDst,
		onTransparent:  cfg.OnTransparent,
		now:            time.Now,

		rejectPeekTimeout: defaultRejectPeekTimeout,
		ready:             make(chan struct{}),
	}
	fl.rejectWarn = NewRejectWarnLimiter(func() time.Time { return fl.now() })
	fl.origDstWarn = NewRejectWarnLimiter(func() time.Time { return fl.now() })
	fl.peekTimeoutNs.Store(int64(peekTimeout))
	return fl
}

// Start begins accepting connections. It blocks until ctx is cancelled or
// the underlying listener fails to accept. Returns nil on graceful shutdown.
func (fl *FullListener) Start(ctx context.Context) error {
	ln, err := ListenTCP(fl.addr)
	if err != nil {
		return fmt.Errorf("connector: listen on %s: %w", fl.addr, err)
	}

	fl.mu.Lock()
	fl.listener = ln
	fl.mu.Unlock()
	close(fl.ready)

	defer ln.Close()

	fl.logger.Info("connector: full listener started",
		"name", fl.name,
		"addr", ln.Addr().String(),
	)

	// Every connection carries the bound address (not the configured
	// string, whose port may be 0) for the own-listener guard (USK-1540).
	connCtx := ContextWithListenerAddr(ctx, ln.Addr())

	// Close the listener when ctx is cancelled so Accept returns immediately.
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				fl.wg.Wait()
				return nil
			default:
				fl.wg.Wait()
				return fmt.Errorf("connector: accept: %w", err)
			}
		}

		// Capacity check — hold the RLock across the increment so that a
		// concurrent SetMaxConnections cannot lower the ceiling between
		// reading the limit and committing the increment.
		fl.semMu.RLock()
		maxConns := fl.maxConnections
		rejected := false
		if maxConns > 0 {
			if current := fl.activeConns.Add(1); current > int64(maxConns) {
				fl.activeConns.Add(-1)
				rejected = true
			}
		}
		fl.semMu.RUnlock()

		if rejected {
			// Hand the over-cap conn to a reject goroutine. It performs a
			// short peek to decide whether to write a 503 (HTTP/1.x or
			// CONNECT) before closing. The reject goroutine is tracked by
			// fl.wg so graceful shutdown drains it, but it is intentionally
			// NOT charged to activeConns — over-cap conns must not occupy
			// the very budget that already saturated.
			rejectMax := maxConns
			rejectConn := conn
			fl.wg.Go(func() {
				fl.handleRejection(rejectConn, rejectMax)
			})
			continue
		}

		if fl.logger.Enabled(ctx, slog.LevelDebug) {
			fl.logger.Debug("connection accepted",
				"remote_addr", conn.RemoteAddr().String(),
				"active_connections", fl.activeConns.Load(),
				"max_connections", maxConns,
			)
		}

		fl.wg.Go(func() {
			if maxConns > 0 {
				defer fl.activeConns.Add(-1)
			}
			fl.handleConn(connCtx, conn)
		})
	}
}

// handleConn runs protocol detection and dispatch for a single accepted
// connection. It is responsible for per-connection observability: connection
// ID, logger enrichment, plugin lifecycle hooks, and the peek deadline.
func (fl *FullListener) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	pc := NewPeekConn(conn)
	remoteAddr := conn.RemoteAddr().String()
	connStart := time.Now()

	connID := GenerateConnID()
	connLogger := fl.logger.With("conn_id", connID, "remote_addr", remoteAddr)

	ctx = ContextWithConnID(ctx, connID)
	ctx = ContextWithClientAddr(ctx, remoteAddr)
	ctx = ContextWithListenerName(ctx, fl.name)
	ctx = ContextWithLogger(ctx, connLogger)

	if fl.transparent() {
		fl.handleTransparentConn(ctx, conn, pc, connLogger, connStart)
		return
	}

	// Bound protocol detection by the peek deadline (Slowloris protection).
	peekTimeout := time.Duration(fl.peekTimeoutNs.Load())
	if peekTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(peekTimeout))
	}

	kind, peek, ok := fl.detectProtocol(pc, connLogger)

	// Reset the deadline before handing off to the handler. The handler
	// has its own timeouts scoped to individual exchanges.
	_ = conn.SetReadDeadline(time.Time{})

	if !ok {
		connLogger.Debug("protocol detection failed",
			"peek_bytes", fmt.Sprintf("%x", peek))
		return
	}

	connLogger.Debug("protocol detected",
		"protocol", kind.String(),
		"peek_len", len(peek))

	handler := fl.handlerFor(kind)
	if handler == nil {
		connLogger.Debug("no handler for detected protocol",
			"protocol", kind.String())
		return
	}

	if err := handler(ctx, pc); err != nil {
		if errors.Is(err, context.Canceled) {
			connLogger.Debug("connection cancelled",
				"protocol", kind.String())
			return
		}
		connLogger.Error("handler error",
			"protocol", kind.String(),
			"error", err)
		return
	}

	if connLogger.Enabled(ctx, slog.LevelDebug) {
		connLogger.Debug("connection closed",
			"protocol", kind.String(),
			"duration_ms", time.Since(connStart).Milliseconds(),
		)
	}
}

// transparent reports whether fl is a transparent listener (USK-1316).
func (fl *FullListener) transparent() bool {
	return fl.originalDst != nil && fl.onTransparent != nil
}

// handleTransparentConn is handleConn for a transparent listener
// (USK-1316): no protocol detection and no peek deadline (the transparent
// handler peeks with its own short deadline and treats silence as a
// server-first protocol). The original destination is resolved on the raw
// conn before a byte is read; an unusable one closes the connection with
// a Warn and the handler is not called.
func (fl *FullListener) handleTransparentConn(ctx context.Context, conn net.Conn, pc *PeekConn, connLogger *slog.Logger, connStart time.Time) {
	dst, err := resolveTransparentDst(fl.originalDst, conn)
	if err != nil {
		attrs := []any{"local_addr", netAddrString(conn.LocalAddr()), "reason", err.Error()}
		connLogger.Debug("transparent connection rejected: no usable original destination", attrs...)
		warn, suppressed := true, int64(0)
		if fl.origDstWarn != nil {
			warn, suppressed = fl.origDstWarn.observe()
		}
		if warn {
			connLogger.Warn("transparent connection rejected: no usable original destination",
				append(attrs, "suppressed", suppressed)...)
		}
		return
	}
	ctx = ContextWithOriginalDst(ctx, dst)
	if err := fl.onTransparent(ctx, pc); err != nil && !errors.Is(err, context.Canceled) {
		connLogger.Debug("transparent handler ended with error", "original_dst", dst.String(), "error", err)
	}
	if connLogger.Enabled(ctx, slog.LevelDebug) {
		connLogger.Debug("connection closed",
			"protocol", "transparent",
			"original_dst", dst.String(),
			"duration_ms", time.Since(connStart).Milliseconds(),
		)
	}
}

// handleRejection peeks the over-cap connection's first bytes to discriminate
// the protocol kind, writes an HTTP/1.1 503 Service Unavailable response if
// the client speaks HTTP/1.x or HTTP CONNECT, then closes the connection.
//
// Other kinds (HTTP/2 / SOCKS5 / TCP / Unknown / peek timeout / EOF) close
// without a structured response: there is no portable in-band rejection
// signal for raw TCP, and h2c 503 over HTTP/2 SETTINGS/HEADERS frames is a
// follow-up (out of scope per USK-906).
//
// USK-1379: on a transparent listener the original destination is
// resolved first and reported as RejectInfo.OriginalDst.
//
// USK-1142: for HTTP/1.x and CONNECT the request line is read (never the
// headers) under the same rejectPeekTimeout deadline, so the refused
// request-target can be reported verbatim to OnReject. The rejection is
// then handed to OnReject (O(1), non-blocking by contract) and logged —
// Debug per rejection, Warn rate-limited per listener.
//
// Bounded lifetime: fl.rejectPeekTimeout (default 1s) + rejectWriteDeadline (5s).
// Slowloris-safe — the peek deadline is short enough that even a sustained
// stall does not allow reject goroutines to accumulate faster than they
// drain. The reject goroutine is tracked by fl.wg so graceful shutdown
// drains it; the goroutine itself relies on conn read/write deadlines for
// cancellation rather than the accept-loop context.
func (fl *FullListener) handleRejection(conn net.Conn, maxConns int) {
	defer conn.Close()

	pc := NewPeekConn(conn)
	info := RejectInfo{
		Listener:       fl.name,
		RemoteAddr:     conn.RemoteAddr().String(),
		DetectedKind:   ProtocolUnknown,
		MaxConnections: maxConns,
		At:             fl.now(),
	}

	// USK-1379: on a transparent listener the refused connection's
	// original destination is the only record of where it was bound.
	// Resolve it before reading a byte, with the same validation as the
	// accepted path; an unusable one leaves OriginalDst empty and the
	// rejection is recorded as usual.
	if fl.transparent() {
		if dst, err := resolveTransparentDst(fl.originalDst, conn); err == nil {
			info.OriginalDst = dst.String()
		} else {
			fl.logger.Debug("capacity rejection: original destination not resolved",
				"remote_addr", info.RemoteAddr, "reason", err.Error())
		}
	}

	// Short peek deadline so a stalled client cannot tie up the rejection
	// path. It is absolute: detection and the request-line read share it.
	// Reset before the Write so the subsequent rejectWriteDeadline applies
	// cleanly (separated read/write deadlines).
	_ = conn.SetReadDeadline(time.Now().Add(fl.rejectPeekTimeout))

	kind, _, ok := fl.detectProtocol(pc, fl.logger)
	isHTTP := ok && (kind == ProtocolHTTP1 || kind == ProtocolHTTPConnect)
	if isHTTP {
		info.Method, info.Target, info.TargetTruncated = readRejectRequestLine(pc)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if isHTTP {
		_ = conn.SetWriteDeadline(time.Now().Add(rejectWriteDeadline))
		if _, err := conn.Write([]byte(capacityRejection503Response)); err == nil {
			info.WroteResponse = true
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}

	// Use the detected kind when peek succeeded; keep the unknown bucket
	// when the peek timed out or failed so the operator can distinguish a
	// well-formed-but-rejected client from a stalled one.
	if ok {
		info.DetectedKind = kind
	}

	if fl.onReject != nil {
		fl.onReject(info)
	}
	LogCapacityRejection(fl.logger, fl.rejectWarn, info)
}

// handlerFor returns the registered handler callback for the given protocol
// kind, or nil if no handler is registered.
func (fl *FullListener) handlerFor(kind ProtocolKind) HandlerFunc {
	switch kind {
	case ProtocolHTTPConnect:
		return fl.onCONNECT
	case ProtocolSOCKS5:
		return fl.onSOCKS5
	case ProtocolHTTP1:
		return fl.onHTTP1
	case ProtocolHTTP2:
		return fl.onHTTP2
	case ProtocolTCP:
		return fl.onTCP
	default:
		return nil
	}
}

// detectProtocol performs two-stage peek protocol detection.
//
// Stage 1 reads QuickPeekSize (1 byte) so short-greeting protocols (SOCKS5)
// can be matched without waiting for PeekSize bytes.
//
// Stage 2 refines the decision when more bytes are already buffered. SOCKS5
// (0x05) is definitive on one byte and is never refined.
func (fl *FullListener) detectProtocol(pc *PeekConn, logger *slog.Logger) (ProtocolKind, []byte, bool) {
	peek, err := pc.Peek(QuickPeekSize)
	if err != nil && len(peek) == 0 {
		logger.Debug("quick peek failed", "error", err)
		return ProtocolUnknown, nil, false
	}

	kind := DetectKind(peek)

	// SOCKS5 is definitive on one byte; never refine.
	if kind == ProtocolSOCKS5 {
		return kind, peek, true
	}

	// Stage 2: if more bytes are already buffered, re-run detection on the
	// larger buffer for disambiguation (e.g. HTTP/2 preface vs HTTP/1.x).
	buffered := pc.Buffered()
	if buffered > QuickPeekSize {
		n := buffered
		if n > PeekSize {
			n = PeekSize
		}
		if fullPeek, err := pc.Peek(n); err == nil && len(fullPeek) > 0 {
			kind = DetectKind(fullPeek)
			peek = fullPeek
		}
	}

	return kind, peek, kind != ProtocolUnknown
}

// Addr returns the listener's bound address, or empty string if Start has
// not progressed past net.Listen.
func (fl *FullListener) Addr() string {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.listener != nil {
		return fl.listener.Addr().String()
	}
	return ""
}

// Ready returns a channel that is closed when the listener is accepting.
// Intended for test synchronization.
func (fl *FullListener) Ready() <-chan struct{} {
	return fl.ready
}

// ActiveConnections returns the number of connections currently in flight.
func (fl *FullListener) ActiveConnections() int {
	return int(fl.activeConns.Load())
}

// MaxConnections returns the current concurrent-connection cap.
func (fl *FullListener) MaxConnections() int {
	fl.semMu.RLock()
	defer fl.semMu.RUnlock()
	return fl.maxConnections
}

// PeekTimeout returns the current protocol detection timeout.
func (fl *FullListener) PeekTimeout() time.Duration {
	return time.Duration(fl.peekTimeoutNs.Load())
}

// SetMaxConnections changes the concurrent-connection cap. n must be > 0.
// Takes effect on the next accepted connection; in-flight connections drain.
func (fl *FullListener) SetMaxConnections(n int) {
	if n <= 0 {
		return
	}
	fl.semMu.Lock()
	defer fl.semMu.Unlock()
	fl.maxConnections = n
}

// SetPeekTimeout changes the protocol detection timeout. d must be > 0.
func (fl *FullListener) SetPeekTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	fl.peekTimeoutNs.Store(int64(d))
}
