//go:build e2e && !e2e_smoke

// An HTTP/2 upstream that closes every connection right after accept (the
// first connection and the stale redial alike) must not pin the client's
// stream or its connection slot: the client gets RST_STREAM or a 502 in
// bounded time, every Stream ends (none is left active), and the listener's
// active-connection count returns to zero.
package proxybuild_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// acceptCloseOrigin accepts connections and closes each one right after it
// read the 24-byte client preface (after the TLS handshake when tlsCfg is
// set). linger0 makes every close an RST.
type acceptCloseOrigin struct {
	ln      net.Listener
	accepts atomic.Int64
	wg      sync.WaitGroup
}

func startAcceptCloseOrigin(t *testing.T, tlsCfg *tls.Config, linger0 bool) *acceptCloseOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &acceptCloseOrigin{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			o.accepts.Add(1)
			o.wg.Add(1)
			go func() {
				defer o.wg.Done()
				tcp := c.(*net.TCPConn)
				var conn net.Conn = c
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if tlsCfg != nil {
					tc := tls.Server(c, tlsCfg)
					if err := tc.Handshake(); err != nil {
						_ = c.Close()
						return
					}
					conn = tc
				}
				buf := make([]byte, len(http2.ClientPreface))
				_, _ = io.ReadFull(conn, buf)
				if linger0 {
					_ = tcp.SetLinger(0)
				}
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		o.wg.Wait()
	})
	return o
}

// tunnelPeer is a client frame peer inside a CONNECT tunnel, with the raw
// TCP connection to the proxy so a test can reset it.
type tunnelPeer struct {
	*h2Peer
	raw *net.TCPConn
}

// dialTunnelPeer opens a CONNECT tunnel to target and speaks HTTP/2 inside
// it: TLS with ALPN h2 when useTLS, cleartext prior-knowledge h2c
// otherwise. It returns an error instead of failing so it can run on any
// goroutine.
func dialTunnelPeer(proxyAddr, target string, useTLS bool) (*tunnelPeer, error) {
	raw, err := connectTunnelDialerForPoolTest(proxyAddr, target)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = raw
	if useTLS {
		tc := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // test
			ServerName:         "localhost",
			NextProtos:         []string{"h2"},
		})
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		conn = tc
	}
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		_ = raw.Close()
		return nil, err
	}
	p := newH2Peer(conn)
	if err := p.fr.WriteSettings(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	go p.readLoop()
	return &tunnelPeer{h2Peer: p, raw: raw.(*net.TCPConn)}, nil
}

// waitStreamAnswer waits for a RST_STREAM or a response HEADERS on stream
// id and describes what arrived ("" on timeout).
func waitStreamAnswer(p *h2Peer, id uint32, timeout time.Duration) string {
	deadline := time.After(timeout)
	for {
		select {
		case ev := <-p.stream(id):
			switch ev.kind {
			case "rst":
				return ev.String()
			case "headers":
				if s := ev.field(":status"); s != "" {
					return "status " + s
				}
			}
		case <-deadline:
			return ""
		}
	}
}

// waitActiveConnsZero polls until the listener holds no connection.
func waitActiveConnsZero(active func() int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		n := active()
		if n == 0 || time.Now().After(deadline) {
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestH2UpstreamAcceptClose_StreamsEndAndSlotsReturn(t *testing.T) {
	const (
		rounds  = 5
		clients = 8
	)
	tests := []struct {
		name    string
		useTLS  bool
		linger0 bool
		// clientReset makes each client reset its TCP connection right
		// after sending its request instead of waiting for the answer.
		clientReset bool
	}{
		{name: "h2_tls_fin", useTLS: true},
		{name: "h2_tls_rst", useTLS: true, linger0: true},
		{name: "h2c_fin"},
		{name: "h2c_rst", linger0: true},
		{name: "h2_tls_client_reset", useTLS: true, clientReset: true},
		{name: "h2c_client_reset", clientReset: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var originTLS *tls.Config
			if tc.useTLS {
				originTLS = refusingOriginTLSConfig(t)
			}
			origin := startAcceptCloseOrigin(t, originTLS, tc.linger0)
			target := origin.ln.Addr().String()
			_, port, _ := net.SplitHostPort(target)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store := &flowStoreForH2Pool{}
			stack, stopped := startH2StreamProxyStack(t, ctx, store, h2StreamProxyOpts{})
			proxyAddr := stack.Listener.Addr()

			scheme := "http"
			if tc.useTLS {
				scheme = "https"
			}
			fields := []hpack.HeaderField{
				{Name: ":method", Value: "GET"},
				{Name: ":scheme", Value: scheme},
				{Name: ":authority", Value: "localhost:" + port},
				{Name: ":path", Value: "/"},
			}

			requests := 0
			for round := 0; round < rounds; round++ {
				peers := make([]*tunnelPeer, clients)
				for i := range peers {
					p, err := dialTunnelPeer(proxyAddr, target, tc.useTLS)
					if err != nil {
						t.Fatalf("round %d client %d: dial through proxy: %v", round, i, err)
					}
					peers[i] = p
				}

				answers := make([]string, clients)
				var wg sync.WaitGroup
				for i, p := range peers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if err := p.writeHeaders(1, true, fields...); err != nil {
							answers[i] = "write: " + err.Error()
							return
						}
						if tc.clientReset {
							_ = p.raw.SetLinger(0)
							_ = p.raw.Close()
							return
						}
						answers[i] = waitStreamAnswer(p.h2Peer, 1, 5*time.Second)
					}()
				}
				wg.Wait()
				requests += clients
				for _, p := range peers {
					_ = p.raw.Close()
				}
				if !tc.clientReset {
					for i, a := range answers {
						if a == "" {
							t.Errorf("round %d client %d: no RST_STREAM or response within 5s", round, i)
						}
					}
				}
				if n := waitActiveConnsZero(stack.Listener.ActiveConnections, 5*time.Second); n != 0 {
					t.Fatalf("round %d: ActiveConnections = %d 5s after every client closed, want 0", round, n)
				}
			}

			if got := origin.accepts.Load(); got < 2 {
				t.Errorf("origin accepted %d connections, want at least 2 (first dial and redial)", got)
			}

			// Every recorded Stream ends; none is left active. Which
			// terminal state a Stream gets depends on whether its HEADERS
			// reached the upstream before the connection closed; a request
			// whose HEADERS could not be written is state=error (the
			// first-HEADERS Send returns ErrWriterClosed).
			deadline := time.Now().Add(5 * time.Second)
			for {
				var active, total int
				var states []string
				for _, st := range store.Streams() {
					total++
					switch st.State {
					case "complete", "error":
					case "active":
						active++
					default:
						t.Fatalf("stream %s state = %q, want complete or error", st.ID, st.State)
					}
					states = append(states, st.State)
				}
				want := requests
				if tc.clientReset {
					// A request the client reset before the proxy read it
					// records no Stream.
					want = 0
				}
				if active == 0 && total >= want {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("streams 5s after the last round: total=%d active=%d, want 0 active and at least %d; states=%v",
						total, active, want, states)
				}
				time.Sleep(20 * time.Millisecond)
			}

			cancel()
			select {
			case <-stopped:
			case <-time.After(10 * time.Second):
				t.Fatal("listener did not stop within 10s after ctx cancel")
			}
		})
	}
}
