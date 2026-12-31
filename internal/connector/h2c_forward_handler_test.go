package connector

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/frame"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2/hpack"
)

// h2cForwardPeer is a raw-frame h2c client on one end of a net.Pipe whose
// other end is served by NewH2CForwardHandler.
type h2cForwardPeer struct {
	conn    net.Conn
	wr      *frame.Writer
	enc     *hpack.Encoder
	frames  chan *frame.Frame
	handler chan error
}

type h2cForwardSpy struct {
	mu       sync.Mutex
	targets  []string
	failures []UpstreamDialFailure
	gate     gateRefusalCapture
}

func (s *h2cForwardSpy) stackTargets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.targets...)
}

func (s *h2cForwardSpy) dialFailures() []UpstreamDialFailure {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]UpstreamDialFailure(nil), s.failures...)
}

func startH2CForwardPeer(t *testing.T, timeout time.Duration, opts ...func(*H2CForwardHandlerConfig)) (*h2cForwardPeer, *h2cForwardSpy) {
	t.Helper()
	return startH2CForwardPeerCtx(t, timeout, func(ctx context.Context) context.Context { return ctx }, opts...)
}

// startH2CForwardPeerCtx is startH2CForwardPeer with the handler's ctx
// passed through wrap.
func startH2CForwardPeerCtx(t *testing.T, timeout time.Duration, wrap func(context.Context) context.Context, opts ...func(*H2CForwardHandlerConfig)) (*h2cForwardPeer, *h2cForwardSpy) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	spy := &h2cForwardSpy{}
	cfg := H2CForwardHandlerConfig{
		BuildCfg: &BuildConfig{},
		OnHTTP2Stack: func(_ context.Context, stack *ConnectionStack, _ *http2.Layer, _, _ *envelope.TLSSnapshot, target string) {
			spy.mu.Lock()
			spy.targets = append(spy.targets, target)
			spy.mu.Unlock()
		},
		OnUpstreamDialFailure: func(_ context.Context, f UpstreamDialFailure) {
			spy.mu.Lock()
			spy.failures = append(spy.failures, f)
			spy.mu.Unlock()
		},
		OnGateRefusal:  spy.gate.fn,
		RequestTimeout: timeout,
	}
	for _, o := range opts {
		o(&cfg)
	}
	handler := NewH2CForwardHandler(cfg)
	p := &h2cForwardPeer{
		conn:    cliConn,
		wr:      frame.NewWriter(cliConn),
		enc:     hpack.NewEncoder(4096, true),
		frames:  make(chan *frame.Frame, 64),
		handler: make(chan error, 1),
	}
	ctx := wrap(ContextWithConnID(context.Background(), "h2c-fwd-test"))
	go func() { p.handler <- handler(ctx, NewPeekConn(srvConn)) }()
	go func() {
		defer close(p.frames)
		rd := frame.NewReader(cliConn)
		for {
			f, err := rd.ReadFrame()
			if err != nil {
				return
			}
			p.frames <- f
		}
	}()
	t.Cleanup(func() { _ = cliConn.Close() })

	if _, err := cliConn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	if err := p.wr.WriteSettings(nil); err != nil {
		t.Fatalf("write SETTINGS: %v", err)
	}
	return p, spy
}

func (p *h2cForwardPeer) writeHeaders(t *testing.T, streamID uint32, fields []hpack.HeaderField) {
	t.Helper()
	if err := p.wr.WriteHeaders(streamID, true, true, p.enc.Encode(fields)); err != nil {
		t.Fatalf("write HEADERS: %v", err)
	}
}

// waitHandler waits for the handler to return.
func (p *h2cForwardPeer) waitHandler(t *testing.T) {
	t.Helper()
	select {
	case <-p.handler:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return within 5s")
	}
}

// collect reads frames until the server closes the connection or 3s pass.
func (p *h2cForwardPeer) collect(t *testing.T) []*frame.Frame {
	t.Helper()
	var out []*frame.Frame
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f, ok := <-p.frames:
			if !ok {
				return out
			}
			out = append(out, f)
		case <-deadline:
			return out
		}
	}
}

func h2cAcceptCounter(t *testing.T) (addr string, accepted func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// TestH2CForwardHandler_UnpinnableFirstStream: a first stream with no
// usable target is reset with PROTOCOL_ERROR, the connection is closed
// with GOAWAY, and nothing is dialed.
func TestH2CForwardHandler_UnpinnableFirstStream(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	tests := []struct {
		name   string
		fields []hpack.HeaderField
	}{
		{
			name: "no authority and no host",
			fields: []hpack.HeaderField{
				{Name: ":method", Value: "GET"},
				{Name: ":scheme", Value: "http"},
				{Name: ":path", Value: "/"},
			},
		},
		{
			name: "userinfo in authority",
			fields: []hpack.HeaderField{
				{Name: ":method", Value: "GET"},
				{Name: ":scheme", Value: "http"},
				{Name: ":path", Value: "/"},
				{Name: ":authority", Value: "user@" + upstreamAddr},
			},
		},
		{
			name: "userinfo in host",
			fields: []hpack.HeaderField{
				{Name: ":method", Value: "GET"},
				{Name: ":scheme", Value: "http"},
				{Name: ":path", Value: "/"},
				{Name: "host", Value: "user:pw@" + upstreamAddr},
			},
		},
		{
			name: "invalid port",
			fields: []hpack.HeaderField{
				{Name: ":method", Value: "GET"},
				{Name: ":scheme", Value: "http"},
				{Name: ":path", Value: "/"},
				{Name: ":authority", Value: "127.0.0.1:99999"},
			},
		},
		{
			name: "classic CONNECT",
			fields: []hpack.HeaderField{
				{Name: ":method", Value: "CONNECT"},
				{Name: ":authority", Value: upstreamAddr},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, spy := startH2CForwardPeer(t, 0)
			p.writeHeaders(t, 1, tt.fields)
			frames := p.collect(t)
			p.waitHandler(t)

			rstAt, goAwayAt := -1, -1
			for i, f := range frames {
				switch f.Header.Type {
				case frame.TypeRSTStream:
					code, _ := f.RSTStreamErrorCode()
					if f.Header.StreamID == 1 && code == http2.ErrCodeProtocol && rstAt < 0 {
						rstAt = i
					}
				case frame.TypeGoAway:
					if goAwayAt < 0 {
						goAwayAt = i
					}
				case frame.TypeHeaders:
					t.Errorf("unexpected HEADERS on stream %d", f.Header.StreamID)
				}
			}
			if rstAt < 0 {
				t.Fatalf("no RST_STREAM(1, PROTOCOL_ERROR) among %d frames", len(frames))
			}
			if goAwayAt < 0 || goAwayAt < rstAt {
				t.Fatalf("GOAWAY at %d, RST_STREAM at %d: want GOAWAY after the reset", goAwayAt, rstAt)
			}
			if got := spy.stackTargets(); len(got) != 0 {
				t.Errorf("OnHTTP2Stack called with %v, want no call", got)
			}
			if got := spy.dialFailures(); len(got) != 0 {
				t.Errorf("OnUpstreamDialFailure called %d times, want 0", len(got))
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted(); n != 0 {
		t.Fatalf("upstream accepted %d connections, want 0 (no dial)", n)
	}
}

// TestH2CForwardHandler_FirstHeadersTimeout: no HEADERS within the request
// timeout closes the connection with GOAWAY and dials nothing.
func TestH2CForwardHandler_FirstHeadersTimeout(t *testing.T) {
	p, spy := startH2CForwardPeer(t, 100*time.Millisecond)
	frames := p.collect(t)
	p.waitHandler(t)
	sawGoAway := false
	for _, f := range frames {
		if f.Header.Type == frame.TypeGoAway {
			sawGoAway = true
		}
	}
	if !sawGoAway {
		t.Fatalf("no GOAWAY among %d frames after the first-HEADERS timeout", len(frames))
	}
	if got := spy.stackTargets(); len(got) != 0 {
		t.Errorf("OnHTTP2Stack called with %v, want no call", got)
	}
}

// TestH2CForwardHandler_PinsTargetFromHostHeader: without :authority the
// first host field is the target, and the stack is handed to OnHTTP2Stack
// with it.
func TestH2CForwardHandler_PinsTargetFromHostHeader(t *testing.T) {
	upstreamAddr, accepted := h2cAcceptCounter(t)
	p, spy := startH2CForwardPeer(t, 0)
	p.writeHeaders(t, 1, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: "/"},
		{Name: "host", Value: upstreamAddr},
		{Name: "host", Value: "second.example"},
	})
	p.waitHandler(t)
	if got := spy.stackTargets(); len(got) != 1 || got[0] != upstreamAddr {
		t.Fatalf("OnHTTP2Stack targets = %v, want [%s]", got, upstreamAddr)
	}
	if n := accepted(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
}

// TestH2CForwardHandler_DialFailure502: a failed upstream dial answers the
// first stream with :status 502 and reports the failure via h2c-forward.
func TestH2CForwardHandler_DialFailure502(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()

	p, spy := startH2CForwardPeer(t, 0)
	p.writeHeaders(t, 1, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: "/x"},
		{Name: ":authority", Value: dead},
	})
	frames := p.collect(t)
	p.waitHandler(t)

	dec := hpack.NewDecoder(4096)
	status := ""
	var body []byte
	for _, f := range frames {
		if f.Header.StreamID != 1 {
			continue
		}
		switch f.Header.Type {
		case frame.TypeHeaders:
			frag, _ := f.HeaderBlockFragment()
			fields, derr := dec.Decode(frag)
			if derr != nil {
				t.Fatalf("decode response HEADERS: %v", derr)
			}
			for _, hf := range fields {
				if hf.Name == ":status" {
					status = hf.Value
				}
			}
		case frame.TypeData:
			d, _ := f.DataPayload()
			body = append(body, d...)
		}
	}
	if status != "502" {
		t.Fatalf(":status = %q, want 502", status)
	}
	if !strings.Contains(string(body), "upstream dial failed") {
		t.Errorf("body = %q, want it to name the dial failure", body)
	}
	failures := spy.dialFailures()
	if len(failures) != 1 {
		t.Fatalf("OnUpstreamDialFailure called %d times, want 1", len(failures))
	}
	f := failures[0]
	if f.Via != "h2c-forward" || f.Target != dead || f.Protocol != "http" || f.Scheme != "http" {
		t.Errorf("dial failure = %+v, want via h2c-forward, target %s, protocol/scheme http", f, dead)
	}
}
