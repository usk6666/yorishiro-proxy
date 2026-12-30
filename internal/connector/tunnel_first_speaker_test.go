package connector

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// TestRaceFirstSpeaker drives raceFirstSpeaker over two net.Pipe pairs.
// The far end of each pipe acts as the client / upstream peer.
func TestRaceFirstSpeaker(t *testing.T) {
	tests := []struct {
		name string
		// act runs against the far ends once the race has started.
		act      func(client, upstream net.Conn)
		deadline time.Duration
		want     firstSpeaker
		// wantBuffered is what each PeekConn holds after the race.
		wantClient, wantUpstream string
	}{
		{
			name:         "upstream first",
			act:          func(_, u net.Conn) { _, _ = u.Write([]byte("220 hi")) },
			deadline:     5 * time.Second,
			want:         speakerUpstream,
			wantUpstream: "220 hi",
		},
		{
			name:       "client first",
			act:        func(c, _ net.Conn) { _, _ = c.Write([]byte("GET")) },
			deadline:   5 * time.Second,
			want:       speakerClient,
			wantClient: "GET",
		},
		{
			name:     "both silent",
			act:      func(_, _ net.Conn) {},
			deadline: 200 * time.Millisecond,
			want:     speakerNone,
		},
		{
			name:     "client gone",
			act:      func(c, _ net.Conn) { _ = c.Close() },
			deadline: 5 * time.Second,
			want:     speakerClientGone,
		},
		{
			name: "upstream EOF then client",
			act: func(c, u net.Conn) {
				_ = u.Close()
				time.Sleep(100 * time.Millisecond)
				_, _ = c.Write([]byte("x"))
			},
			deadline:   5 * time.Second,
			want:       speakerClient,
			wantClient: "x",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ignore := goleak.IgnoreCurrent()
			defer goleak.VerifyNone(t, ignore)

			cFar, cNear := net.Pipe()
			uFar, uNear := net.Pipe()
			defer cFar.Close()
			defer cNear.Close()
			defer uFar.Close()
			defer uNear.Close()
			client, upstream := NewPeekConn(cNear), NewPeekConn(uNear)

			actDone := make(chan struct{})
			go func() {
				defer close(actDone)
				time.Sleep(50 * time.Millisecond)
				tc.act(cFar, uFar)
			}()
			start := time.Now()
			got := raceFirstSpeaker(context.Background(), client, upstream, time.Now().Add(tc.deadline))
			if got != tc.want {
				t.Errorf("raceFirstSpeaker = %v, want %v", got, tc.want)
			}
			if tc.want != speakerNone && time.Since(start) > 2*time.Second {
				t.Errorf("race took %v, want it to end as soon as a side decided", time.Since(start))
			}
			<-actDone
			if tc.wantClient != "" {
				if b, _ := client.Peek(client.Buffered()); string(b) != tc.wantClient {
					t.Errorf("client buffered %q, want %q", b, tc.wantClient)
				}
			}
			if tc.wantUpstream != "" {
				if b, _ := upstream.Peek(upstream.Buffered()); string(b) != tc.wantUpstream {
					t.Errorf("upstream buffered %q, want %q", b, tc.wantUpstream)
				}
			}
		})
	}
}

// TestRaceFirstSpeaker_DeadlinesCleared: after the race the conns read
// normally — no deadline left armed, no timeout stuck in the buffer.
func TestRaceFirstSpeaker_DeadlinesCleared(t *testing.T) {
	cFar, cNear := net.Pipe()
	uFar, uNear := net.Pipe()
	defer cFar.Close()
	defer cNear.Close()
	defer uFar.Close()
	defer uNear.Close()
	client, upstream := NewPeekConn(cNear), NewPeekConn(uNear)

	if got := raceFirstSpeaker(context.Background(), client, upstream, time.Now().Add(50*time.Millisecond)); got != speakerNone {
		t.Fatalf("raceFirstSpeaker = %v, want none", got)
	}
	for _, far := range []net.Conn{cFar, uFar} {
		go func() {
			time.Sleep(200 * time.Millisecond)
			_, _ = far.Write([]byte("late"))
		}()
	}
	for name, pc := range map[string]*PeekConn{"client": client, "upstream": upstream} {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(pc, buf); err != nil || string(buf) != "late" {
			t.Errorf("%s read after race = %q, %v; want \"late\", nil", name, buf, err)
		}
	}
}

// TestRaceFirstSpeaker_CtxCancelNoDeadline: with no deadline a cancelled
// ctx ends the race.
func TestRaceFirstSpeaker_CtxCancelNoDeadline(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	cFar, cNear := net.Pipe()
	uFar, uNear := net.Pipe()
	defer cFar.Close()
	defer cNear.Close()
	defer uFar.Close()
	defer uNear.Close()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if got := raceFirstSpeaker(ctx, NewPeekConn(cNear), NewPeekConn(uNear), time.Time{}); got != speakerNone {
		t.Errorf("raceFirstSpeaker = %v, want none", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("race took %v after cancel, want prompt return", d)
	}
}

// TestClassifyTunnelNoALPNClientBytes: any request-line-shaped prefix is
// HTTP/1.x on the CONNECT / SOCKS5 no-ALPN TLS route; a TLS record, the
// h2c preface and non-token bytes are not; a token prefix waits for more
// bytes, but only up to tunnelMethodTokenMax.
func TestClassifyTunnelNoALPNClientBytes(t *testing.T) {
	long := strings.Repeat("A", tunnelMethodTokenMax)
	tests := []struct {
		in        string
		wantRoute TransparentRoute
		decided   bool
	}{
		{"GET / HTTP/1.1\r\n", TransparentRouteHTTP, true},
		{"PROPFIND /dav/ HTTP/1.1\r\n", TransparentRouteHTTP, true},
		{"get / HTTP/1.1\r\n", TransparentRouteHTTP, true},
		{"M-SEARCH * HTTP/1.1\r\n", TransparentRouteHTTP, true},
		{long + " ", TransparentRouteHTTP, true},
		{"PROPF", "", false},
		{"G", "", false},
		{long, "", false},
		{long + "A", TransparentRouteOpaque, true},
		{" GET /", TransparentRouteOpaque, true},
		{"\x00\x01bin", TransparentRouteOpaque, true},
		{"GE\r\n", TransparentRouteOpaque, true},
		{"\x16\x03\x01", TransparentRouteTLS, true},
		{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", TransparentRouteH2C, true},
		{"PRI * HTTP", "", false},
		{"PRI /x HTTP/1.1\r\n", TransparentRouteHTTP, true},
	}
	for _, tt := range tests {
		route, decided := classifyTunnelNoALPNClientBytes([]byte(tt.in))
		if route != tt.wantRoute || decided != tt.decided {
			t.Errorf("classify(%q) = (%q, %v), want (%q, %v)", tt.in, route, decided, tt.wantRoute, tt.decided)
		}
	}
}
