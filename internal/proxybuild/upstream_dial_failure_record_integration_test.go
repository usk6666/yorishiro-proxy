//go:build e2e && !e2e_smoke

// USK-1482 exhaustive tier: a plain (non-TLS) upstream dial that fails on
// the plain-HTTP forward, CONNECT / SOCKS5 inner plaintext or tcp_forwards
// path leaves one State="error", FailureReason="upstream_dial_failed"
// Stream (no Flow rows, no ServerAddr), while the client still gets what
// it got before (502, or the connection closed). Transparent mode and the
// TLS MITM path keep their own single record. Driven through a real
// Manager + BuildLiveStack. Fixtures come from
// gate_ratelimit_record_integration_test.go (startGateRateLimitProxy,
// sendAndReadAll), scope_host_alias_integration_test.go (connectStatus,
// socks5Connect, portOf), tcp_forward_scope_integration_test.go
// (startScopeForward, readClosedNoBytes, h2Preface) and
// upstream_tls_error_integration_test.go (connectAndAttemptHandshake); the
// dead port is the listen-then-close pattern of
// TestProxybuild_ForwardRetarget_UnreachableTarget.
package proxybuild_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// dialFailureStreamReason is connector.UpstreamDialFailureReason.
const dialFailureStreamReason = "upstream_dial_failed"

// deadTCPAddr returns a loopback address nothing listens on. Call it after
// the proxy's listeners are bound: a port freed before they bind can be
// handed to one of them, and the proxy would then dial itself.
func deadTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// streamCapture is the slice of flowStoreCapture the dial-failure checks
// read; both fixtures share the type.
type streamCapture interface {
	Streams() []*flow.Stream
	Flows() []*flow.Flow
}

// waitDialFailureStreams polls until want upstream_dial_failed Streams
// exist or 5s pass, then lets 200ms settle so a second record would show.
func waitDialFailureStreams(store streamCapture, want int) []*flow.Stream {
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got []*flow.Stream
		for _, st := range store.Streams() {
			if st.FailureReason == dialFailureStreamReason {
				got = append(got, st)
			}
		}
		if len(got) >= want || time.Now().After(deadline) {
			time.Sleep(200 * time.Millisecond)
			got = got[:0]
			for _, st := range store.Streams() {
				if st.FailureReason == dialFailureStreamReason {
					got = append(got, st)
				}
			}
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// dialFailureWant is the expected shape of one dial-failure Stream.
type dialFailureWant struct {
	protocol, scheme, via, target string
	// errContains, when non-empty, must appear in tags.error (which must
	// be non-empty either way).
	errContains string
	// clientAddr, when non-empty, must equal ConnInfo.ClientAddr.
	clientAddr string
	// extraTags must match verbatim.
	extraTags map[string]string
}

// checkDialFailureStreams asserts the store holds exactly one Stream —
// the dial-failure one — and checks its shape.
func checkDialFailureStreams(t *testing.T, store streamCapture, w dialFailureWant) {
	t.Helper()
	streams := waitDialFailureStreams(store, 1)
	if len(streams) != 1 {
		t.Fatalf("%d %s Streams, want 1; streams=%v", len(streams), dialFailureStreamReason, store.Streams())
	}
	if all := store.Streams(); len(all) != 1 {
		t.Errorf("%d Streams in total, want exactly the dial-failure one: %v", len(all), all)
	}
	st := streams[0]
	if st.State != "error" || st.BlockedBy != "" {
		t.Errorf("Stream State=%q BlockedBy=%q, want error / empty", st.State, st.BlockedBy)
	}
	if st.Protocol != w.protocol || st.Scheme != w.scheme {
		t.Errorf("Stream Protocol=%q Scheme=%q, want %q / %q", st.Protocol, st.Scheme, w.protocol, w.scheme)
	}
	if st.ListenerName != proxybuild.DefaultListenerName {
		t.Errorf("Stream ListenerName = %q, want %q", st.ListenerName, proxybuild.DefaultListenerName)
	}
	if st.ConnID == "" {
		t.Error("Stream ConnID is empty")
	}
	if st.ConnInfo == nil || st.ConnInfo.ClientAddr == "" || st.ConnInfo.ServerAddr != "" {
		t.Errorf("Stream ConnInfo = %+v, want a ClientAddr and no ServerAddr", st.ConnInfo)
	} else if w.clientAddr != "" && st.ConnInfo.ClientAddr != w.clientAddr {
		t.Errorf("Stream ClientAddr = %q, want %q", st.ConnInfo.ClientAddr, w.clientAddr)
	}
	if st.Tags["via"] != w.via || st.Tags["target"] != w.target {
		t.Errorf("Tags via=%q target=%q, want %q / %q (tags %v)", st.Tags["via"], st.Tags["target"], w.via, w.target, st.Tags)
	}
	if e := st.Tags["error"]; e == "" || !strings.Contains(e, w.errContains) {
		t.Errorf("Tags[error] = %q, want non-empty and containing %q", e, w.errContains)
	}
	for k, v := range w.extraTags {
		if st.Tags[k] != v {
			t.Errorf("Tags[%s] = %q, want %q (tags %v)", k, st.Tags[k], v, st.Tags)
		}
	}
	for _, fl := range store.Flows() {
		if fl.StreamID == st.ID {
			t.Errorf("dial-failure Stream has a Flow row %+v, want none", fl)
		}
	}
}

// startDeadTargetForward starts a forward fixture whose target is a dead
// loopback port. The target must be known before the listeners bind, so a
// fixture that was handed the freed port for one of its own listeners is
// discarded and the pair re-drawn.
func startDeadTargetForward(t *testing.T, fc *config.ForwardConfig) (string, *scopeForwardFixture) {
	t.Helper()
	for range 5 {
		dead := deadTCPAddr(t)
		cfg := *fc
		cfg.Target = dead
		f := startScopeForward(t, &cfg)
		_, mainAddr := f.mgr.Status()
		if f.fwdAddr != dead && mainAddr != dead {
			return dead, f
		}
		_ = f.mgr.StopAll(context.Background())
	}
	t.Fatal("could not draw a dead target port distinct from the proxy's listeners")
	return "", nil
}

// readUntilClosed reads c until the proxy closes it and fails if it stays
// open past d.
func readUntilClosed(t *testing.T, c net.Conn, r io.Reader, d time.Duration) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	b, err := io.ReadAll(r)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection still open after %v (read %q)", d, b)
	}
	return b
}

// TestProxybuild_UpstreamDialFailureRecord_Forward is test-plan 1 and 2: a
// plain-HTTP forward whose upstream refuses the connection or does not
// resolve is answered 502 and leaves one upstream_dial_failed Stream.
func TestProxybuild_UpstreamDialFailureRecord_Forward(t *testing.T) {
	cases := []struct {
		name        string
		target      func(t *testing.T) string
		errContains string
	}{
		{name: "refused", target: deadTCPAddr, errContains: "refused"},
		{name: "unresolvable", target: func(*testing.T) string { return "nodial.invalid:80" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := startGateRateLimitProxy(t, nil, nil)
			target := tc.target(t)
			c, got := sendAndReadAll(t, p.proxyAddr, "GET http://"+target+"/usk1482 HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
			if !strings.HasPrefix(string(got), "HTTP/1.1 502 ") {
				t.Errorf("forward to a dead upstream answered %q, want a 502", got)
			}
			checkDialFailureStreams(t, p.store, dialFailureWant{
				protocol: "http", scheme: "http", via: "http1-forward", target: target,
				errContains: tc.errContains, clientAddr: c.LocalAddr().String(),
			})
		})
	}
}

// TestProxybuild_UpstreamDialFailureRecord_TunnelInner is test-plan 3: the
// plaintext inner protocol of a CONNECT or SOCKS5 tunnel whose upstream
// refuses the connection is closed after the tunnel was accepted and
// leaves one upstream_dial_failed Stream.
func TestProxybuild_UpstreamDialFailureRecord_TunnelInner(t *testing.T) {
	httpInner := "GET /usk1482 HTTP/1.1\r\nHost: dead\r\n\r\n"
	opaqueInner := "\x00\x01usk1482"
	t.Run("CONNECT/http1", func(t *testing.T) {
		p := startGateRateLimitProxy(t, nil, nil)
		dead := deadTCPAddr(t)
		c, br, line := connectStatus(t, p.proxyAddr, dead)
		if !strings.Contains(line, " 200") {
			t.Fatalf("CONNECT status line = %q, want 200", line)
		}
		_, _ = io.WriteString(c, httpInner)
		readUntilClosed(t, c, br, 5*time.Second)
		checkDialFailureStreams(t, p.store, dialFailureWant{
			protocol: "http", scheme: "http", via: "connect", target: dead,
			errContains: "refused", clientAddr: c.LocalAddr().String(),
		})
	})
	t.Run("CONNECT/bytechunk", func(t *testing.T) {
		p := startGateRateLimitProxy(t, nil, nil)
		dead := deadTCPAddr(t)
		c, br, line := connectStatus(t, p.proxyAddr, dead)
		if !strings.Contains(line, " 200") {
			t.Fatalf("CONNECT status line = %q, want 200", line)
		}
		_, _ = io.WriteString(c, opaqueInner)
		readUntilClosed(t, c, br, 5*time.Second)
		checkDialFailureStreams(t, p.store, dialFailureWant{
			protocol: "raw", scheme: "", via: "connect", target: dead,
			errContains: "refused", clientAddr: c.LocalAddr().String(),
		})
	})
	t.Run("SOCKS5/http1", func(t *testing.T) {
		p := startGateRateLimitProxy(t, nil, nil)
		dead := deadTCPAddr(t)
		c, rep := socks5Connect(t, p.proxyAddr, "127.0.0.1", portOf(t, dead))
		if rep != 0x00 {
			t.Fatalf("SOCKS5 REP = %#x, want 0x00", rep)
		}
		_, _ = io.WriteString(c, httpInner)
		readUntilClosed(t, c, c, 5*time.Second)
		checkDialFailureStreams(t, p.store, dialFailureWant{
			protocol: "http", scheme: "http", via: "socks5", target: dead,
			errContains: "refused", clientAddr: c.LocalAddr().String(),
		})
	})
}

// TestProxybuild_UpstreamDialFailureRecord_TCPForward is test-plan 4: a
// tcp_forwards connection whose plain upstream dial fails is closed and
// leaves one upstream_dial_failed Stream carrying the forward tags. A
// tls: true forward whose client negotiates h2 keeps the client leg's
// https scheme and the declared forward_protocol (review F-1).
func TestProxybuild_UpstreamDialFailureRecord_TCPForward(t *testing.T) {
	cases := []struct {
		proto     string
		clientTLS bool
		alpn      string // client ALPN offer when clientTLS
		wantProto string
		wantSch   string
	}{
		{proto: "http", wantProto: "http", wantSch: "http"},
		{proto: "raw", wantProto: "raw", wantSch: "http"},
		{proto: "http2", wantProto: "http", wantSch: "http"},
		{proto: "http", clientTLS: true, alpn: "http/1.1", wantProto: "http", wantSch: "https"},
		{proto: "http2", clientTLS: true, alpn: "h2", wantProto: "http", wantSch: "https"},
		{proto: "auto", clientTLS: true, alpn: "h2", wantProto: "http", wantSch: "https"},
	}
	for _, tc := range cases {
		t.Run(tc.proto+"/tls="+strconv.FormatBool(tc.clientTLS)+"/"+tc.alpn, func(t *testing.T) {
			dead, f := startDeadTargetForward(t, &config.ForwardConfig{Protocol: tc.proto, TLS: tc.clientTLS})
			if tc.clientTLS {
				tconn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", f.fwdAddr, &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // proxy's ephemeral MITM CA
					ServerName:         "127.0.0.1",
					NextProtos:         []string{tc.alpn},
				})
				if err == nil {
					t.Cleanup(func() { _ = tconn.Close() })
					if got := tconn.ConnectionState().NegotiatedProtocol; got != tc.alpn {
						t.Fatalf("negotiated ALPN = %q, want %q", got, tc.alpn)
					}
					probe := "GET /usk1482 HTTP/1.1\r\nHost: dead\r\n\r\n"
					if tc.alpn == "h2" {
						probe = string(h2Preface)
					}
					_, _ = io.WriteString(tconn, probe)
					_ = tconn.SetReadDeadline(time.Now().Add(5 * time.Second))
					_, _ = io.ReadAll(tconn)
				}
			} else {
				c := dialScopeForward(t, f.fwdAddr)
				probe := []byte("GET /usk1482 HTTP/1.1\r\nHost: dead\r\n\r\n")
				switch tc.proto {
				case "raw":
					probe = []byte{0x00, 0x01, 'u', 's', 'k'}
				case "http2":
					probe = h2Preface
				}
				_, _ = c.Write(probe)
				readClosedNoBytes(t, c, 5*time.Second)
			}
			// forward_port is the tcp_forwards config key (startScopeForward
			// registers the entry under "0"), as on the scope refusal Stream.
			checkDialFailureStreams(t, f.store, dialFailureWant{
				protocol: tc.wantProto, scheme: tc.wantSch, via: "tcp-forward", target: dead,
				errContains: "refused",
				extraTags:   map[string]string{"forward_port": "0", "forward_protocol": tc.proto},
			})
		})
	}
}

// TestProxybuild_UpstreamDialFailureRecord_CaptureScopeExcluded is
// test-plan 5: a dial failure whose target capture_scope excludes is still
// answered 502 but writes no Stream.
func TestProxybuild_UpstreamDialFailureRecord_CaptureScopeExcluded(t *testing.T) {
	rs := flow.NewRecordScope()
	rs.SetRules(nil, []flow.ScopeRule{{Hostname: "127.0.0.1"}})
	p := startGateRateLimitProxy(t, nil, rs)
	dead := deadTCPAddr(t)
	_, got := sendAndReadAll(t, p.proxyAddr, "GET http://"+dead+"/usk1482 HTTP/1.1\r\nHost: "+dead+"\r\n\r\n")
	if !strings.HasPrefix(string(got), "HTTP/1.1 502 ") {
		t.Errorf("forward to a dead upstream answered %q, want a 502", got)
	}
	time.Sleep(300 * time.Millisecond)
	if s := p.store.Streams(); len(s) != 0 {
		t.Errorf("%d Streams recorded for a capture_scope-excluded target, want 0: %v", len(s), s)
	}
}

// TestProxybuild_UpstreamDialFailureRecord_TLSMITMUnchanged is test-plan
// 7: a CONNECT whose inner TLS MITM cannot reach the upstream keeps its
// single upstream_tls_error Stream and gains no upstream_dial_failed one.
func TestProxybuild_UpstreamDialFailureRecord_TLSMITMUnchanged(t *testing.T) {
	p := startGateRateLimitProxy(t, nil, nil)
	dead := deadTCPAddr(t)
	if err := connectAndAttemptHandshake(t, p.proxyAddr, dead); err == nil {
		t.Fatal("client TLS handshake through a dead upstream succeeded")
	}
	deadline := time.Now().Add(5 * time.Second)
	for findErrorStreamForTarget(p.store.Streams(), dead) == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	streams := p.store.Streams()
	if len(streams) != 1 {
		t.Fatalf("%d Streams, want exactly 1 upstream_tls_error: %v", len(streams), streams)
	}
	if st := streams[0]; st.State != "error" || st.FailureReason != "upstream_tls_error" || st.Tags["target"] != dead {
		t.Errorf("Stream State=%q FailureReason=%q target=%q, want error / upstream_tls_error / %s", st.State, st.FailureReason, st.Tags["target"], dead)
	}
}
