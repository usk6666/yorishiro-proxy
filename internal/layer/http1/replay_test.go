package http1

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1430: resend_http with only flow_id re-parses the recorded HTTP/1.x
// request (Flow.RawBytes) and sends it through the same opaque renderer
// as the plain-HTTP forward proxy (opaqueRequestHead): origin-form target,
// Proxy-Connection / Proxy-Authorization dropped, every other header line
// byte-for-byte. The fixture is the differential oracle's Case 2
// (internal/mcptest/differential_integration_test.go), the request a
// forward-proxy client sends.

const replayCase2Body = `{"k":"v","n":1}`

const replayCase2Request = "POST http://up.test:8080/differential/post HTTP/1.1\r\n" +
	"X-A:  1 \r\n" +
	"host: up.test:8080\r\n" +
	"Proxy-Connection: Keep-Alive\r\n" +
	"X-Dup: one\r\n" +
	"x-dup: two\r\n" +
	"proxy-authorization: Basic dXNlcjpwYXNz\r\n" +
	"Content-Type: application/json\r\n" +
	"content-length: 15\r\n" +
	"\r\n" + replayCase2Body

const replayCase2Tail = "X-A:  1 \r\n" +
	"host: up.test:8080\r\n" +
	"X-Dup: one\r\n" +
	"x-dup: two\r\n" +
	"Content-Type: application/json\r\n"

// sendReplayEnvelope writes env through a client-role (upstream-facing)
// Channel and returns the bytes that reached the peer.
func sendReplayEnvelope(t *testing.T, env *envelope.Envelope, n int) []byte {
	t.Helper()
	upPeer, upSide := testConn(t)
	defer upPeer.Close()
	defer upSide.Close()
	ul := New(upSide, "usk-1430-up", envelope.Receive)
	defer ul.Close()
	ch := ul.OpenExchange()
	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatalf("Send: %v", err)
	}
	return readExactly(t, upPeer, n)
}

// TestBuildReplaySendEnvelope_Wire is Test Plan row 9: the bytes the
// Channel writes for a replay envelope, and that EncodeWireBytes (what
// RecordStep records) equals them.
func TestBuildReplaySendEnvelope_Wire(t *testing.T) {
	cases := []struct {
		name   string
		req    ReplayRequest
		mutate func(m *envelope.HTTPMessage)
		want   string
	}{
		{
			name: "forward-proxy recording unchanged",
			req:  ReplayRequest{Raw: []byte(replayCase2Request), Scheme: "http"},
			want: "POST /differential/post HTTP/1.1\r\n" + replayCase2Tail + "content-length: 15\r\n\r\n" + replayCase2Body,
		},
		{
			name:   "path override rebuilds only the request line",
			req:    ReplayRequest{Raw: []byte(replayCase2Request), Scheme: "http"},
			mutate: func(m *envelope.HTTPMessage) { m.Path = "/new" },
			want:   "POST /new HTTP/1.1\r\n" + replayCase2Tail + "content-length: 15\r\n\r\n" + replayCase2Body,
		},
		{
			name:   "body override re-stamps Content-Length and keeps OWS",
			req:    ReplayRequest{Raw: []byte(replayCase2Request), Scheme: "http"},
			mutate: func(m *envelope.HTTPMessage) { m.Body = []byte("abc") },
			want:   "POST /differential/post HTTP/1.1\r\n" + replayCase2Tail + "content-length: 3\r\n\r\nabc",
		},
		{
			name: "chunked body framing re-emitted verbatim",
			req: ReplayRequest{Raw: []byte("POST http://h.test/c?a=1 HTTP/1.1\r\nhost: h.test\r\nProxy-Connection: k\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n5;e=1\r\nhello\r\n0\r\n\r\n"), Scheme: "http"},
			want: "POST /c?a=1 HTTP/1.1\r\nhost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n5;e=1\r\nhello\r\n0\r\n\r\n",
		},
		{
			name: "bare trailing question mark kept byte-exact",
			req:  ReplayRequest{Raw: []byte("GET http://h.test/p? HTTP/1.1\r\nHost: h.test\r\n\r\n"), Scheme: "http"},
			want: "GET /p? HTTP/1.1\r\nHost: h.test\r\n\r\n",
		},
		{
			name: "origin-form recording without Proxy headers is verbatim",
			req:  ReplayRequest{Raw: []byte("GET /p HTTP/1.1\r\nHost: h.test\r\nX-A:  1 \r\n\r\n"), Scheme: "https"},
			want: "GET /p HTTP/1.1\r\nHost: h.test\r\nX-A:  1 \r\n\r\n",
		},
		{
			name: "Host-less HTTP/1.0 absolute-form kept as recorded",
			req:  ReplayRequest{Raw: []byte("GET http://h.test/x HTTP/1.0\r\nX-A: 1\r\n\r\n"), Scheme: "http"},
			want: "GET http://h.test/x HTTP/1.0\r\nX-A: 1\r\n\r\n",
		},
		{
			name: "Proxy headers in any casing with obs-fold are dropped",
			req: ReplayRequest{Raw: []byte("GET /p HTTP/1.1\r\nHost: h.test\r\nPROXY-AUTHORIZATION: Basic\r\n  dTpw\r\n" +
				"proxy-connection: k\r\nX-Other: a\r\n\r\n"), Scheme: "http"},
			want: "GET /p HTTP/1.1\r\nHost: h.test\r\nX-Other: a\r\n\r\n",
		},
		{
			name: "record-capped chunked body is sent with Content-Length",
			req: ReplayRequest{
				Raw: []byte("POST http://h.test/c HTTP/1.1\r\nHost: h.test\r\nX-A:  1 \r\nTransfer-Encoding: chunked\r\n\r\n" +
					"a\r\n0123"),
				Scheme:     "http",
				Body:       []byte("0123456789"),
				RawBodyCut: true,
			},
			want: "POST /c HTTP/1.1\r\nHost: h.test\r\nX-A:  1 \r\nContent-Length: 10\r\n\r\n0123456789",
		},
		{
			name: "identity body shorter than Content-Length is re-framed",
			req: ReplayRequest{
				Raw:    []byte("POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 10\r\n\r\n01234"),
				Scheme: "http",
				Body:   []byte("01234"),
			},
			want: "POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\n01234",
		},
		{
			name: "identity body with no bytes recorded is sent with Content-Length 0",
			req: ReplayRequest{
				Raw:    []byte("POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 10\r\n\r\n"),
				Scheme: "http",
			},
			want: "POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0\r\n\r\n",
		},
		{
			name: "bytes after the parsed body are ignored",
			req:  ReplayRequest{Raw: []byte("GET /p HTTP/1.1\r\nHost: h.test\r\n\r\nGARBAGE"), Scheme: "http"},
			want: "GET /p HTTP/1.1\r\nHost: h.test\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := BuildReplaySendEnvelope(tc.req)
			if err != nil {
				t.Fatalf("BuildReplaySendEnvelope: %v", err)
			}
			if tc.mutate != nil {
				tc.mutate(env.Message.(*envelope.HTTPMessage))
			}
			encoded, err := EncodeWireBytes(env)
			if err != nil {
				t.Fatalf("EncodeWireBytes: %v", err)
			}
			sent := sendReplayEnvelope(t, env, len(tc.want))
			if string(sent) != tc.want {
				t.Errorf("wire =\n%q\nwant\n%q", sent, tc.want)
			}
			if !bytes.Equal(encoded, sent) {
				t.Errorf("EncodeWireBytes =\n%q\nwant the bytes sent\n%q", encoded, sent)
			}
			// The render is repeatable: a second send of the same
			// envelope writes the same bytes (opaque is not mutated).
			if again := sendReplayEnvelope(t, env, len(tc.want)); !bytes.Equal(again, sent) {
				t.Errorf("second send = %q, want %q", again, sent)
			}
		})
	}
}

// TestBuildReplaySendEnvelope_Message pins the L7 view the resend
// records: request line from the parse, recorded version, headers in wire
// order without Proxy-*.
func TestBuildReplaySendEnvelope_Message(t *testing.T) {
	env, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(replayCase2Request), Scheme: "http"})
	if err != nil {
		t.Fatalf("BuildReplaySendEnvelope: %v", err)
	}
	if env.Direction != envelope.Send || env.Protocol != envelope.ProtocolHTTP || env.FlowID == "" {
		t.Errorf("envelope identity = (%v, %q, flow %q), want Send/http with a FlowID", env.Direction, env.Protocol, env.FlowID)
	}
	if env.Raw != nil {
		t.Errorf("env.Raw = %q, want nil (the recording keeps no wire-observed bytes for a resend)", env.Raw)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if msg.Method != "POST" || msg.Path != "/differential/post" || msg.RawQuery != "" ||
		msg.Authority != "up.test:8080" || msg.Scheme != "http" || msg.HTTPVersion != envelope.HTTPVersion11 {
		t.Errorf("message line = %q %q ?%q authority %q scheme %q version %q",
			msg.Method, msg.Path, msg.RawQuery, msg.Authority, msg.Scheme, msg.HTTPVersion)
	}
	want := []envelope.KeyValue{
		{Name: "X-A", Value: "1"},
		{Name: "host", Value: "up.test:8080"},
		{Name: "X-Dup", Value: "one"},
		{Name: "x-dup", Value: "two"},
		{Name: "Content-Type", Value: "application/json"},
		{Name: "content-length", Value: "15"},
	}
	if !kvEqual(msg.Headers, want) {
		t.Errorf("Headers = %v, want %v", msg.Headers, want)
	}
	if string(msg.Body) != replayCase2Body {
		t.Errorf("Body = %q, want %q", msg.Body, replayCase2Body)
	}

	env10, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte("GET http://h.test/x HTTP/1.0\r\n\r\n"), Scheme: "http"})
	if err != nil {
		t.Fatalf("BuildReplaySendEnvelope(HTTP/1.0): %v", err)
	}
	if v := env10.Message.(*envelope.HTTPMessage).HTTPVersion; v != envelope.HTTPVersion10 {
		t.Errorf("HTTP/1.0 recording: HTTPVersion = %q, want %q", v, envelope.HTTPVersion10)
	}
}

// TestBuildReplaySendEnvelope_Unparseable: a head the recording cut (no
// blank line) or no bytes at all is an error, so the caller falls back.
func TestBuildReplaySendEnvelope_Unparseable(t *testing.T) {
	for _, raw := range []string{"", "GET /p HTTP/1.1\r\nHost: h.test\r\n", "GET /p HTTP/1.1"} {
		if env, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(raw), Scheme: "http"}); err == nil {
			t.Errorf("BuildReplaySendEnvelope(%q) = %v, nil; want an error", raw, env)
		}
	}
}

// TestBuildReplaySendEnvelope_RawHeadCut: a recording whose head was
// capped (http_anomaly_raw_header_truncated) holds the capped head followed
// by the body. Even when the body bytes happen to parse as the rest of a
// head (a blank line inside a multipart body), the replay must refuse so
// the caller falls back rather than sending body bytes as header lines
// (USK-1430 review F-1).
func TestBuildReplaySendEnvelope_RawHeadCut(t *testing.T) {
	raw := "POST /up HTTP/1.1\r\nHost: a.example\r\nX-Long: a" +
		"1a\r\n--b\r\nContent-Type: x\r\n\r\nhello\r\n--b--\r\n\r\n0\r\n\r\n"
	if _, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(raw), Scheme: "http"}); err != nil {
		t.Fatalf("fixture must parse without the cut mark (else the test proves nothing): %v", err)
	}
	if env, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(raw), Scheme: "http", RawHeadCut: true}); err == nil {
		t.Errorf("BuildReplaySendEnvelope(capped head) = %v, nil; want an error", env)
	}
}

// TestSentAbsoluteFormAuthority is the http1 half of Test Plan row 8: the
// authority judged by the scope check is the one in the request-target
// actually written — for a replay envelope that is the opaque render.
func TestSentAbsoluteFormAuthority(t *testing.T) {
	replay := func(raw string) *envelope.Envelope {
		t.Helper()
		env, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(raw), Scheme: "http"})
		if err != nil {
			t.Fatalf("BuildReplaySendEnvelope: %v", err)
		}
		return env
	}
	hostless := replay("GET http://denied.example/x HTTP/1.0\r\n\r\n")
	if got := SentAbsoluteFormAuthority(hostless); got != "denied.example" {
		t.Errorf("Host-less absolute-form replay: authority = %q, want denied.example", got)
	}
	moved := replay("GET http://denied.example/x HTTP/1.0\r\n\r\n")
	moved.Message.(*envelope.HTTPMessage).Path = "/y"
	if got := SentAbsoluteFormAuthority(moved); got != "denied.example" {
		t.Errorf("Host-less absolute-form replay with a new path: authority = %q, want denied.example", got)
	}
	// The parser splits the request line on single spaces, so a doubled
	// space leaves RequestURI empty while the unchanged start line still
	// goes out verbatim with the absolute target (USK-1430 review S-1).
	if got := SentAbsoluteFormAuthority(replay("GET  http://other.example/ HTTP/1.1\r\n\r\n")); got != "other.example" {
		t.Errorf("Host-less replay with a doubled space before the target: authority = %q, want other.example", got)
	}
	if got := SentAbsoluteFormAuthority(replay(replayCase2Request)); got != "" {
		t.Errorf("forward replay with Host (sent origin-form): authority = %q, want empty", got)
	}
	synthetic := BuildSendEnvelope("GET", "http", "a.test", "http://b.test/z", "", nil, nil)
	if got := SentAbsoluteFormAuthority(synthetic); got != "b.test" {
		t.Errorf("synthetic absolute-form path: authority = %q, want b.test", got)
	}
	if got := SentAbsoluteFormAuthority(BuildSendEnvelope("GET", "http", "a.test", "/z", "", nil, nil)); got != "" {
		t.Errorf("synthetic origin-form path: authority = %q, want empty", got)
	}
	if !strings.Contains(replayCase2Request, "proxy-authorization") {
		t.Fatal("fixture lost its Proxy header")
	}
}

// TestIsForwardProxyHeader pins the exported name rule the MCP fallback
// shares with the Layer (any casing, no trimming).
func TestIsForwardProxyHeader(t *testing.T) {
	for name, want := range map[string]bool{
		"Proxy-Connection":    true,
		"PROXY-AUTHORIZATION": true,
		"proxy-authorization": true,
		"Proxy-Connection ":   false,
		"Proxy-Authenticate":  false,
		"Connection":          false,
	} {
		if got := IsForwardProxyHeader(name); got != want {
			t.Errorf("IsForwardProxyHeader(%q) = %v, want %v", name, got, want)
		}
	}
}
