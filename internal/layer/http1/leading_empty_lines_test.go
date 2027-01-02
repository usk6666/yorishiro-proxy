package http1

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1541: CR / LF bytes before a request line (RFC 9112 §2.2) are
// skipped by the parser and kept on the wire. The request line behind
// them is the one the Message carries, every send branch emits the
// skipped bytes verbatim before the start line, and EncodeWireBytes (the
// modified variant's Raw) equals the bytes sent.

// TestLeadingEmptyLines_SendKeepsPrefix drives real client- and
// upstream-facing Layers with a CRLF-prefixed request through each
// branch of the opaque request renderer.
func TestLeadingEmptyLines_SendKeepsPrefix(t *testing.T) {
	cases := []struct {
		name   string
		req    string
		mutate func(m *envelope.HTTPMessage)
		opts   []Option
		want   string
	}{
		{
			name: "unchanged",
			req:  "\r\nGET /p HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
			want: "\r\nGET /p HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
		},
		{
			name:   "path only",
			req:    "\r\nGET /p HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
			mutate: func(m *envelope.HTTPMessage) { m.Path = "/x" },
			want:   "\r\nGET /x HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
		},
		{
			name: "header added",
			req:  "\n\r\nGET /p HTTP/1.1\r\nhost: example.test\r\n\r\n",
			mutate: func(m *envelope.HTTPMessage) {
				m.Headers = append(m.Headers, envelope.KeyValue{Name: "X-A", Value: "1"})
			},
			want: "\n\r\nGET /p HTTP/1.1\r\nhost: example.test\r\nX-A: 1\r\n\r\n",
		},
		{
			name:   "body changed",
			req:    "\r\n" + lineChunkedReq,
			mutate: func(m *envelope.HTTPMessage) { m.Body = []byte("bye") },
			want:   "\r\nPOST /c?a=1 HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\nContent-Length: 3\r\n\r\nbye",
		},
		{
			name: "forward proxy absolute-form",
			req:  "\r\nGET http://h.test/p HTTP/1.1\r\nHost: h.test\r\nProxy-Connection: x\r\n\r\n",
			opts: fwdOpts(),
			want: "\r\nGET /p HTTP/1.1\r\nHost: h.test\r\n\r\n",
		},
		{
			name: "forward proxy origin-form with Proxy header",
			req:  "\r\r\nGET /p HTTP/1.1\r\nHost: h.test\r\nProxy-Authorization: Basic dTpw\r\n\r\n",
			opts: fwdOpts(),
			want: "\r\r\nGET /p HTTP/1.1\r\nHost: h.test\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runLineExchange(t, lineExchange{
				reqWire: tc.req, respWire: lineRespWire, mutateReq: tc.mutate, opts: tc.opts,
			})
			if string(res.reqSent) != tc.want {
				t.Errorf("request wire = %q, want %q", res.reqSent, tc.want)
			}
			if !bytes.Equal(res.reqSent, res.reqEncoded) {
				t.Errorf("request EncodeWireBytes = %q, differs from wire %q", res.reqEncoded, res.reqSent)
			}
		})
	}
}

// TestLeadingEmptyLines_SecondKeepAliveRequest checks a CRLF-prefixed
// second request on a keep-alive connection: its Message carries the
// request line behind the CRLF, its Raw and the bytes sent upstream keep
// the CRLF, and the LeadingEmptyLines anomaly is set.
func TestLeadingEmptyLines_SecondKeepAliveRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "usk-1541-client", envelope.Send)
	defer l.Close()

	const first = "POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc"
	const second = "\r\nGET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(first + second))
		_, _ = io.Copy(io.Discard, client)
	}()

	ch1 := <-l.Channels()
	env1, err := ch1.Next(ctx)
	if err != nil {
		t.Fatalf("Next #1: %v", err)
	}
	if p := env1.Message.(*envelope.HTTPMessage).Path; p != "/a" {
		t.Fatalf("#1 Path = %q, want /a", p)
	}
	answerOK(t, ch1)
	_ = ch1.Close()

	ch2 := <-l.Channels()
	env2, err := ch2.Next(ctx)
	if err != nil {
		t.Fatalf("Next #2: %v", err)
	}
	defer ch2.Close()
	msg := env2.Message.(*envelope.HTTPMessage)
	if msg.Method != "GET" || msg.Path != "/b" {
		t.Errorf("#2 request = %q %q, want GET /b", msg.Method, msg.Path)
	}
	for _, h := range msg.Headers {
		if h.Name != "Host" {
			t.Errorf("#2 unexpected header %q: %q", h.Name, h.Value)
		}
	}
	if !hasAnomaly(msg, envelope.AnomalyLeadingEmptyLines) {
		t.Errorf("#2 anomalies = %+v, want LeadingEmptyLines", msg.Anomalies)
	}
	if string(env2.Raw) != second {
		t.Errorf("#2 Raw = %q, want %q", env2.Raw, second)
	}

	upPeer, upSide := testConn(t)
	defer upPeer.Close()
	defer upSide.Close()
	ul := New(upSide, "usk-1541-up", envelope.Receive)
	defer ul.Close()
	if err := ul.OpenExchange().Send(ctx, env2); err != nil {
		t.Fatalf("upstream Send: %v", err)
	}
	if got := readExactly(t, upPeer, len(second)); string(got) != second {
		t.Errorf("upstream received %q, want %q", got, second)
	}
}

// TestLeadingEmptyLines_Replay checks a recorded request that starts with
// CR / LF bytes: the resend envelope carries the request line behind
// them, the authority judged by the MCP resend scope check is read from
// that start line, and the recorded bytes are sent as recorded.
func TestLeadingEmptyLines_Replay(t *testing.T) {
	replay := func(raw string) *envelope.Envelope {
		t.Helper()
		env, err := BuildReplaySendEnvelope(ReplayRequest{Raw: []byte(raw), Scheme: "http"})
		if err != nil {
			t.Fatalf("BuildReplaySendEnvelope: %v", err)
		}
		return env
	}
	// A doubled space is one separator (RFC 9112 §3 whitespace run); the
	// start line behind the CRLF still goes out verbatim with its
	// absolute target.
	if got := SentAbsoluteFormAuthority(replay("\r\nGET  http://other.example/ HTTP/1.1\r\n\r\n")); got != "other.example" {
		t.Errorf("authority = %q, want other.example", got)
	}
	if got := SentAbsoluteFormAuthority(replay("\r\nGET http://denied.example/x HTTP/1.0\r\n\r\n")); got != "denied.example" {
		t.Errorf("Host-less absolute-form authority = %q, want denied.example", got)
	}

	const rec = "\r\nGET /p HTTP/1.1\r\nHost: h.test\r\n\r\n"
	env := replay(rec)
	if m := env.Message.(*envelope.HTTPMessage); m.Method != "GET" || m.Path != "/p" {
		t.Errorf("replay Message = %q %q, want GET /p", m.Method, m.Path)
	}
	if got := sendReplayEnvelope(t, env, len(rec)); string(got) != rec {
		t.Errorf("replay wire = %q, want %q", got, rec)
	}
}
