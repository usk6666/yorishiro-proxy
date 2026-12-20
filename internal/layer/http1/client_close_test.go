package http1

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1470: after a final response whose written head makes the
// connection non-reusable — a Connection: close token, HTTP/1.0 without
// keep-alive, or a body delimited by the close — the client-facing Layer
// half-closes the client connection and parses no further request
// (RFC 9112 §9.3, §9.6).

// upstreamResponse parses wire as the response to a method request on a
// Receive-direction Layer (body mode mode; nil buffers) and returns its
// Envelope, the one the Pipeline hands to the client-facing Layer.
// closeAfter half-closes the upstream after writing (a FIN, never an RST
// from unread request bytes).
func upstreamResponse(t *testing.T, method, wire string, closeAfter bool, mode layer.BodyModeFunc) *envelope.Envelope {
	t.Helper()
	l, peer := newStreamingUpstream(t, mode)
	ch := sendExchange(t, l, method, "/up")
	peerWrite(t, peer, wire)
	if closeAfter {
		_ = peer.(interface{ CloseWrite() error }).CloseWrite()
	}
	return nextWithin(t, ch, 3*time.Second)
}

func syntheticResponse(status int, body []byte, hdrs ...envelope.KeyValue) *envelope.Envelope {
	return &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message:   &envelope.HTTPMessage{Status: status, Headers: hdrs, Body: body},
	}
}

// readToEOFWithin reads c until EOF and reports whether EOF came within d.
func readToEOFWithin(t *testing.T, c interface {
	io.Reader
	SetReadDeadline(time.Time) error
}, d time.Duration) (string, bool) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	b, err := io.ReadAll(c)
	return string(b), err == nil
}

func TestLayer_Send_NonReusableResponse_ClosesClient(t *testing.T) {
	const kaCL = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	const closeCL = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
	cases := []struct {
		name      string
		reqMethod string // client request method (default GET)
		responses func(t *testing.T) []*envelope.Envelope
		wantClose bool
		wantBody  string // substring the client must receive
	}{
		{name: "opaque Connection: close", wantClose: true, wantBody: "ok",
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", closeCL, false, nil)}
			}},
		{name: "opaque close-delimited", wantClose: true, wantBody: closeDelimitedBody,
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", closeDelimitedHead+closeDelimitedBody, true, nil)}
			}},
		{name: "opaque HTTP/1.0 without keep-alive", wantClose: true, wantBody: "ok",
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false, nil)}
			}},
		{name: "streamed Connection: close", wantClose: true, wantBody: "ok",
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", closeCL, false, streamAll)}
			}},
		{name: "streamed close-delimited", wantClose: true, wantBody: closeDelimitedBody,
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", closeDelimitedHead+closeDelimitedBody, true, streamAll)}
			}},
		{name: "synthetic Connection: close", wantClose: true, wantBody: "synth",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(200, []byte("synth"), envelope.KeyValue{Name: "Connection", Value: "close"})}
			}},
		{name: "synthetic nil body without length", wantClose: true, wantBody: "200",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(200, nil)}
			}},
		{name: "opaque Content-Length keep-alive", wantBody: "ok",
			responses: func(t *testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{upstreamResponse(t, "GET", kaCL, false, nil)}
			}},
		{name: "synthetic 204", wantBody: "204",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(204, nil)}
			}},
		{name: "synthetic 304", wantBody: "304",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(304, nil)}
			}},
		{name: "response to HEAD without length", reqMethod: "HEAD", wantBody: "200",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(200, nil)}
			}},
		{name: "1xx without length then Content-Length", wantBody: "ok",
			responses: func(*testing.T) []*envelope.Envelope {
				return []*envelope.Envelope{syntheticResponse(100, nil),
					syntheticResponse(200, []byte("ok"))}
			}},
		{name: "raw-authoritative response", wantBody: "raw",
			responses: func(*testing.T) []*envelope.Envelope {
				env := syntheticResponse(200, nil)
				env.Raw = []byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nraw")
				env.RawAuthoritative = true
				return []*envelope.Envelope{env}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			responses := tc.responses(t)
			client, server := testConn(t)
			defer client.Close()
			defer server.Close()
			l := New(server, "client-conn", envelope.Send)
			defer l.Close()

			method := tc.reqMethod
			if method == "" {
				method = "GET"
			}
			go func() {
				_, _ = client.Write([]byte(method + " /first HTTP/1.1\r\nHost: example.com\r\n\r\n" +
					"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n"))
			}()

			ch, path := nextRequestPath(t, l)
			if path != "/first" {
				t.Fatalf("path = %q, want /first", path)
			}
			for _, r := range responses {
				if err := ch.Send(context.Background(), r); err != nil {
					t.Fatalf("Send response: %v", err)
				}
			}
			_ = ch.Close()

			if !tc.wantClose {
				_, next := nextRequestPath(t, l)
				if next != "/second" {
					t.Fatalf("next path = %q, want /second", next)
				}
				return
			}
			got, eof := readToEOFWithin(t, client.(interface {
				io.Reader
				SetReadDeadline(time.Time) error
			}), 3*time.Second)
			if !eof {
				t.Fatalf("client connection not closed within 3s after a non-reusable response (received %q)", got)
			}
			if !strings.Contains(got, tc.wantBody) {
				t.Errorf("client received %q, want it to contain %q", got, tc.wantBody)
			}
			expectChannelsClosed(t, l)
		})
	}
}
