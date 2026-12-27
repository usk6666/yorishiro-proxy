package http1

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1486: a buffered response (no body-mode predicate, so the upstream
// Channel reads the body whole) whose body exceeds max_body_size is
// emitted as a Receive envelope holding the head, the leading
// max_body_size body bytes and AnomalyBodyTooLarge, so the session records
// it; the next Next returns the internal *layer.StreamError a body over
// the cap has always ended the exchange with. Every case drives a real
// upstream-facing Layer over a loopback TCP pair with plain RFC 9112
// responses (a Content-Length identity body, and a chunked body), the
// shape TestChannelNext_RequestBodyTooLarge_Answers413AndReturnsError
// uses on the request side.

// overMaxResponse is one response wire shape whose body exceeds the cap.
type overMaxResponse struct {
	name string
	head string
	wire []byte // body section as written (identity bytes or chunk framing)
	body []byte // the decoded body
}

func overMaxResponses() []overMaxResponse {
	body := tooLargeBody(2 * tooLargeMax)
	var chunked bytes.Buffer
	for off := 0; off < len(body); off += 4096 {
		end := min(off+4096, len(body))
		fmt.Fprintf(&chunked, "%x\r\n", end-off)
		chunked.Write(body[off:end])
		chunked.WriteString("\r\n")
	}
	chunked.WriteString("0\r\n\r\n")
	return []overMaxResponse{
		{
			name: "content-length",
			head: "HTTP/1.1 200 OK\r\nX-Case: Kept\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n",
			wire: body,
			body: body,
		},
		{
			name: "chunked",
			head: "HTTP/1.1 200 OK\r\nX-Case: Kept\r\nTransfer-Encoding: chunked\r\n\r\n",
			wire: chunked.Bytes(),
			body: body,
		},
	}
}

func TestChannelNext_BufferedResponseBodyTooLarge_EmitsPartial(t *testing.T) {
	spills := []struct {
		name  string
		spill int64
	}{
		{name: "file branch (spill threshold below max)", spill: 16 << 10},
		{name: "memory branch (spill threshold equals max)", spill: tooLargeMax},
		{name: "memory branch (spill threshold above max)", spill: 4 * tooLargeMax},
	}
	for _, resp := range overMaxResponses() {
		for _, sp := range spills {
			t.Run(resp.name+"/"+sp.name, func(t *testing.T) {
				dir := t.TempDir()
				peer, server := testConn(t)
				l := New(server, "too-large-up", envelope.Receive,
					WithMaxBodySize(tooLargeMax),
					WithBodySpillThreshold(sp.spill),
					WithBodySpillDir(dir))
				t.Cleanup(func() {
					_ = l.Close()
					_ = peer.Close()
				})
				go func() { _, _ = io.Copy(io.Discard, peer) }()

				ch := sendExchange(t, l, "GET", "/toobig")
				go func() {
					_, _ = peer.Write([]byte(resp.head))
					_, _ = peer.Write(resp.wire)
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				env, err := ch.Next(ctx)
				if err != nil {
					t.Fatalf("Next = %v; want the response head and the leading %d body bytes", err, tooLargeMax)
				}
				if env.Direction != envelope.Receive {
					t.Errorf("Direction = %v, want Receive", env.Direction)
				}
				msg := env.Message.(*envelope.HTTPMessage)
				if msg.Status != 200 || msg.BodyStream != nil {
					t.Errorf("Status = %d streamed = %v, want 200 buffered", msg.Status, msg.BodyStream != nil)
				}
				if got := msg.Headers; len(got) < 2 || got[0].Name != "X-Case" || got[0].Value != "Kept" {
					t.Errorf("Headers = %+v, want the wire headers verbatim (X-Case: Kept first)", got)
				}
				if got := bytesOf(t, msg.Body, msg.BodyBuffer); !bytes.Equal(got, resp.body[:tooLargeMax]) {
					t.Errorf("body = %d bytes, want the leading %d body bytes", len(got), tooLargeMax)
				}
				a, ok := findAnomaly(msg.Anomalies, envelope.AnomalyBodyTooLarge)
				if !ok {
					t.Errorf("Anomalies = %+v, want %s", msg.Anomalies, envelope.AnomalyBodyTooLarge)
				} else if want := fmt.Sprintf("max_body_size=%d", tooLargeMax); a.Detail != want {
					t.Errorf("BodyTooLarge Detail = %q, want %q", a.Detail, want)
				}
				if _, ok := findAnomaly(msg.Anomalies, envelope.AnomalyTruncatedBody); ok {
					t.Errorf("Anomalies = %+v carry TruncatedBody; the upstream did not cut the body", msg.Anomalies)
				}
				wire, werr := env.WireBytes(context.Background())
				if werr != nil {
					t.Fatalf("WireBytes: %v", werr)
				}
				if !bytes.HasPrefix(wire, []byte(resp.head)) {
					t.Errorf("wire bytes do not start with the response head %q", resp.head)
				} else if rawBody := wire[len(resp.head):]; len(rawBody) < tooLargeMax || !bytes.Equal(rawBody, resp.wire[:len(rawBody)]) {
					t.Errorf("raw body = %d bytes, want at least %d leading wire bytes as observed", len(rawBody), tooLargeMax)
				}

				_, nerr := ch.Next(ctx)
				var se *layer.StreamError
				if !errors.As(nerr, &se) || se.Code != layer.ErrorInternalError {
					t.Errorf("second Next = %v; want an internal *layer.StreamError", nerr)
				}

				env.ReleaseBuffers()
				if files := dirFiles(t, dir); len(files) != 0 {
					t.Errorf("spill dir holds %v after releasing the envelope, want none", files)
				}
			})
		}
	}
}

// TestChannelNext_BufferedResponseBodyExactlyMax_Emitted (guard): a
// buffered response body of exactly max_body_size is delivered whole with
// no BodyTooLarge anomaly, and the connection stays usable.
func TestChannelNext_BufferedResponseBodyExactlyMax_Emitted(t *testing.T) {
	for _, spill := range []int64{16 << 10, tooLargeMax} {
		t.Run("spill "+strconv.FormatInt(spill, 10), func(t *testing.T) {
			dir := t.TempDir()
			peer, server := testConn(t)
			l := New(server, "exact-up", envelope.Receive,
				WithMaxBodySize(tooLargeMax),
				WithBodySpillThreshold(spill),
				WithBodySpillDir(dir))
			t.Cleanup(func() {
				_ = l.Close()
				_ = peer.Close()
			})
			go func() { _, _ = io.Copy(io.Discard, peer) }()

			ch := sendExchange(t, l, "GET", "/exact")
			body := tooLargeBody(tooLargeMax)
			go func() {
				_, _ = peer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"))
				_, _ = peer.Write(body)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			env, err := ch.Next(ctx)
			if err != nil {
				t.Fatalf("Next = %v; want the response emitted", err)
			}
			msg := env.Message.(*envelope.HTTPMessage)
			if got := bytesOf(t, msg.Body, msg.BodyBuffer); !bytes.Equal(got, body) {
				t.Errorf("body = %d bytes, want all %d", len(got), len(body))
			}
			if _, ok := findAnomaly(msg.Anomalies, envelope.AnomalyBodyTooLarge); ok {
				t.Errorf("Anomalies = %+v, want no %s", msg.Anomalies, envelope.AnomalyBodyTooLarge)
			}
			env.ReleaseBuffers()
			if l.dead.Load() {
				t.Error("upstream Layer marked dead after a response within max_body_size")
			}
		})
	}
}

// TestChannelSend_OverMaxResponseWritesNothing: the client-facing Channel
// withholds a buffered Receive envelope carrying AnomalyBodyTooLarge — not
// one byte is written, Send returns nil — so the exchange stays unanswered
// and the client connection ends (the proxy never synthesizes a response
// the upstream did not complete; USK-1444). A pipelined request behind it
// is never yielded.
func TestChannelSend_OverMaxResponseWritesNothing(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()
	l := New(server, "client-side", envelope.Send)
	defer l.Close()

	go func() {
		_, _ = client.Write([]byte("GET /toobig HTTP/1.1\r\nHost: example.com\r\n\r\n" +
			"GET /pipelined HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}()
	ch, path := nextRequestPath(t, l)
	if path != "/toobig" {
		t.Fatalf("path = %q, want /toobig", path)
	}
	resp := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status:  200,
			Headers: []envelope.KeyValue{{Name: "Content-Length", Value: "4"}},
			Body:    []byte("part"),
			Anomalies: []envelope.Anomaly{
				{Type: envelope.AnomalyBodyTooLarge, Detail: "max_body_size=4"},
			},
		},
	}
	if err := ch.Send(context.Background(), resp); err != nil {
		t.Fatalf("Send over-max response = %v, want nil", err)
	}
	_ = ch.Close()
	expectChannelsClosed(t, l)
	_ = l.Close()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(client)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("client connection not closed after the withheld response (read %d bytes)", len(got))
	}
	if len(got) != 0 {
		t.Errorf("client read %q, want no bytes", truncateForLog(got))
	}
}
