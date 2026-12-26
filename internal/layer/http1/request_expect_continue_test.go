package http1

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1420: a request whose body the proxy must read whole before it sends
// anything upstream (the buffered body path) and that asks for
// "Expect: 100-continue" is answered "HTTP/1.1 100 Continue" by the proxy
// itself, so a client that waits for the interim response before sending
// its body does not stall. The request is still forwarded with its Expect
// header and recorded exactly as received, with a ProxyContinue anomaly.
// Every case drives a real client-facing Layer over a loopback TCP pair;
// the wire shapes are plain RFC 9112 requests with RFC 9110 §10.1.1
// Expect field values.

const wantProxyContinue = "HTTP/1.1 100 Continue\r\n\r\n"

// anomalyProxyContinue is envelope.AnomalyProxyContinue, spelled by value
// so the test pins the recorded type name.
const anomalyProxyContinue = envelope.AnomalyType("ProxyContinue")

// bufferUpTo returns a request body-mode predicate that buffers up to limit.
func bufferUpTo(limit int64) layer.BodyModeFunc {
	return func(*envelope.Envelope, *envelope.HTTPMessage) layer.BodyMode { return layer.BufferUpTo(limit) }
}

// expectLayer starts a client-facing Layer over a loopback pair and runs
// Next on its first Channel in the background.
func expectLayer(t *testing.T, opts ...Option) (net.Conn, *Layer, <-chan nextResult) {
	t.Helper()
	client, server := testConn(t)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	l := New(server, "s", envelope.Send, opts...)
	t.Cleanup(func() { _ = l.Close() })
	res := make(chan nextResult, 1)
	go func() {
		select {
		case ch, ok := <-l.Channels():
			if !ok {
				res <- nextResult{err: io.EOF}
				return
			}
			res <- <-nextAsync(ch)
		case <-time.After(10 * time.Second):
			res <- nextResult{err: errors.New("no Channel yielded")}
		}
	}()
	return client, l, res
}

// readContinueBytes reads n bytes from r within d.
func readContinueBytes(t *testing.T, conn net.Conn, r io.Reader, n int, d time.Duration) ([]byte, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(d))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	b := make([]byte, n)
	got, err := io.ReadFull(r, b)
	return b[:got], err
}

// assertNothingWithin fails if the proxy writes any byte to the client within d.
func assertNothingWithin(t *testing.T, conn net.Conn, r io.Reader, d time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(d))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	b := make([]byte, 64)
	n, err := r.Read(b)
	if n > 0 {
		t.Errorf("client received %q, want no bytes (no proxy 100 Continue)", b[:n])
		return
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("client read err = %v, want a read timeout (connection still open, nothing written)", err)
	}
}

// awaitNext waits for the background Next.
func awaitNext(t *testing.T, res <-chan nextResult) nextResult {
	t.Helper()
	select {
	case r := <-res:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("Next did not return")
		return nextResult{}
	}
}

// requestMsg returns the HTTPMessage of a successful Next.
func requestMsg(t *testing.T, r nextResult) *envelope.HTTPMessage {
	t.Helper()
	if r.err != nil {
		t.Fatalf("Next: %v", r.err)
	}
	msg, ok := r.env.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("Message = %T, want *envelope.HTTPMessage", r.env.Message)
	}
	return msg
}

// expectValues returns the Expect header values of msg in wire order.
func expectValues(msg *envelope.HTTPMessage) []string {
	var out []string
	for _, kv := range msg.Headers {
		if strings.EqualFold(kv.Name, "Expect") {
			out = append(out, kv.Value)
		}
	}
	return out
}

func countAnomaly(as []envelope.Anomaly, typ envelope.AnomalyType) int {
	n := 0
	for _, a := range as {
		if a.Type == typ {
			n++
		}
	}
	return n
}

// TestChannelNext_ExpectContinue_BufferedSendsProxyContinue covers Test
// Plan #1 and #2: a strict client that sends only the head and waits for
// 100 gets the proxy's 100 Continue on every buffered mode that reads the
// body before emitting; after it sends the body the request is delivered
// with that body, the Expect header verbatim, Raw exactly the client's
// bytes and a ProxyContinue anomaly.
func TestChannelNext_ExpectContinue_BufferedSendsProxyContinue(t *testing.T) {
	const clHead = "POST /up?q=1 HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
	const chunkedHead = "POST /up?q=1 HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n"
	cases := []struct {
		name     string
		mode     layer.BodyModeFunc
		head     string
		wireBody string
		wantBody string
	}{
		{name: "Buffer, Content-Length", mode: bufferAll, head: clHead, wireBody: "hello", wantBody: "hello"},
		{name: "Buffer, chunked", mode: bufferAll, head: chunkedHead, wireBody: "5\r\nhello\r\n0\r\n\r\n", wantBody: "hello"},
		{name: "BufferUpTo within limit, Content-Length", mode: bufferUpTo(1024), head: clHead, wireBody: "hello", wantBody: "hello"},
		{name: "BufferUpTo probe, chunked", mode: bufferUpTo(1024), head: chunkedHead, wireBody: "5\r\nhello\r\n0\r\n\r\n", wantBody: "hello"},
		{name: "no predicate (buffered)", mode: nil, head: clHead, wireBody: "hello", wantBody: "hello"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var opts []Option
			if tc.mode != nil {
				opts = append(opts, WithRequestBodyMode(tc.mode))
			}
			client, _, res := expectLayer(t, opts...)
			if _, err := io.WriteString(client, tc.head); err != nil {
				t.Fatalf("write head: %v", err)
			}
			got, err := readContinueBytes(t, client, client, len(wantProxyContinue), 2*time.Second)
			if err != nil || string(got) != wantProxyContinue {
				t.Fatalf("client read %q (err %v) after the head, want %q", got, err, wantProxyContinue)
			}
			if _, err := io.WriteString(client, tc.wireBody); err != nil {
				t.Fatalf("write body: %v", err)
			}
			r := awaitNext(t, res)
			msg := requestMsg(t, r)
			if string(msg.Body) != tc.wantBody {
				t.Errorf("Body = %q, want %q", msg.Body, tc.wantBody)
			}
			if got := expectValues(msg); len(got) != 1 || got[0] != "100-continue" {
				t.Errorf("Expect values = %q, want [100-continue] (forwarded verbatim)", got)
			}
			if want := tc.head + tc.wireBody; string(r.env.Raw) != want {
				t.Errorf("Raw = %q, want exactly the client's bytes %q (no proxy 100 in it)", r.env.Raw, want)
			}
			a, ok := findAnomaly(msg.Anomalies, anomalyProxyContinue)
			if !ok {
				t.Fatalf("Anomalies = %+v, want %s", msg.Anomalies, anomalyProxyContinue)
			}
			if a.Detail != "HTTP/1.1 100 Continue" {
				t.Errorf("ProxyContinue Detail = %q, want %q", a.Detail, "HTTP/1.1 100 Continue")
			}
			if n := countAnomaly(msg.Anomalies, anomalyProxyContinue); n != 1 {
				t.Errorf("ProxyContinue count = %d, want 1", n)
			}
		})
	}
}

// TestChannelNext_ExpectContinue_FieldValueMatching covers Test Plan #3:
// the 100-continue expectation is matched case-insensitively as a member
// of any Expect field line's comma list; other values get no 100.
func TestChannelNext_ExpectContinue_FieldValueMatching(t *testing.T) {
	cases := []struct {
		name    string
		expect  string // the Expect field lines, CRLF-terminated
		want100 bool
	}{
		{name: "mixed case", expect: "Expect: 100-Continue\r\n", want100: true},
		{name: "upper case", expect: "Expect: 100-CONTINUE\r\n", want100: true},
		{name: "surrounding OWS", expect: "Expect:  100-continue \r\n", want100: true},
		{name: "list member", expect: "Expect: foo, 100-continue\r\n", want100: true},
		{name: "second field line", expect: "Expect: foo\r\nExpect: 100-continue\r\n", want100: true},
		{name: "lowercase name", expect: "expect: 100-continue\r\n", want100: true},
		{name: "longer token", expect: "Expect: 100-continuex\r\n"},
		{name: "other expectation", expect: "Expect: 200-ok\r\n"},
		{name: "unknown token", expect: "Expect: foo\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _, res := expectLayer(t, WithRequestBodyMode(bufferAll))
			head := "POST /up HTTP/1.1\r\nHost: example.test\r\n" + tc.expect + "Content-Length: 5\r\n\r\n"
			if tc.want100 {
				if _, err := io.WriteString(client, head); err != nil {
					t.Fatalf("write head: %v", err)
				}
				got, err := readContinueBytes(t, client, client, len(wantProxyContinue), 2*time.Second)
				if err != nil || string(got) != wantProxyContinue {
					t.Fatalf("client read %q (err %v), want %q", got, err, wantProxyContinue)
				}
				if _, err := io.WriteString(client, "hello"); err != nil {
					t.Fatalf("write body: %v", err)
				}
			} else if _, err := io.WriteString(client, head+"hello"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			msg := requestMsg(t, awaitNext(t, res))
			if !tc.want100 {
				assertNothingWithin(t, client, client, 300*time.Millisecond)
			}
			if _, ok := findAnomaly(msg.Anomalies, anomalyProxyContinue); ok != tc.want100 {
				t.Errorf("ProxyContinue present = %v, want %v (Anomalies %+v)", ok, tc.want100, msg.Anomalies)
			}
			if string(msg.Body) != "hello" {
				t.Errorf("Body = %q, want hello", msg.Body)
			}
		})
	}
}

// TestChannelNext_ExpectContinue_HTTP10NoProxyContinue covers Test Plan
// #4: an HTTP/1.0 request cannot receive a 1xx (RFC 9110 §15.2), so the
// proxy sends none; the request is still buffered and delivered with its
// Expect header verbatim and no ProxyContinue anomaly.
func TestChannelNext_ExpectContinue_HTTP10NoProxyContinue(t *testing.T) {
	client, _, res := expectLayer(t, WithRequestBodyMode(bufferAll))
	if _, err := io.WriteString(client, "POST /up HTTP/1.0\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"); err != nil {
		t.Fatalf("write head: %v", err)
	}
	assertNothingWithin(t, client, client, 300*time.Millisecond)
	if _, err := io.WriteString(client, "hello"); err != nil {
		t.Fatalf("write body: %v", err)
	}
	msg := requestMsg(t, awaitNext(t, res))
	if got := expectValues(msg); len(got) != 1 || got[0] != "100-continue" {
		t.Errorf("Expect values = %q, want [100-continue]", got)
	}
	if _, ok := findAnomaly(msg.Anomalies, anomalyProxyContinue); ok {
		t.Errorf("Anomalies = %+v, want no %s on HTTP/1.0", msg.Anomalies, anomalyProxyContinue)
	}
	if string(msg.Body) != "hello" {
		t.Errorf("Body = %q, want hello", msg.Body)
	}
}

// TestChannelNext_ExpectContinue_NoProxyContinue covers Test Plan #5: no
// proxy 100 when the head is emitted before the body is read (streamed,
// or a BufferUpTo whose declared length is over the limit), when the
// request frames no body, or when it does not ask for 100-continue.
func TestChannelNext_ExpectContinue_NoProxyContinue(t *testing.T) {
	cases := []struct {
		name string
		mode layer.BodyModeFunc
		head string
		body string
	}{
		{name: "Stream", mode: streamAll,
			head: "POST /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"},
		{name: "BufferUpTo over the limit streams", mode: bufferUpTo(10),
			head: "POST /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n"},
		{name: "Content-Length 0", mode: bufferAll,
			head: "POST /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n"},
		{name: "no body framing", mode: bufferAll,
			head: "GET /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\n\r\n"},
		{name: "no Expect", mode: bufferAll,
			head: "POST /up HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n", body: "hello"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _, res := expectLayer(t, WithRequestBodyMode(tc.mode))
			if _, err := io.WriteString(client, tc.head+tc.body); err != nil {
				t.Fatalf("write request: %v", err)
			}
			msg := requestMsg(t, awaitNext(t, res))
			assertNothingWithin(t, client, client, 300*time.Millisecond)
			if _, ok := findAnomaly(msg.Anomalies, anomalyProxyContinue); ok {
				t.Errorf("Anomalies = %+v, want no %s", msg.Anomalies, anomalyProxyContinue)
			}
		})
	}
}

// TestChannelNext_ExpectContinue_KeepAliveOnePerExchange covers Test Plan
// #6: on a keep-alive connection each buffered Expect request gets exactly
// one proxy 100 and carries exactly one ProxyContinue anomaly.
func TestChannelNext_ExpectContinue_KeepAliveOnePerExchange(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()
	l := New(server, "s", envelope.Send, WithRequestBodyMode(bufferAll))
	defer l.Close()
	br := bufio.NewReader(client)

	for i := 1; i <= 2; i++ {
		// A keep-alive request's Channel is yielded only after the Layer
		// parsed it, body included, so take it in the background.
		type exchange struct {
			ch layer.Channel
			r  nextResult
		}
		exch := make(chan exchange, 1)
		go func() {
			select {
			case ch, ok := <-l.Channels():
				if !ok {
					exch <- exchange{r: nextResult{err: io.EOF}}
					return
				}
				exch <- exchange{ch: ch, r: <-nextAsync(ch)}
			case <-time.After(10 * time.Second):
				exch <- exchange{r: nextResult{err: errors.New("no Channel yielded")}}
			}
		}()
		head := "POST /r" + strconv.Itoa(i) + " HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
		if _, err := io.WriteString(client, head); err != nil {
			t.Fatalf("request %d: write head: %v", i, err)
		}
		got, err := readContinueBytes(t, client, br, len(wantProxyContinue), 2*time.Second)
		if err != nil || string(got) != wantProxyContinue {
			t.Fatalf("request %d: client read %q (err %v), want %q", i, got, err, wantProxyContinue)
		}
		if _, err := io.WriteString(client, "hello"); err != nil {
			t.Fatalf("request %d: write body: %v", i, err)
		}
		var e exchange
		select {
		case e = <-exch:
		case <-time.After(15 * time.Second):
			t.Fatalf("request %d: Next did not return", i)
		}
		msg := requestMsg(t, e.r)
		ch := e.ch
		if n := countAnomaly(msg.Anomalies, anomalyProxyContinue); n != 1 {
			t.Errorf("request %d: ProxyContinue count = %d, want 1", i, n)
		}
		answerOK(t, ch)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := parser.ParseResponse(br)
		_ = client.SetReadDeadline(time.Time{})
		if err != nil {
			t.Fatalf("request %d: read response: %v", i, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: response status = %d, want 200 (exactly one 100 before it)", i, resp.StatusCode)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = ch.Close()
	}
}

// TestChannelNext_ExpectContinue_BodyTooLargeAfterProxyContinue covers
// Test Plan #7: a buffered body over max_body_size after the proxy's 100
// is refused with 413 as before, and the returned RequestHeadError carries
// both ProxyContinue and BodyTooLarge.
func TestChannelNext_ExpectContinue_BodyTooLargeAfterProxyContinue(t *testing.T) {
	SetRejectLingerTimeoutForTest(t, 200*time.Millisecond)
	client, _, res := expectLayer(t,
		WithRequestBodyMode(bufferAll),
		WithMaxBodySize(tooLargeMax),
		WithBodySpillThreshold(16<<10),
		WithBodySpillDir(t.TempDir()))
	body := tooLargeBody(2 * tooLargeMax)
	head := "POST /upload HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n"
	if _, err := io.WriteString(client, head); err != nil {
		t.Fatalf("write head: %v", err)
	}
	got, err := readContinueBytes(t, client, client, len(wantProxyContinue), 2*time.Second)
	if err != nil || string(got) != wantProxyContinue {
		t.Fatalf("client read %q (err %v), want %q", got, err, wantProxyContinue)
	}
	rest := sendAndRead(t, client, body)
	assert413(t, rest)

	rhe := asRequestHeadError(t, awaitNext(t, res).err)
	defer rhe.Release()
	if rhe.Reason != RequestBodyTooLarge {
		t.Errorf("Reason = %q, want %q", rhe.Reason, RequestBodyTooLarge)
	}
	if string(rhe.Raw) != head {
		t.Errorf("Raw = %q, want the header section %q", truncateForLog(rhe.Raw), head)
	}
	if a, ok := findAnomaly(rhe.Anomalies, anomalyProxyContinue); !ok || a.Detail != "HTTP/1.1 100 Continue" {
		t.Errorf("Anomalies = %+v, want %s with Detail %q", rhe.Anomalies, anomalyProxyContinue, "HTTP/1.1 100 Continue")
	}
	if _, ok := findAnomaly(rhe.Anomalies, envelope.AnomalyBodyTooLarge); !ok {
		t.Errorf("Anomalies = %+v, want %s", rhe.Anomalies, envelope.AnomalyBodyTooLarge)
	}
}

// TestChannelNext_ExpectContinue_ForwardTargetRefusedWithoutContinue
// guards decision 2: an unroutable plain-HTTP forward request is refused
// before the body-mode decision, so the client gets the refusal and never
// a proxy 100 first.
func TestChannelNext_ExpectContinue_ForwardTargetRefusedWithoutContinue(t *testing.T) {
	SetRejectLingerTimeoutForTest(t, 200*time.Millisecond)
	refusal := []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	resolve := func(string, string, parser.RawHeaders) (string, error) {
		return "", errors.New("no target")
	}
	client, _, res := expectLayer(t,
		WithRequestBodyMode(bufferAll),
		WithForwardTargetResolver(resolve, refusal))
	head := "POST /up HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
	got := sendAndRead(t, client, []byte(head))
	if !bytes.Equal(got, refusal) {
		t.Errorf("client read %q, want only the refusal %q (no 100 Continue first)", got, refusal)
	}
	rhe := asRequestHeadError(t, awaitNext(t, res).err)
	if rhe.Reason != RequestHeadForwardTargetInvalid {
		t.Errorf("Reason = %q, want %q", rhe.Reason, RequestHeadForwardTargetInvalid)
	}
}
