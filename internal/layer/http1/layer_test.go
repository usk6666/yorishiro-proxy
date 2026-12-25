package http1

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// testConn creates a pair of connected net.Conn for testing.
func testConn(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ch <- c
	}()

	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	return client, server
}

// --- Layer tests ---

func TestLayer_Channels_YieldsOneChannel(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-1", envelope.Send)
	defer l.Close()

	// USK-730: HTTP/1.x Layer yields one Channel per request-response
	// exchange (per RFC-001 §3.3 — Channel granularity is the logical
	// stream, not the connection). The auto-yielded initial Channel is
	// available immediately for back-compat single-shot consumers, with
	// the spawn loop yielding additional Channels lazily as more requests
	// arrive on the wire. We assert receipt of the initial here; for
	// keep-alive multi-exchange coverage see the mitm integration tests.
	ch := <-l.Channels()
	if ch == nil {
		t.Fatal("Channels() yielded nil before any request")
	}
}

// TestLayer_DetachStream_PreservesPostCRLFCRLFBytes verifies that bytes
// the bufio.Reader pre-read past the final \r\n\r\n of a 101 response
// remain available on the returned io.Reader. This is the contract
// WSLayer relies on: the first WebSocket frame has typically already
// hit the network by the time the proxy processes the 101 response.
func TestLayer_DetachStream_PreservesPostCRLFCRLFBytes(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-1", envelope.Receive)
	// NOTE: do not defer l.Close — the test exercises DetachStream's
	// ownership transfer, after which we close the conn manually.

	// Send a 101 response followed by a fake "WS frame" payload from
	// the upstream side. The HTTP/1.x parser should consume only the
	// header block; the bufio.Reader will buffer the remaining bytes.
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFRAMEBYTES"
	go func() {
		_, _ = client.Write([]byte(resp))
	}()

	ch := <-l.Channels()

	// Set currentStreamID for completeness (matches the keep-alive flow).
	ch.(*channel).currentStreamID = "req-1"
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if msg.Status != 101 {
		t.Errorf("Status = %d, want 101", msg.Status)
	}

	reader, _, _, err := l.DetachStream()
	if err != nil {
		t.Fatalf("DetachStream: %v", err)
	}
	if reader == nil {
		t.Fatal("DetachStream returned nil reader")
	}

	// The reader must yield "FRAMEBYTES" — those bytes were buffered by
	// the bufio.Reader past \r\n\r\n.
	got := make([]byte, len("FRAMEBYTES"))
	n, err := io.ReadFull(reader, got)
	if err != nil {
		t.Fatalf("ReadFull post-CRLFCRLF bytes: %v (read %d)", err, n)
	}
	if string(got) != "FRAMEBYTES" {
		t.Errorf("post-CRLFCRLF bytes = %q, want FRAMEBYTES", got)
	}

	// Layer.Close after detach must NOT close the underlying conn —
	// ownership transferred to the caller. Verify by writing to the
	// server side after Close and observing the client still reads.
	if err := l.Close(); err != nil {
		t.Errorf("Close-after-Detach = %v, want nil", err)
	}
	_, err = server.Write([]byte("post-detach"))
	if err != nil {
		t.Errorf("write to conn after Layer.Close (detached) failed: %v", err)
	}
	// Drain on the client side.
	got2 := make([]byte, len("post-detach"))
	if _, err := io.ReadFull(client, got2); err != nil {
		t.Errorf("client read after Close-after-Detach: %v", err)
	}
	if string(got2) != "post-detach" {
		t.Errorf("post-detach bytes = %q, want post-detach", got2)
	}

	// Now actually close the conn.
	_ = server.Close()
}

// TestLayer_DetachStream_SecondCallReturnsSentinel verifies that calling
// DetachStream twice returns a sentinel error (not panic, not silent
// success).
func TestLayer_DetachStream_SecondCallReturnsSentinel(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-1", envelope.Send)

	if _, _, _, err := l.DetachStream(); err != nil {
		t.Fatalf("first DetachStream: %v", err)
	}
	_, _, _, err := l.DetachStream()
	if err == nil {
		t.Fatal("second DetachStream: expected sentinel error, got nil")
	}
	if !strings.Contains(err.Error(), "already detached") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestLayer_CloseAfterDetach_DoesNotCloseConn verifies that Close after
// DetachStream is a no-op on the underlying conn (ownership transferred).
func TestLayer_CloseAfterDetach_DoesNotCloseConn(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()

	l := New(server, "stream-1", envelope.Send)

	if _, _, _, err := l.DetachStream(); err != nil {
		t.Fatalf("DetachStream: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}

	// The conn should still be writable.
	if _, err := server.Write([]byte("ok")); err != nil {
		t.Errorf("conn.Write after Layer.Close (detached) failed: %v", err)
	}
	server.Close()
}

// --- Streaming-body detach (USK-655) ---

// TestIsSSEResponse covers the canonical predicate.
func TestIsSSEResponse(t *testing.T) {
	tests := []struct {
		name string
		resp *parser.RawResponse
		want bool
	}{
		{name: "nil response", resp: nil, want: false},
		{name: "200 + text/event-stream", resp: &parser.RawResponse{StatusCode: 200, Headers: parser.RawHeaders{{Name: "Content-Type", Value: "text/event-stream"}}}, want: true},
		{name: "200 + text/event-stream;charset=utf-8", resp: &parser.RawResponse{StatusCode: 200, Headers: parser.RawHeaders{{Name: "Content-Type", Value: "text/event-stream;charset=utf-8"}}}, want: true},
		{name: "case-insensitive match", resp: &parser.RawResponse{StatusCode: 200, Headers: parser.RawHeaders{{Name: "content-type", Value: "Text/Event-Stream"}}}, want: true},
		{name: "206 still SSE (server's choice)", resp: &parser.RawResponse{StatusCode: 206, Headers: parser.RawHeaders{{Name: "Content-Type", Value: "text/event-stream"}}}, want: true},
		{name: "404 + event-stream rejected", resp: &parser.RawResponse{StatusCode: 404, Headers: parser.RawHeaders{{Name: "Content-Type", Value: "text/event-stream"}}}, want: false},
		{name: "200 + text/plain rejected", resp: &parser.RawResponse{StatusCode: 200, Headers: parser.RawHeaders{{Name: "Content-Type", Value: "text/plain"}}}, want: false},
		{name: "200 + no Content-Type rejected", resp: &parser.RawResponse{StatusCode: 200}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSSEResponse(tt.resp); got != tt.want {
				t.Errorf("IsSSEResponse = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestLayer_StreamingResponseDetect_BypassesBodyDrain verifies that when
// the predicate matches, Channel.Next returns the response Envelope with
// an empty body and DetachStreamingBody yields the still-pending body
// reader (which the swap orchestrator will hand to sse.Wrap).
func TestLayer_StreamingResponseDetect_BypassesBodyDrain(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()

	l := New(server, "stream-1", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))

	// Headers + the start of an SSE body. The body intentionally has no
	// terminator so any reader that tries to drain it would block.
	resp := "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n" +
		"event: ping\ndata: 1\n\n"
	go func() {
		_, _ = client.Write([]byte(resp))
	}()

	ch := <-l.Channels()
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if msg.Status != 200 {
		t.Errorf("Status = %d, want 200", msg.Status)
	}
	if len(msg.Body) != 0 || msg.BodyBuffer != nil {
		t.Errorf("body should not be drained; got Body=%q BodyBuffer=%v", msg.Body, msg.BodyBuffer)
	}

	body, err := l.DetachStreamingBody()
	if err != nil {
		t.Fatalf("DetachStreamingBody: %v", err)
	}
	defer body.Close()

	got := make([]byte, len("event: ping\ndata: 1\n\n"))
	if _, err := io.ReadFull(body, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "event: ping\ndata: 1\n\n" {
		t.Errorf("body = %q, want SSE event prefix", got)
	}
}

// TestLayer_StreamingResponseDetect_NotMatched_DrainsNormally verifies
// that a non-matching response (e.g. text/plain) still gets its body
// drained as usual — the detect option is opt-in per response.
func TestLayer_StreamingResponseDetect_NotMatched_DrainsNormally(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-1", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))
	defer l.Close()

	resp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
	go func() {
		_, _ = client.Write([]byte(resp))
		_ = client.Close()
	}()

	ch := <-l.Channels()
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if string(msg.Body) != "hello" {
		t.Errorf("Body = %q, want hello (drained normally)", msg.Body)
	}
	if _, err := l.DetachStreamingBody(); err == nil {
		t.Error("DetachStreamingBody should error when predicate did not match")
	}
}

// TestLayer_DetachStreamingBody_BeforeNext_Errors verifies the precondition.
func TestLayer_DetachStreamingBody_BeforeNext_Errors(t *testing.T) {
	_, server := testConn(t)
	defer server.Close()

	l := New(server, "stream-1", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))
	defer l.Close()

	if _, err := l.DetachStreamingBody(); err == nil {
		t.Error("DetachStreamingBody before Next should error")
	}
}

// TestLayer_DetachStreamingBody_AfterDetachStream_Errors verifies that the
// two detach paths are mutually exclusive.
func TestLayer_DetachStreamingBody_AfterDetachStream_Errors(t *testing.T) {
	_, server := testConn(t)
	defer server.Close()

	l := New(server, "stream-1", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))

	if _, _, _, err := l.DetachStream(); err != nil {
		t.Fatalf("DetachStream: %v", err)
	}
	if _, err := l.DetachStreamingBody(); err == nil {
		t.Error("DetachStreamingBody after DetachStream should error")
	}
}

// TestLayer_StreamingBody_Close_ClosesConn verifies that closing the
// io.ReadCloser returned by DetachStreamingBody closes the underlying
// connection (ownership transfer parity with DetachStream).
func TestLayer_StreamingBody_Close_ClosesConn(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()

	l := New(server, "stream-1", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))

	resp := "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nx"
	go func() { _, _ = client.Write([]byte(resp)) }()

	ch := <-l.Channels()
	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("Next: %v", err)
	}
	body, err := l.DetachStreamingBody()
	if err != nil {
		t.Fatalf("DetachStreamingBody: %v", err)
	}
	if err := body.Close(); err != nil {
		t.Errorf("body.Close: %v", err)
	}
	// After body.Close, the server side conn is closed; reading from
	// the client side returns EOF (or a connection-closed error).
	if _, err := server.Write([]byte("post-close")); err == nil {
		t.Error("expected error writing to closed conn after body.Close")
	}
}

// TestLayer_StreamingResponseDetect_ChunkedTE_BodyIsDechunked verifies the
// USK-883 fix: when the upstream uses Transfer-Encoding: chunked, the body
// reader handed to the streaming consumer via DetachStreamingBody must be
// the chunked-decoded reader (rawResp.Body), not the raw bufio.Reader over
// the wire. Otherwise chunk-size lines (e.g. "D\r\n", "F\r\n", "9A\r\n")
// leak into the consumer as if they were body bytes — surfacing as a
// hex-length prefix on small SSE events.
func TestLayer_StreamingResponseDetect_ChunkedTE_BodyIsDechunked(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()

	l := New(server, "stream-chunked-sse", envelope.Receive,
		WithStreamingResponseDetect(IsSSEResponse))

	// Build a chunked SSE response. Each SSE event is sent as a single
	// HTTP/1.1 chunk: <hex-size>\r\n<event-bytes>\r\n. The decoded body
	// must contain only the event payloads, with no chunk-size lines.
	events := []string{
		"retry: 5000\n\n",      // 13 bytes → "D"
		": keepalive\n\n",      // 13 bytes → "D"
		":ok\n\n",              // 5  bytes → "5"
		"event: message\n\n",   // 15 bytes → "F"
		"id: abc\ndata: x\n\n", // 16 bytes → "10"
	}

	var chunked bytes.Buffer
	for _, e := range events {
		chunked.WriteString(fmt.Sprintf("%X\r\n%s\r\n", len(e), e))
	}
	// terminating zero-size chunk
	chunked.WriteString("0\r\n\r\n")

	resp := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/event-stream\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"\r\n" +
		chunked.String()

	go func() {
		_, _ = client.Write([]byte(resp))
		_ = client.Close()
	}()

	ch := <-l.Channels()
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	msg := env.Message.(*envelope.HTTPMessage)
	if msg.Status != 200 {
		t.Errorf("Status = %d, want 200", msg.Status)
	}
	if len(msg.Body) != 0 || msg.BodyBuffer != nil {
		t.Errorf("streaming response body should not be drained; got Body=%q BodyBuffer=%v",
			msg.Body, msg.BodyBuffer)
	}

	body, err := l.DetachStreamingBody()
	if err != nil {
		t.Fatalf("DetachStreamingBody: %v", err)
	}
	defer body.Close()

	got, err := io.ReadAll(body)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAll: %v", err)
	}

	// Expected: concatenated events with no chunk framing in between.
	var want bytes.Buffer
	for _, e := range events {
		want.WriteString(e)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Errorf("streaming body mismatch:\n got=%q\nwant=%q", got, want.Bytes())
	}

	// Direct regression check: the literal hex-size strings must NOT
	// appear at the start of any decoded line.
	for _, hex := range []string{"D\n", "5\n", "F\n", "10\n", "0\n"} {
		// They MAY appear inside data payloads in some general scenario,
		// but for our specific event set above they must not appear at
		// the start of the decoded body or immediately after a "\n\n"
		// boundary.
		idx := 0
		for {
			i := bytes.Index(got[idx:], []byte(hex))
			if i < 0 {
				break
			}
			abs := idx + i
			if abs == 0 || (abs >= 2 && got[abs-2] == '\n' && got[abs-1] == '\n') {
				t.Errorf("hex chunk-size prefix %q leaked into decoded body at offset %d (got=%q)",
					hex, abs, got)
				break
			}
			idx = abs + 1
		}
	}
}

// --- Channel.Next() tests ---

func TestChannel_NextRequest(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "conn-1", envelope.Send, WithScheme("https"))
	defer l.Close()

	// Write a request from the client side.
	req := "GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
	go func() {
		client.Write([]byte(req))
		client.Close()
	}()

	ch := <-l.Channels()
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	msg, ok := env.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("expected *HTTPMessage, got %T", env.Message)
	}

	// Verify request fields.
	if msg.Method != "GET" {
		t.Errorf("Method = %q, want GET", msg.Method)
	}
	if msg.Path != "/path" {
		t.Errorf("Path = %q, want /path", msg.Path)
	}
	if msg.RawQuery != "q=1" {
		t.Errorf("RawQuery = %q, want q=1", msg.RawQuery)
	}
	if msg.Authority != "example.com" {
		t.Errorf("Authority = %q, want example.com", msg.Authority)
	}
	if msg.Scheme != "https" {
		t.Errorf("Scheme = %q, want https", msg.Scheme)
	}
	if string(msg.Body) != "hello" {
		t.Errorf("Body = %q, want hello", string(msg.Body))
	}

	// Verify envelope fields.
	if env.Protocol != envelope.ProtocolHTTP {
		t.Errorf("Protocol = %q, want http", env.Protocol)
	}
	if env.Direction != envelope.Send {
		t.Errorf("Direction = %v, want Send", env.Direction)
	}
	if env.Sequence != 0 {
		t.Errorf("Sequence = %d, want 0", env.Sequence)
	}
	if env.StreamID == "" {
		t.Error("StreamID is empty")
	}
	if env.FlowID == "" {
		t.Error("FlowID is empty")
	}
	if len(env.Raw) == 0 {
		t.Error("Raw is empty")
	}

	// USK-773: Raw is the complete wire snapshot — header section + on-wire
	// body section. For Content-Length=5 "hello" the body bytes appear
	// verbatim after the header CRLFCRLF terminator.
	if !bytes.Contains(env.Raw, []byte("hello")) {
		t.Error("Raw should contain on-wire body bytes (USK-773)")
	}
	if !bytes.Contains(env.Raw, []byte("GET /path")) {
		t.Error("Raw should contain request line")
	}
	// Wire-fidelity check: Raw must match request bytes exactly.
	if string(env.Raw) != req {
		t.Errorf("Raw wire-fidelity mismatch:\n got=%q\nwant=%q", string(env.Raw), req)
	}

	// Verify Channel.StreamID() is connection-level.
	if ch.StreamID() != "conn-1" {
		t.Errorf("Channel.StreamID() = %q, want conn-1", ch.StreamID())
	}

	// Next call should return EOF (client closed).
	_, err = ch.Next(context.Background())
	if err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestChannel_NextResponse(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()

	// Write a response from the "upstream" side.
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	go func() {
		client.Write([]byte(resp))
		client.Close()
	}()

	ch := <-l.Channels()

	// Set currentStreamID as Session would (via previous request).
	ch.(*channel).currentStreamID = "stream-req-1"
	ch.(*channel).sequence = 0

	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	msg := env.Message.(*envelope.HTTPMessage)
	if msg.Status != 200 {
		t.Errorf("Status = %d, want 200", msg.Status)
	}
	if msg.StatusReason != "OK" {
		t.Errorf("StatusReason = %q, want OK", msg.StatusReason)
	}
	if string(msg.Body) != "ok" {
		t.Errorf("Body = %q, want ok", string(msg.Body))
	}
	if env.Direction != envelope.Receive {
		t.Errorf("Direction = %v, want Receive", env.Direction)
	}
	if env.Sequence != 1 {
		t.Errorf("Sequence = %d, want 1", env.Sequence)
	}
}

func TestChannel_KeepAlive_MultipleRequests(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "conn-1", envelope.Send)
	defer l.Close()

	// Write two keep-alive requests.
	reqs := "GET /first HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" +
		"GET /second HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
	go func() {
		client.Write([]byte(reqs))
		// USK-1229: keep reading the responses (the first request must be
		// answered for the second to be parsed).
		_, _ = io.Copy(io.Discard, client)
	}()

	// USK-730: per-exchange Channel — each keep-alive request yields its
	// own Channel via Channels(). The spawn loop waits for the previous
	// Channel's termDone before parsing the next request to keep the
	// bufio.Reader and conn access strictly sequential with the consumer's
	// session. In production, session.RunSession's deferred client.Close
	// fires markTerminated; tests must call ch.Close() explicitly.
	ch1 := <-l.Channels()
	env1, err := ch1.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	msg1 := env1.Message.(*envelope.HTTPMessage)
	if msg1.Path != "/first" {
		t.Errorf("Path = %q, want /first", msg1.Path)
	}
	answerOK(t, ch1)
	_ = ch1.Close()

	ch2 := <-l.Channels()
	env2, err := ch2.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	msg2 := env2.Message.(*envelope.HTTPMessage)
	if msg2.Path != "/second" {
		t.Errorf("Path = %q, want /second", msg2.Path)
	}
	_ = ch2.Close()

	if env1.StreamID == env2.StreamID {
		t.Error("keep-alive requests should have different StreamIDs")
	}

	// Per-exchange Channels reset Sequence to 0 for each request.
	if env1.Sequence != 0 || env2.Sequence != 0 {
		t.Errorf("Sequences = (%d, %d), want (0, 0)", env1.Sequence, env2.Sequence)
	}
}

func TestChannel_ConnectionClose_ReturnsEOF(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "conn-1", envelope.Send)
	defer l.Close()

	// Write request with Connection: close.
	req := "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	go func() {
		client.Write([]byte(req))
	}()

	ch := <-l.Channels()

	_, err := ch.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Next call should return EOF due to Connection: close.
	_, err = ch.Next(context.Background())
	if err != io.EOF {
		t.Fatalf("expected io.EOF after Connection: close, got %v", err)
	}
}

func TestChannel_Anomaly_Detection(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "conn-1", envelope.Send)
	defer l.Close()

	// Write a request with both Content-Length and Transfer-Encoding (CLTE anomaly).
	req := "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	go func() {
		client.Write([]byte(req))
		client.Close()
	}()

	ch := <-l.Channels()
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	msg := env.Message.(*envelope.HTTPMessage)
	if len(msg.Anomalies) == 0 {
		t.Fatal("expected anomalies for CLTE request")
	}

	found := false
	for _, a := range msg.Anomalies {
		if a.Type == envelope.AnomalyCLTE {
			found = true
		}
	}
	if !found {
		t.Errorf("expected CLTE anomaly, got %v", msg.Anomalies)
	}
}

// --- Channel.Send() tests ---

func TestChannel_Send_ZeroCopyPath(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	// Build an envelope as if Next() produced it.
	rawBytes := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	body := []byte("hello")

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawBytes,
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
			},
			Body: body,
		},
		Opaque: &opaqueHTTP1{
			rawReq: &parser.RawRequest{
				Method:     "GET",
				RequestURI: "/",
				Proto:      "HTTP/1.1",
				Headers:    parser.RawHeaders{{Name: "Host", Value: "example.com"}},
				RawBytes:   rawBytes,
				WireHead:   rawBytes,
			},
			origKV: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
			},
			origBody: body,
		},
	}
	snapLine(env)

	// Create a channel that writes to the server side.
	l := New(server, "conn-1", envelope.Receive) // Receive direction → Send() writes requests
	defer l.Close()
	ch := <-l.Channels()

	// Read from the other side in a goroutine.
	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close() // signal EOF to reader

	result := <-resultCh
	expected := string(rawBytes) + string(body)
	if string(result) != expected {
		t.Errorf("got:\n%s\nwant:\n%s", string(result), expected)
	}
}

func TestChannel_Send_HeaderPatchPath(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rawBytes := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom:  original-with-ows \r\n\r\n")
	body := []byte("hello")

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawBytes,
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "X-Custom", Value: "original-with-ows"},
				{Name: "X-New", Value: "added"},
			},
			Body: body,
		},
		Opaque: &opaqueHTTP1{
			rawReq: &parser.RawRequest{
				Method:     "GET",
				RequestURI: "/",
				Proto:      "HTTP/1.1",
				Headers: parser.RawHeaders{
					{Name: "Host", Value: "example.com"},
					{Name: "X-Custom", Value: "original-with-ows", RawValue: "  original-with-ows "},
				},
				RawBytes: rawBytes,
				WireHead: rawBytes,
			},
			origKV: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "X-Custom", Value: "original-with-ows"},
			},
			origBody: body,
		},
	}
	snapLine(env)

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := string(<-resultCh)

	// OWS should be preserved for X-Custom (value unchanged).
	if !strings.Contains(result, "X-Custom:  original-with-ows ") {
		t.Errorf("OWS not preserved: %s", result)
	}
	// New header should be added with standard spacing.
	if !strings.Contains(result, "X-New: added") {
		t.Errorf("new header not added: %s", result)
	}
	// Body should follow headers.
	if !strings.HasSuffix(result, "\r\n\r\nhello") {
		t.Errorf("body not at end: %s", result)
	}
}

func TestChannel_Send_SyntheticPath(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	// Envelope without Opaque — synthetic fallback.
	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method:    "POST",
			Path:      "/api/test",
			RawQuery:  "v=1",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Type", Value: "application/json"},
			},
			Body: []byte(`{"key":"value"}`),
		},
	}

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := string(<-resultCh)

	// Should have a valid request line.
	if !strings.HasPrefix(result, "POST /api/test?v=1 HTTP/1.1\r\n") {
		t.Errorf("unexpected request line: %s", result)
	}
	// Should have Content-Length auto-set.
	if !strings.Contains(result, "Content-Length: 15") {
		t.Errorf("Content-Length not auto-set: %s", result)
	}
	// Body should be present.
	if !strings.Contains(result, `{"key":"value"}`) {
		t.Errorf("body missing: %s", result)
	}
}

func TestChannel_Send_SyntheticResponse(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	env := &envelope.Envelope{
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status:       404,
			StatusReason: "Not Found",
			Headers: []envelope.KeyValue{
				{Name: "Content-Type", Value: "text/plain"},
			},
			Body: []byte("not found"),
		},
	}

	l := New(server, "conn-1", envelope.Send) // Send direction → Send() writes responses
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := string(<-resultCh)

	if !strings.HasPrefix(result, "HTTP/1.1 404 Not Found\r\n") {
		t.Errorf("unexpected status line: %s", result)
	}
	if !strings.Contains(result, "Content-Length: 9") {
		t.Errorf("Content-Length not auto-set: %s", result)
	}
	if !strings.HasSuffix(result, "not found") {
		t.Errorf("body missing: %s", result)
	}
}

// --- applyHeaderPatch tests ---

func TestApplyHeaderPatch_Unchanged(t *testing.T) {
	origKV := []envelope.KeyValue{
		{Name: "Host", Value: "example.com"},
		{Name: "Accept", Value: "*/*"},
	}
	raw := parser.RawHeaders{
		{Name: "Host", Value: "example.com", RawValue: " example.com"},
		{Name: "Accept", Value: "*/*", RawValue: "  */*  "},
	}

	result := applyHeaderPatch(origKV, origKV, raw)

	if len(result) != 2 {
		t.Fatalf("expected 2 headers, got %d", len(result))
	}
	// RawValue should be preserved (OWS preserved).
	if result[0].RawValue != " example.com" {
		t.Errorf("Host RawValue = %q, want \" example.com\"", result[0].RawValue)
	}
	if result[1].RawValue != "  */*  " {
		t.Errorf("Accept RawValue = %q, want \"  */*  \"", result[1].RawValue)
	}
}

func TestApplyHeaderPatch_ValueChanged(t *testing.T) {
	origKV := []envelope.KeyValue{
		{Name: "Host", Value: "old.com"},
	}
	newKV := []envelope.KeyValue{
		{Name: "Host", Value: "new.com"},
	}
	raw := parser.RawHeaders{
		{Name: "Host", Value: "old.com", RawValue: "  old.com  "},
	}

	result := applyHeaderPatch(origKV, newKV, raw)

	if result[0].Value != "new.com" {
		t.Errorf("Value = %q, want new.com", result[0].Value)
	}
	// RawValue should be cleared when value changes.
	if result[0].RawValue != "" {
		t.Errorf("RawValue = %q, want empty", result[0].RawValue)
	}
}

func TestApplyHeaderPatch_HeaderAdded(t *testing.T) {
	origKV := []envelope.KeyValue{
		{Name: "Host", Value: "example.com"},
	}
	newKV := []envelope.KeyValue{
		{Name: "Host", Value: "example.com"},
		{Name: "X-New", Value: "added"},
	}
	raw := parser.RawHeaders{
		{Name: "Host", Value: "example.com"},
	}

	result := applyHeaderPatch(origKV, newKV, raw)

	if len(result) != 2 {
		t.Fatalf("expected 2 headers, got %d", len(result))
	}
	if result[1].Name != "X-New" || result[1].Value != "added" {
		t.Errorf("added header = %+v", result[1])
	}
}

func TestApplyHeaderPatch_HeaderRemoved(t *testing.T) {
	origKV := []envelope.KeyValue{
		{Name: "Host", Value: "example.com"},
		{Name: "X-Remove", Value: "bye"},
	}
	newKV := []envelope.KeyValue{
		{Name: "Host", Value: "example.com"},
	}
	raw := parser.RawHeaders{
		{Name: "Host", Value: "example.com"},
		{Name: "X-Remove", Value: "bye"},
	}

	result := applyHeaderPatch(origKV, newKV, raw)

	if len(result) != 1 {
		t.Fatalf("expected 1 header, got %d", len(result))
	}
	if result[0].Name != "Host" {
		t.Errorf("remaining header = %s", result[0].Name)
	}
}

// --- Helper function tests ---

func TestReadBodyWithThreshold_SmallBody(t *testing.T) {
	r := strings.NewReader("hello world")
	bb, body, err := readBodyWithThreshold(r, r, "", 1024, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if bb != nil {
		t.Error("expected nil BodyBuffer for small body")
	}
	if string(body) != "hello world" {
		t.Errorf("body = %q, want hello world", string(body))
	}
}

func TestReadBodyWithThreshold_NilReader(t *testing.T) {
	bb, body, err := readBodyWithThreshold(nil, nil, "", 1024, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		t.Errorf("expected nil body, got %v", body)
	}
	if bb != nil {
		t.Error("expected nil BodyBuffer")
	}
}

func TestReadBodyWithThreshold_EmptyBody(t *testing.T) {
	r := strings.NewReader("")
	bb, body, err := readBodyWithThreshold(r, r, "", 1024, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if bb != nil {
		t.Error("expected nil BodyBuffer for empty body")
	}
	if len(body) != 0 {
		t.Errorf("body = %v, want empty", body)
	}
}

// TestReadBodyWithThreshold_LargeBodyReturnsBuffer verifies that a body
// exceeding the spill threshold is returned as a file-backed BodyBuffer
// with msg.Body == nil.
func TestReadBodyWithThreshold_LargeBodyReturnsBuffer(t *testing.T) {
	const threshold = 64
	payload := bytes.Repeat([]byte("A"), threshold+1024)
	r := bytes.NewReader(payload)

	bb, body, err := readBodyWithThreshold(r, r, "", threshold, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if bb == nil {
		t.Fatal("expected non-nil BodyBuffer for large body")
	}
	defer func() { _ = bb.Release() }()
	if body != nil {
		t.Errorf("expected nil body (buffer-backed), got %d bytes", len(body))
	}
	if got := bb.Len(); got != int64(len(payload)) {
		t.Errorf("BodyBuffer.Len() = %d, want %d", got, len(payload))
	}
	if !bb.IsFileBacked() {
		t.Error("expected file-backed BodyBuffer after overflow")
	}
}

// TestReadBodyWithThreshold_MaxBodyExceeded verifies that a body exceeding
// maxBody surfaces as *layer.StreamError with ErrorInternalError.
func TestReadBodyWithThreshold_MaxBodyExceeded(t *testing.T) {
	const threshold = 64
	const maxBody = 128
	payload := bytes.Repeat([]byte("A"), maxBody+1024)
	r := bytes.NewReader(payload)

	bb, body, err := readBodyWithThreshold(r, r, "", threshold, maxBody)
	if err == nil {
		t.Fatal("expected error for oversize body")
	}
	if bb != nil {
		t.Error("expected nil BodyBuffer on error path")
	}
	if body != nil {
		t.Error("expected nil body on error path")
	}
	var se *layer.StreamError
	if !errors.As(err, &se) {
		t.Fatalf("expected *layer.StreamError, got %T: %v", err, err)
	}
	if se.Code != layer.ErrorInternalError {
		t.Errorf("StreamError.Code = %v, want ErrorInternalError", se.Code)
	}
}

// TestReadBodyWithThreshold_MaxBodyExceededBelowThreshold verifies that a
// body over maxBody is refused even when the spill threshold is larger than
// maxBody and the body ends before the in-memory read fills (USK-1422
// review F-1), and that a body of exactly maxBody is still accepted.
func TestReadBodyWithThreshold_MaxBodyExceededBelowThreshold(t *testing.T) {
	const maxBody = 128
	const threshold = 4 * maxBody

	payload := bytes.Repeat([]byte("A"), 2*maxBody)
	r := bytes.NewReader(payload)
	bb, body, err := readBodyWithThreshold(r, r, "", threshold, maxBody)
	var tooLarge *bodyTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("err = %T %v, want *bodyTooLargeError (bb=%v, body=%d bytes)", err, err, bb != nil, len(body))
	}
	defer tooLarge.release()
	if !bytes.Equal(tooLarge.body, payload[:maxBody]) {
		t.Errorf("tooLarge.body = %d bytes, want the leading %d bytes", len(tooLarge.body), maxBody)
	}

	exact := bytes.Repeat([]byte("B"), maxBody)
	r = bytes.NewReader(exact)
	bb, body, err = readBodyWithThreshold(r, r, "", threshold, maxBody)
	if err != nil {
		t.Fatalf("exactly maxBody: err = %v, want nil", err)
	}
	if bb != nil {
		defer func() { _ = bb.Release() }()
	}
	if !bytes.Equal(bytesOf(t, body, bb), exact) {
		t.Errorf("exactly maxBody: body = %d bytes, want %d", len(body), maxBody)
	}
}

func TestExtractStatusReason(t *testing.T) {
	tests := []struct {
		status string
		want   string
	}{
		{"200 OK", "OK"},
		{"404 Not Found", "Not Found"},
		{"500", ""},
		{"", ""},
	}
	for _, tt := range tests {
		got := extractStatusReason(tt.status)
		if got != tt.want {
			t.Errorf("extractStatusReason(%q) = %q, want %q", tt.status, got, tt.want)
		}
	}
}

func TestParseRequestURI(t *testing.T) {
	tests := []struct {
		uri       string
		host      string
		wantPath  string
		wantQuery string
		wantAuth  string
	}{
		{"/path?q=1", "example.com", "/path", "q=1", "example.com"},
		{"/", "example.com", "/", "", "example.com"},
		{"*", "example.com", "*", "", "example.com"},
		{"http://example.com/abs?k=v", "", "/abs", "k=v", "example.com"},

		// USK-1139: the path is the request-target exactly as on the wire —
		// percent-encoding is never decoded — split at the first '?' the
		// same way the HTTP/2 assembler splits :path.
		{"/check_uuid/https%3A%2F%2Fsync.example%2Fsetuid%3Fa%3D1?q=x%3Ay", "example.com",
			"/check_uuid/https%3A%2F%2Fsync.example%2Fsetuid%3Fa%3D1", "q=x%3Ay", "example.com"},
		{"/a%3Fb?x=1", "example.com", "/a%3Fb", "x=1", "example.com"},
		{"/a%2Fb", "example.com", "/a%2Fb", "", "example.com"},
		{"/%61dmin", "example.com", "/%61dmin", "", "example.com"},
		{"/a%20b", "example.com", "/a%20b", "", "example.com"},
		{"/a%zz?x=1", "example.com", "/a%zz", "x=1", "example.com"},
		{"/a%", "example.com", "/a%", "", "example.com"},
		{"/{{7*7}}", "example.com", "/{{7*7}}", "", "example.com"},
		{"/caf\xc3\xa9", "example.com", "/caf\xc3\xa9", "", "example.com"},
		{"/a#b?c", "example.com", "/a#b", "c", "example.com"},
		{"//foo/bar", "example.com", "//foo/bar", "", "example.com"},
		{"/p?a?b", "example.com", "/p", "a?b", "example.com"},
		// Absolute-form: authority from the URI, raw remainder split at '?'.
		{"http://example.com/a%3Fb%2Fc?k=v", "", "/a%3Fb%2Fc", "k=v", "example.com"},
		{"http://example.com/a%zz?k=v", "", "/a%zz", "k=v", "example.com"},
		{"http://user@example.com/p%20q", "", "/p%20q", "", "example.com"},
		{"http://example.com/p", "other.example", "/p", "", "other.example"},
		{"http://example.com", "", "", "", "example.com"},
		{"http://example.com?x=1", "", "", "x=1", "example.com"},

		// Characterization (unchanged by USK-1139): authority-form and
		// garbage targets keep the pre-existing fallback.
		{"example.com:443", "example.com:443", "", "", "example.com:443"},
		{"abc", "example.com", "abc", "", "example.com"},
		{"abc?x=1", "example.com", "abc?x=1", "", "example.com"},
		{"", "example.com", "", "", "example.com"},
	}
	for _, tt := range tests {
		headers := parser.RawHeaders{}
		if tt.host != "" {
			headers = parser.RawHeaders{{Name: "Host", Value: tt.host}}
		}
		path, query, auth := parseRequestURI(tt.uri, headers)
		if path != tt.wantPath || query != tt.wantQuery || auth != tt.wantAuth {
			t.Errorf("parseRequestURI(%q, host=%q) = (%q, %q, %q), want (%q, %q, %q)",
				tt.uri, tt.host, path, query, auth, tt.wantPath, tt.wantQuery, tt.wantAuth)
		}
	}
}

func TestConvertAnomalies(t *testing.T) {
	parserAnomalies := []parser.Anomaly{
		{Type: parser.AnomalyCLTE, Detail: "both CL and TE present"},
	}
	result := convertAnomalies(parserAnomalies)
	if len(result) != 1 {
		t.Fatalf("expected 1 anomaly, got %d", len(result))
	}
	if result[0].Type != envelope.AnomalyCLTE {
		t.Errorf("Type = %q, want CLTE", result[0].Type)
	}
	if result[0].Detail != "both CL and TE present" {
		t.Errorf("Detail = %q", result[0].Detail)
	}
}

func TestConvertAnomalies_Nil(t *testing.T) {
	result := convertAnomalies(nil)
	if result != nil {
		t.Errorf("expected nil, got %v", result)
	}
}

func TestKvEqual(t *testing.T) {
	a := []envelope.KeyValue{{Name: "Host", Value: "a.com"}}
	b := []envelope.KeyValue{{Name: "Host", Value: "a.com"}}
	if !kvEqual(a, b) {
		t.Error("expected equal")
	}

	c := []envelope.KeyValue{{Name: "Host", Value: "b.com"}}
	if kvEqual(a, c) {
		t.Error("expected not equal")
	}
}

func TestIsBodyChanged(t *testing.T) {
	// Shared BodyBuffer for buffer-backed cases. Retained so the test can
	// observe both "unchanged buffer-backed" and "buffer cleared" semantics
	// without disturbing the buffer state. Released at test end.
	origBB := bodybuf.NewMemory([]byte("buffered-body"))
	defer func() { _ = origBB.Release() }()

	tests := []struct {
		name     string
		msg      *envelope.HTTPMessage
		opaque   *opaqueHTTP1
		expected bool
	}{
		{
			name:     "both nil (no body)",
			msg:      &envelope.HTTPMessage{},
			opaque:   &opaqueHTTP1{},
			expected: false,
		},
		{
			name:     "memory body unchanged",
			msg:      &envelope.HTTPMessage{Body: []byte("same")},
			opaque:   &opaqueHTTP1{origBody: []byte("same")},
			expected: false,
		},
		{
			name:     "memory body changed",
			msg:      &envelope.HTTPMessage{Body: []byte("new")},
			opaque:   &opaqueHTTP1{origBody: []byte("old")},
			expected: true,
		},
		{
			name:     "body set where there was none",
			msg:      &envelope.HTTPMessage{Body: []byte("new")},
			opaque:   &opaqueHTTP1{origBody: nil},
			expected: true,
		},
		{
			name:     "body cleared",
			msg:      &envelope.HTTPMessage{Body: nil},
			opaque:   &opaqueHTTP1{origBody: []byte("old")},
			expected: true,
		},
		{
			name:     "buffer-backed unchanged (same pointer)",
			msg:      &envelope.HTTPMessage{BodyBuffer: origBB},
			opaque:   &opaqueHTTP1{origBodyBuffer: origBB},
			expected: false,
		},
		{
			name:     "buffer replaced by different pointer",
			msg:      &envelope.HTTPMessage{BodyBuffer: bodybuf.NewMemory([]byte("other"))},
			opaque:   &opaqueHTTP1{origBodyBuffer: origBB},
			expected: true,
		},
		{
			name:     "buffer dropped to nil (body cleared)",
			msg:      &envelope.HTTPMessage{},
			opaque:   &opaqueHTTP1{origBodyBuffer: origBB},
			expected: true,
		},
		{
			name:     "buffer materialized into Body",
			msg:      &envelope.HTTPMessage{Body: []byte("materialized"), BodyBuffer: origBB},
			opaque:   &opaqueHTTP1{origBodyBuffer: origBB},
			expected: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isBodyChanged(tt.msg, tt.opaque)
			if got != tt.expected {
				t.Errorf("isBodyChanged() = %v, want %v", got, tt.expected)
			}
			// Clean up per-case temporaries (the "other" buffer).
			if tt.msg.BodyBuffer != nil && tt.msg.BodyBuffer != origBB {
				_ = tt.msg.BodyBuffer.Release()
			}
		})
	}
}

// --- Serialize tests ---

func TestSerializeRequestHeader(t *testing.T) {
	req := &parser.RawRequest{
		Method:     "GET",
		RequestURI: "/test",
		Proto:      "HTTP/1.1",
		Headers: parser.RawHeaders{
			{Name: "Host", Value: "example.com"},
			{Name: "X-OWS", Value: "trimmed", RawValue: "  trimmed  "},
		},
	}
	result := string(serializeRequestHeader(req))
	expected := "GET /test HTTP/1.1\r\nHost: example.com\r\nX-OWS:  trimmed  \r\n\r\n"
	if result != expected {
		t.Errorf("got:\n%q\nwant:\n%q", result, expected)
	}
}

func TestSerializeResponseHeader(t *testing.T) {
	resp := &parser.RawResponse{
		Proto:      "HTTP/1.1",
		StatusCode: 200,
		Status:     "200 OK",
		Headers: parser.RawHeaders{
			{Name: "Content-Length", Value: "0"},
		},
	}
	result := string(serializeResponseHeader(resp))
	expected := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	if result != expected {
		t.Errorf("got:\n%q\nwant:\n%q", result, expected)
	}
}

func TestStatusText(t *testing.T) {
	tests := []struct {
		code int
		want string
	}{
		{200, "OK"},
		{404, "Not Found"},
		{500, "Internal Server Error"},
		{999, ""},
	}
	for _, tt := range tests {
		got := statusText(tt.code)
		if got != tt.want {
			t.Errorf("statusText(%d) = %q, want %q", tt.code, got, tt.want)
		}
	}
}

// --- BodyBuffer Send tests (USK-631) ---

// TestChannel_Send_BodyBufferUnchanged_ZeroCopy verifies that an envelope
// whose BodyBuffer was populated at Next time and never mutated takes the
// zero-copy RawBytes fast path — the buffer content is NOT re-materialized
// through writeBody because RawBytes already includes it.
func TestChannel_Send_BodyBufferUnchanged_ZeroCopy(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	// Construct an envelope where Body is nil but BodyBuffer holds the
	// content. RawBytes is the headers-only block (matching parser output);
	// writeBody streams the BodyBuffer contents separately.
	rawBytes := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n")
	bb := bodybuf.NewMemory([]byte("hello"))

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawBytes,
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Length", Value: "5"},
			},
			BodyBuffer: bb,
		},
		Opaque: &opaqueHTTP1{
			rawReq: &parser.RawRequest{
				Method:     "GET",
				RequestURI: "/",
				Proto:      "HTTP/1.1",
				Headers: parser.RawHeaders{
					{Name: "Host", Value: "example.com"},
					{Name: "Content-Length", Value: "5"},
				},
				RawBytes: rawBytes,
				WireHead: rawBytes,
			},
			origKV: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Length", Value: "5"},
			},
			origBody:       nil,
			origBodyBuffer: bb,
		},
	}
	snapLine(env)

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := <-resultCh
	// Zero-copy writes RawBytes (headers-only) + BodyBuffer contents.
	expected := string(rawBytes) + "hello"
	if string(result) != expected {
		t.Errorf("zero-copy output mismatch:\ngot:  %q\nwant: %q", result, expected)
	}

	// Release the retained BodyBuffer so the test doesn't leak.
	_ = bb.Release()
}

// TestChannel_Send_BodyChangedToBytes verifies that when Pipeline replaces
// a buffer-backed body with msg.Body bytes, the encoded output re-stamps
// Content-Length from len(msg.Body) and writes the new body.
func TestChannel_Send_BodyChangedToBytes(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rawBytes := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello")
	origBB := bodybuf.NewMemory([]byte("hello"))

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawBytes,
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Length", Value: "5"},
			},
			// Pipeline dropped the buffer and set a new memory body.
			Body: []byte("world-replaced"),
		},
		Opaque: &opaqueHTTP1{
			rawReq: &parser.RawRequest{
				Method:     "GET",
				RequestURI: "/",
				Proto:      "HTTP/1.1",
				Headers: parser.RawHeaders{
					{Name: "Host", Value: "example.com"},
					{Name: "Content-Length", Value: "5"},
				},
				RawBytes: rawBytes,
				WireHead: rawBytes,
			},
			origKV: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
				{Name: "Content-Length", Value: "5"},
			},
			origBodyBuffer: origBB,
		},
	}
	snapLine(env)

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := string(<-resultCh)

	// Content-Length must be re-stamped.
	if !strings.Contains(result, "Content-Length: 14\r\n") {
		t.Errorf("Content-Length not re-stamped to 14: %s", result)
	}
	// New body must be at the end.
	if !strings.HasSuffix(result, "\r\n\r\nworld-replaced") {
		t.Errorf("new body not appended: %s", result)
	}

	_ = origBB.Release()
}

// TestChannel_Send_BodyNilBothNoBodyBytes verifies that an envelope with
// neither msg.Body nor msg.BodyBuffer writes no body bytes after the header
// block.
func TestChannel_Send_BodyNilBothNoBodyBytes(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rawBytes := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       rawBytes,
		Message: &envelope.HTTPMessage{
			Method:    "GET",
			Path:      "/",
			Authority: "example.com",
			Headers: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
			},
		},
		Opaque: &opaqueHTTP1{
			rawReq: &parser.RawRequest{
				Method:     "GET",
				RequestURI: "/",
				Proto:      "HTTP/1.1",
				Headers:    parser.RawHeaders{{Name: "Host", Value: "example.com"}},
				RawBytes:   rawBytes,
				WireHead:   rawBytes,
			},
			origKV: []envelope.KeyValue{
				{Name: "Host", Value: "example.com"},
			},
		},
	}
	snapLine(env)

	l := New(server, "conn-1", envelope.Receive)
	defer l.Close()
	ch := <-l.Channels()

	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(client)
		resultCh <- data
	}()

	if err := ch.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	server.Close()

	result := <-resultCh
	if string(result) != string(rawBytes) {
		t.Errorf("unexpected output:\ngot:  %q\nwant: %q", result, rawBytes)
	}
}

// --- Round-trip test (Next → Send zero-copy) ---

func TestChannel_RoundTrip_ZeroCopy(t *testing.T) {
	// Client → Server: parse request → send request to upstream (zero-copy).
	clientConn, serverConn := testConn(t)
	defer clientConn.Close()
	defer serverConn.Close()

	upstreamClient, upstreamServer := testConn(t)
	defer upstreamClient.Close()
	defer upstreamServer.Close()

	// Client-side layer (parses requests).
	clientLayer := New(serverConn, "conn-1", envelope.Send, WithScheme("https"))
	defer clientLayer.Close()
	clientCh := <-clientLayer.Channels()

	// Upstream-side layer (sends requests).
	upstreamLayer := New(upstreamServer, "conn-2", envelope.Receive, WithScheme("https"))
	defer upstreamLayer.Close()
	upstreamCh := <-upstreamLayer.Channels()

	// Original wire bytes.
	wireReq := "GET /path HTTP/1.1\r\nHost: example.com\r\nX-Custom:  spaced  \r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc"

	// Send request from client.
	go func() {
		clientConn.Write([]byte(wireReq))
		clientConn.Close()
	}()

	// Read from upstream side.
	resultCh := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(upstreamClient)
		resultCh <- data
	}()

	// Parse request.
	env, err := clientCh.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Forward without modification (zero-copy path).
	if err := upstreamCh.Send(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	upstreamServer.Close()

	result := string(<-resultCh)

	// Wire bytes should be byte-for-byte identical.
	if result != wireReq {
		t.Errorf("round-trip mismatch:\ngot:\n%q\nwant:\n%q", result, wireReq)
	}
}

// --- pluginv2 StateReleaser wiring (USK-682, USK-853) ---

// recordingReleaser captures every ReleaseTransaction and ReleaseStream
// call so a test can assert which terminal path released which key.
// USK-682 introduced ReleaseTransaction recording; USK-853 promoted
// ReleaseStream from a no-op to a recording method now that http1.Layer
// fires per-Channel stream-scope releases at terminal state.
type recordingReleaser struct {
	mu      sync.Mutex
	txs     []releaseEvent
	streams []releaseEvent
}

type releaseEvent struct {
	connID string
	id     string
}

func (r *recordingReleaser) ReleaseStream(connID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.streams = append(r.streams, releaseEvent{connID: connID, id: id})
}

func (r *recordingReleaser) ReleaseTransaction(connID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.txs = append(r.txs, releaseEvent{connID: connID, id: id})
}

func (r *recordingReleaser) snapshot() []releaseEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]releaseEvent, len(r.txs))
	copy(out, r.txs)
	return out
}

func (r *recordingReleaser) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.txs)
}

func (r *recordingReleaser) streamSnapshot() []releaseEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]releaseEvent, len(r.streams))
	copy(out, r.streams)
	return out
}

func (r *recordingReleaser) streamCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.streams)
}

func TestHTTP1Layer_StateReleaserFiresPerTransaction(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Send,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
		WithStateReleaser(rec),
	)

	// Three keep-alive requests, each answered; l.Close at the end ends
	// the fourth parse.
	reqs := "GET /first HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" +
		"GET /second HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" +
		"GET /third HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(reqs))
		// USK-1229: read the responses; each request is answered so the
		// next keep-alive request is parsed.
		_, _ = io.Copy(io.Discard, client)
	}()

	// USK-730: per-exchange Channel — each request gets its own Channel,
	// each Channel terminates after its single Next, and ReleaseTransaction
	// fires once per Channel's terminal markTerminated. Iterate Channels()
	// to drain all three exchanges.
	// The spawn loop waits for the previous Channel's termDone before
	// yielding the next (HTTP/1.1 wire-serial); the test must Close()
	// each Channel after Next() to advance.
	flowIDs := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		ch := <-l.Channels()
		if ch == nil {
			t.Fatalf("Channels() yielded nil at i=%d", i)
		}
		env, err := ch.Next(context.Background())
		if err != nil {
			t.Fatalf("Next #%d: %v", i+1, err)
		}
		flowIDs = append(flowIDs, env.FlowID)
		if env.FlowID == "" {
			t.Fatalf("Next #%d: empty FlowID", i+1)
		}
		answerOK(t, ch)
		_ = ch.Close()
	}

	_ = l.Close()

	snap := rec.snapshot()
	if len(snap) != 3 {
		t.Fatalf("ReleaseTransaction count = %d, want 3 — snapshot=%+v", len(snap), snap)
	}
	wantIDs := map[string]bool{}
	for _, id := range flowIDs {
		wantIDs[id] = true
	}
	for i, ev := range snap {
		if ev.connID != "test-conn" {
			t.Errorf("[%d] connID = %q, want test-conn", i, ev.connID)
		}
		if !wantIDs[ev.id] {
			t.Errorf("[%d] FlowID %q not among emitted FlowIDs %v", i, ev.id, flowIDs)
		}
	}
}

func TestHTTP1Layer_StateReleaserNilSafe(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	// No WithStateReleaser → nil internally. Layer must not panic on any
	// terminal path even though the parse loop will accumulate FlowIDs.
	l := New(server, "conn-1", envelope.Send,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
	)

	req := "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(req))
		_ = client.Close()
	}()

	ch := <-l.Channels()
	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("Next: %v", err)
	}
	if _, err := ch.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}

	// Layer.Close on top of EOF must not panic.
	_ = l.Close()
}

func TestHTTP1Layer_StateReleaserOnConnectionClose(t *testing.T) {
	// markTerminated has two reach paths: (a) explicit Channel.Close (the
	// session loop's deferred client.Close fires this after the exchange
	// completes), (b) Layer.Close calls markTerminated(io.EOF) defensively.
	// Both must flush emitted FlowIDs.
	//
	// USK-730: a second Channel.Next returning io.EOF no longer fires
	// markTerminated — the session decides termination via Close, so we
	// drive Close explicitly here.

	t.Run("via Channel.Close", func(t *testing.T) {
		client, server := testConn(t)
		defer client.Close()
		defer server.Close()

		rec := &recordingReleaser{}
		l := New(server, "conn-1", envelope.Send,
			WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
			WithStateReleaser(rec),
		)
		defer l.Close()

		req := "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
		go func() {
			_, _ = client.Write([]byte(req))
			_ = client.Close()
		}()

		ch := <-l.Channels()
		env1, err := ch.Next(context.Background())
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if _, err := ch.Next(context.Background()); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}

		// Mirror the session's defer client.Close(): explicit Close is what
		// fires markTerminated for the per-exchange Channel under the new
		// USK-730 contract.
		_ = ch.Close()

		snap := rec.snapshot()
		if len(snap) != 1 {
			t.Fatalf("releases = %+v, want exactly 1", snap)
		}
		if snap[0].id != env1.FlowID || snap[0].connID != "test-conn" {
			t.Errorf("event = %+v, want {connID=test-conn, id=%s}", snap[0], env1.FlowID)
		}
	})

	t.Run("via Layer.Close (no Next EOF)", func(t *testing.T) {
		client, server := testConn(t)
		defer client.Close()
		defer server.Close()

		rec := &recordingReleaser{}
		l := New(server, "conn-1", envelope.Send,
			WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
			WithStateReleaser(rec),
		)

		req := "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
		go func() { _, _ = client.Write([]byte(req)) }()

		ch := <-l.Channels()
		env1, err := ch.Next(context.Background())
		if err != nil {
			t.Fatalf("Next: %v", err)
		}

		// Close the Layer without driving Next to EOF. markTerminated
		// must still fire and release the emitted FlowID.
		_ = l.Close()

		snap := rec.snapshot()
		if len(snap) != 1 {
			t.Fatalf("releases = %+v, want exactly 1", snap)
		}
		if snap[0].id != env1.FlowID {
			t.Errorf("FlowID = %q, want %q", snap[0].id, env1.FlowID)
		}
	})

	t.Run("empty ConnID is no-op", func(t *testing.T) {
		client, server := testConn(t)
		defer client.Close()
		defer server.Close()

		rec := &recordingReleaser{}
		l := New(server, "conn-1", envelope.Send,
			// No WithEnvelopeContext → ConnID is "".
			WithStateReleaser(rec),
		)
		defer l.Close()

		req := "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
		go func() {
			_, _ = client.Write([]byte(req))
			_ = client.Close()
		}()

		ch := <-l.Channels()
		if _, err := ch.Next(context.Background()); err != nil {
			t.Fatalf("Next: %v", err)
		}
		if _, err := ch.Next(context.Background()); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}

		// Empty ConnID guard short-circuits the release loop.
		if got := rec.count(); got != 0 {
			t.Fatalf("releases with empty ConnID = %d, want 0", got)
		}
	})
}

// --- USK-853: ReleaseStream wiring on terminal ---

// TestHTTP1Layer_ReleaseStream_FiresOnConnectionClose verifies that each
// Send-direction Channel terminating fires exactly one ReleaseStream call
// keyed by (ConnID, currentStreamID). N keep-alive exchanges → N
// ReleaseStream events; the captured ids are the per-exchange StreamIDs
// minted by parseRequest, NOT the connection-level Layer.streamID.
func TestHTTP1Layer_ReleaseStream_FiresOnConnectionClose(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Send,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
		WithStateReleaser(rec),
	)

	reqs := "GET /first HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" +
		"GET /second HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" +
		"GET /third HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(reqs))
		// USK-1229: read the responses; each request is answered so the
		// next keep-alive request is parsed.
		_, _ = io.Copy(io.Discard, client)
	}()

	streamIDs := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		ch := <-l.Channels()
		if ch == nil {
			t.Fatalf("Channels() yielded nil at i=%d", i)
		}
		env, err := ch.Next(context.Background())
		if err != nil {
			t.Fatalf("Next #%d: %v", i+1, err)
		}
		streamIDs = append(streamIDs, env.StreamID)
		if env.StreamID == "" {
			t.Fatalf("Next #%d: empty StreamID", i+1)
		}
		answerOK(t, ch)
		_ = ch.Close()
	}

	_ = l.Close()

	snap := rec.streamSnapshot()
	if len(snap) != 3 {
		t.Fatalf("ReleaseStream count = %d, want 3 — snapshot=%+v", len(snap), snap)
	}
	wantIDs := map[string]bool{}
	for _, id := range streamIDs {
		wantIDs[id] = true
	}
	for i, ev := range snap {
		if ev.connID != "test-conn" {
			t.Errorf("[%d] connID = %q, want test-conn", i, ev.connID)
		}
		if !wantIDs[ev.id] {
			t.Errorf("[%d] StreamID %q not among emitted StreamIDs %v", i, ev.id, streamIDs)
		}
	}
}

// TestHTTP1Layer_ReleaseStream_TransfersOwnershipOnUpgrade verifies that
// when the http1 Channel hands the wire off to a successor Layer (via
// detachStream — the production Upgrade path), the http1.Layer suppresses
// its own ReleaseStream. Ownership of the StreamID has transferred to the
// post-swap Layer per USK-848 / Option (a).
//
// ReleaseTransaction still fires for any envelope the Channel emitted,
// because the transaction scope is per-Flow and ends here regardless.
func TestHTTP1Layer_ReleaseStream_TransfersOwnershipOnUpgrade(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Send,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
		WithStateReleaser(rec),
	)

	req := "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(req))
	}()

	ch := <-l.Channels()
	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("Next: %v", err)
	}

	// Drive the Upgrade detach path: this is what the session orchestrator
	// does after Send(101) and before constructing the ws.Layer. detachStream
	// calls markDetached BEFORE markTerminated, so the isDetached() guard
	// inside releaseStreamState fires.
	if _, _, _, err := l.DetachStream(); err != nil {
		t.Fatalf("DetachStream: %v", err)
	}

	// Layer.Close on a detached Layer is a conn-close no-op; the markTerminated
	// call inside detachStream already fired with isDetached() == true.
	_ = l.Close()

	if got := rec.streamCount(); got != 0 {
		t.Fatalf("ReleaseStream fired %d times after detach, want 0 (ownership transferred): %+v", got, rec.streamSnapshot())
	}
	// Transaction-scope release still fires for the request envelope.
	if got := rec.count(); got != 1 {
		t.Fatalf("ReleaseTransaction count = %d, want 1", got)
	}
}

// TestHTTP1Layer_ReleaseStream_DirectionGate verifies that a
// Receive-direction Layer does NOT fire ReleaseStream — the StreamID the
// Receive Channel inherits is owned by the peer's Send-side, and firing
// here would double-release across the proxy round-trip.
//
// Uses the legacy single-shot consumer pattern (the same one
// TestChannel_NextResponse uses): pre-set currentStreamID on the
// Channel before Next(), drive the response from the wire's other end,
// then close. Next()'s built-in appendPending wires the Channel into the
// pendingQ; no concurrent Send() is needed.
func TestHTTP1Layer_ReleaseStream_DirectionGate(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Receive,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
		WithStateReleaser(rec),
	)

	resp := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
	go func() {
		_, _ = client.Write([]byte(resp))
		_ = client.Close()
	}()

	ch := <-l.Channels()
	// Seed currentStreamID the way session.RunSession would after a paired
	// Send-side request: the Receive Channel inherits the peer's StreamID.
	ch.(*channel).currentStreamID = "stream-from-peer"

	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("Next: %v", err)
	}
	_ = ch.Close()
	_ = l.Close()

	if got := rec.streamCount(); got != 0 {
		t.Fatalf("ReleaseStream fired %d times on Receive direction, want 0: %+v", got, rec.streamSnapshot())
	}
}

// TestHTTP1Layer_ReleaseStream_EmptyStreamIDGuard verifies that a Channel
// that terminates before parsing any request (currentStreamID == "")
// does not issue a spurious ReleaseStream call. scopeStore.release is
// idempotent on empty ids, but the Layer must not fire spuriously.
func TestHTTP1Layer_ReleaseStream_EmptyStreamIDGuard(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Send,
		WithEnvelopeContext(envelope.EnvelopeContext{ConnID: "test-conn"}),
		WithStateReleaser(rec),
	)

	// Close the client side immediately so the Send-direction Layer's
	// parseRequest sees EOF before it ever mints a currentStreamID.
	_ = client.Close()
	_ = l.Close()

	if got := rec.streamCount(); got != 0 {
		t.Fatalf("ReleaseStream fired %d times with empty currentStreamID, want 0: %+v", got, rec.streamSnapshot())
	}
}

// TestHTTP1Layer_ReleaseStream_EmptyConnIDGuard verifies the symmetric
// guard: a Send-direction Layer whose EnvelopeContext has no ConnID does
// not fire ReleaseStream.
func TestHTTP1Layer_ReleaseStream_EmptyConnIDGuard(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rec := &recordingReleaser{}
	l := New(server, "conn-1", envelope.Send,
		// No WithEnvelopeContext → ConnID is "".
		WithStateReleaser(rec),
	)

	req := "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
	go func() {
		_, _ = client.Write([]byte(req))
		_ = client.Close()
	}()

	ch := <-l.Channels()
	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("Next: %v", err)
	}
	_ = ch.Close()
	_ = l.Close()

	if got := rec.streamCount(); got != 0 {
		t.Fatalf("ReleaseStream fired %d times with empty ConnID, want 0: %+v", got, rec.streamSnapshot())
	}
}

// --- USK-701: Layer.Interrupt + DetachStream deadline reset tests ---

// readSignalConn wraps a net.Conn so a test can tell when the Layer's
// parser has entered its first Read and how many bytes Reads have returned.
// All other methods (SetReadDeadline included) pass through to the
// embedded conn.
type readSignalConn struct {
	net.Conn
	entered   chan struct{}
	enterOnce sync.Once
	bytesRead atomic.Int64
}

func newReadSignalConn(c net.Conn) *readSignalConn {
	return &readSignalConn{Conn: c, entered: make(chan struct{})}
}

func (c *readSignalConn) Read(p []byte) (int, error) {
	c.enterOnce.Do(func() { close(c.entered) })
	n, err := c.Conn.Read(p)
	c.bytesRead.Add(int64(n))
	return n, err
}

// waitEntered blocks until the first Read has been entered, or fails the
// test after timeout.
func (c *readSignalConn) waitEntered(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-c.entered:
	case <-time.After(timeout):
		t.Fatalf("parser did not enter conn.Read within %s", timeout)
	}
}

// TestLayer_Interrupt_UnblocksParkedNext verifies that calling Interrupt
// on a Layer whose channel.Next is parked waiting for the next request
// returns the parker with an error containing os.ErrDeadlineExceeded —
// without consuming any bytes from the kernel buffer. This is the
// production primitive session.upstreamToClient relies on to wake a
// peer goroutine that cannot honor ctx (parser.ParseRequest →
// bufio.Reader → conn.Read).
func TestLayer_Interrupt_UnblocksParkedNext(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	rsc := newReadSignalConn(server)
	l := New(rsc, "stream-int", envelope.Send)
	defer l.Close()

	ch := <-l.Channels()

	// Park a goroutine inside Next on an empty conn.
	type result struct {
		env *envelope.Envelope
		err error
	}
	done := make(chan result, 1)
	go func() {
		env, err := ch.Next(context.Background())
		done <- result{env, err}
	}()

	// Wait until the parker is inside conn.Read on the empty conn.
	rsc.waitEntered(t, 2*time.Second)

	// Interrupt the parker.
	if err := l.Interrupt(); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}

	select {
	case r := <-done:
		if r.env != nil {
			t.Errorf("Next returned non-nil envelope after Interrupt")
		}
		if r.err == nil {
			t.Fatal("Next returned nil error after Interrupt")
		}
		// The parser wraps the underlying read error. The original
		// os.ErrDeadlineExceeded is expected to be reachable via
		// errors.Is across that wrapping.
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Errorf("expected error wrapping os.ErrDeadlineExceeded, got %v", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Next did not return within 2s after Interrupt")
	}
}

// TestLayer_DetachStream_ResetsReadDeadline verifies that DetachStream
// clears any past-deadline a prior Interrupt installed, so the successor
// reader (handed the bufio.Reader) operates without a stale deadline that
// would otherwise immediately error on its first Read.
func TestLayer_DetachStream_ResetsReadDeadline(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-rst", envelope.Send)

	// Install a past-deadline.
	if err := l.Interrupt(); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}

	// Detach — must reset the deadline.
	r, _, _, err := l.DetachStream()
	if err != nil {
		t.Fatalf("DetachStream: %v", err)
	}

	// Write a byte from the client so the post-detach Read has data.
	go func() {
		_, _ = client.Write([]byte("X"))
	}()

	buf := make([]byte, 1)
	deadline := time.Now().Add(2 * time.Second)
	server.SetReadDeadline(deadline)
	n, err := r.Read(buf)
	if err != nil {
		t.Fatalf("post-detach Read: %v (deadline reset failed?)", err)
	}
	if n != 1 || buf[0] != 'X' {
		t.Errorf("post-detach Read = %d %q, want 1 \"X\"", n, buf)
	}
}

// TestLayer_Interrupt_AfterDetach_NoOp verifies Interrupt is a safe no-op
// after DetachStream has transferred conn ownership.
func TestLayer_Interrupt_AfterDetach_NoOp(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-noop", envelope.Send)
	if _, _, _, err := l.DetachStream(); err != nil {
		t.Fatalf("DetachStream: %v", err)
	}
	if err := l.Interrupt(); err != nil {
		t.Errorf("Interrupt after DetachStream returned %v, want nil", err)
	}
}

// TestLayer_DetachStream_ReplaysCapturedAfterInterrupt is the USK-715
// regression. It simulates the slow-CI race where the test client's first
// WS frame lands in the proxy's kernel TCP buffer between Send(101) and
// Interrupt's SetReadDeadline taking effect. In production:
//
//  1. The parser's in-flight conn.Read returns successfully with the WS
//     frame bytes (the netpoll wake races the deadline timer and wins).
//  2. The bytes flow into bufio.Reader.
//  3. The parser tries to interpret them as the next request and fails;
//     the bytes are consumed from bufio.Reader's buffer (b.r advanced
//     past them) and discarded when the parser returns the wrapped
//     "parse request line" error.
//
// Without the capture-and-replay, those bytes are unrecoverable. With it,
// DetachStream returns an io.MultiReader that yields the captured-but-lost
// bytes ahead of bufio.Reader's remainder.
//
// We deterministically simulate the race by injecting a successful read
// (write from the peer side), enabling capture, then having a goroutine
// run a parse that consumes the bytes and fails, then verifying the
// DetachStream reader yields those bytes.
func TestLayer_DetachStream_ReplaysCapturedAfterInterrupt(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()

	rsc := newReadSignalConn(server)
	l := New(rsc, "stream-replay", envelope.Send)
	// Do not defer Close — we are exercising DetachStream.

	ch := <-l.Channels()

	// Park a goroutine inside Next. It will read whatever the peer writes
	// next as if it were a request line.
	type result struct {
		env *envelope.Envelope
		err error
	}
	done := make(chan result, 1)
	go func() {
		env, err := ch.Next(context.Background())
		done <- result{env, err}
	}()

	// Wait until the parker is inside conn.Read.
	rsc.waitEntered(t, 2*time.Second)

	// Simulate the race: enable capture FIRST (mimicking what Interrupt
	// would do BEFORE SetReadDeadline), then write a non-HTTP byte stream
	// (a WS frame's worth of binary). The parser's in-flight conn.Read
	// will return these bytes successfully before the deadline trips.
	//
	// Using the channel's captureReader directly to start capture; in
	// production Interrupt() does this for us. We split the actions so the
	// test can deterministically force "capture started, bytes consumed,
	// then deadline" rather than relying on netpoll races.
	innerCh, ok := ch.(*channel)
	if !ok {
		t.Fatalf("Channel is not *channel (test internals): %T", ch)
	}
	// USK-730: captureReader moved to the Layer. PrepareSwap is the
	// production-equivalent entry point.
	innerCh.PrepareSwap()

	wsFrame := []byte{0x81, 0x87, 0xa1, 0xb2, 0xc3, 0xd4, 0xc8, 0xc1, 0xa9, 0xa0, 0xa9, 0xb0, 0xb3}
	if _, err := client.Write(wsFrame); err != nil {
		t.Fatalf("client.Write ws frame: %v", err)
	}

	// Wait until the parser's in-flight Read has returned the frame bytes
	// (through the capture reader), then arm the deadline so the parser's
	// NEXT read trips and the parse aborts.
	testutil.WaitFor(t, 5*time.Second, "the parser to read the WS frame bytes from the conn", func() bool {
		return rsc.bytesRead.Load() >= int64(len(wsFrame))
	})
	if err := server.SetReadDeadline(time.Now()); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	// Wait for the parser to exit with an error.
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatalf("parser unexpectedly succeeded: env=%+v", r.env)
		}
		// The parser must surface os.ErrDeadlineExceeded (wrapped) from
		// its follow-up read after consuming wsFrame on the first read;
		// the error chain must not be flattened to text.
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Errorf("parser exit err = %v, want errors.Is(err, os.ErrDeadlineExceeded)", r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parser did not exit within 3s")
	}

	// DetachStream must replay the WS frame bytes. Read all bytes back
	// and verify they match the original WS frame.
	reader, _, _, err := l.DetachStream()
	if err != nil {
		t.Fatalf("DetachStream: %v", err)
	}
	got := make([]byte, len(wsFrame))
	// Finite deadline: if the capture lost the bytes, ReadFull falls through
	// to the (empty) conn and must fail rather than hang.
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline reset: %v", err)
	}
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("post-detach ReadFull: %v", err)
	}
	if !bytes.Equal(got, wsFrame) {
		t.Errorf("post-detach bytes = %x, want %x", got, wsFrame)
	}
}

// TestLayer_Interrupt_DoesNotCloseConn verifies Interrupt does NOT close
// the conn — only the deadline is touched. The session orchestrator
// requires the conn to remain alive so DetachStream can transfer
// ownership to the post-swap Layer (ws / sse).
func TestLayer_Interrupt_DoesNotCloseConn(t *testing.T) {
	client, server := testConn(t)
	defer client.Close()
	defer server.Close()

	l := New(server, "stream-keepalive", envelope.Send)
	defer l.Close()

	if err := l.Interrupt(); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}

	// After Interrupt + deadline reset, the conn must still be writable
	// from the peer side and readable here. Reset the deadline manually
	// (Layer.DetachStream would normally do this).
	if err := server.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline reset: %v", err)
	}

	go func() {
		_, _ = client.Write([]byte("alive"))
	}()

	buf := make([]byte, 5)
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := io.ReadFull(server, buf)
	if err != nil {
		t.Fatalf("post-Interrupt Read: %v (conn closed?)", err)
	}
	if n != 5 || string(buf) != "alive" {
		t.Errorf("post-Interrupt Read = %q, want %q", buf[:n], "alive")
	}
}
