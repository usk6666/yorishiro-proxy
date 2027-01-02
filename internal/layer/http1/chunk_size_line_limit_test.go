package http1

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1550: an over-long chunk-size line is rejected; the bytes forwarded
// to the peer and the observed raw body are the wire's first
// chunkSizeLineLimit bytes of the line, and nothing after them.

// chunkSizeLineLimit is the parser's chunk-size line cap
// (parser.maxChunkSizeLineLen).
const chunkSizeLineLimit = 4096

// overlongChunkSizeLineWire returns a chunked body whose first chunk-size
// line is longer than chunkSizeLineLimit; the bytes after the limit start
// with a different byte than the line.
func overlongChunkSizeLineWire() []byte {
	return []byte("1;" + strings.Repeat("e", chunkSizeLineLimit-2) +
		"ZZZZ\r\nA\r\n0\r\n\r\n" +
		"GET /after-limit HTTP/1.1\r\nHost: up.test\r\n\r\n")
}

func TestBodyStream_OverlongChunkSizeLine_ForwardsWirePrefix(t *testing.T) {
	t.Parallel()
	wire := overlongChunkSizeLineWire()
	l, peer := newStreamingUpstream(t, streamAll)
	ch := sendExchange(t, l, "GET", "/")
	head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	go func() { _, _ = peer.Write(append([]byte(head), wire...)) }()

	env := nextWithin(t, ch, 5*time.Second)
	msg := streamedMsg(t, env)
	var raw bytes.Buffer
	msg.BodyStream.Observe(nil, func(p []byte) { raw.Write(p) })
	got, err := io.ReadAll(msg.BodyStream)
	if err == nil {
		t.Fatalf("ReadAll = %q, nil error; want the chunk-size line length error", got)
	}
	if want := wire[:chunkSizeLineLimit]; !bytes.Equal(raw.Bytes(), want) {
		t.Errorf("observed raw body = %d bytes starting %.16q, want the wire's first %d bytes starting %.16q",
			raw.Len(), raw.Bytes(), len(want), want)
	}
	if res, ok := msg.BodyStream.Result(); !ok || res.Err == nil {
		t.Errorf("BodyStream result = %+v (ended %v), want an error end", res, ok)
	}
}

func TestRequestStream_OverlongChunkSizeLine_ForwardsWirePrefix(t *testing.T) {
	t.Parallel()
	wire := overlongChunkSizeLineWire()
	peer, server := testConn(t)
	cl := New(server, "stream-client", envelope.Send, WithRequestBodyMode(streamAll))
	t.Cleanup(func() {
		_ = cl.Close()
		_ = peer.Close()
	})
	up, upWire := newCapturingUpstream(t)
	head := "POST /up HTTP/1.1\r\nHost: up.test\r\nTransfer-Encoding: chunked\r\n\r\n"
	go func() { _, _ = peer.Write(append([]byte(head), wire...)) }()

	ch := nextChannelWithin(t, cl)
	env := nextRequestWithin(t, ch, 5*time.Second)
	msg := streamedMsg(t, env)
	var raw bytes.Buffer
	msg.BodyStream.Observe(nil, func(p []byte) { raw.Write(p) })
	if err := waitErr(t, sendAsync(up.OpenExchange(), env)); err == nil {
		t.Errorf("upstream Send = nil, want the chunk-size line length error")
	}
	want := append([]byte(head), wire[:chunkSizeLineLimit]...)
	if got := upWire.waitLen(t, len(want)); !bytes.Equal(got, want) {
		t.Errorf("upstream wire = %d bytes, body starting %.16q; want the head and the wire's first %d body bytes starting %.16q",
			len(got), got[min(len(head), len(got)):], chunkSizeLineLimit, wire)
	}
	if want := wire[:chunkSizeLineLimit]; !bytes.Equal(raw.Bytes(), want) {
		t.Errorf("observed raw body = %d bytes starting %.16q, want the wire's first %d bytes", raw.Len(), raw.Bytes(), len(want))
	}
}
