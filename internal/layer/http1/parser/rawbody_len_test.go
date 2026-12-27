package parser

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

// USK-1495: RawBodyLen reports how many wire bytes of the body the raw
// capture holds so far, so a bounded probe can stop reading before the
// capture reaches its cap.

// rawLenOf returns body's RawBodyLen via RawBodyLenProvider.
func rawLenOf(t *testing.T, body io.Reader) int64 {
	t.Helper()
	lp, ok := body.(RawBodyLenProvider)
	if !ok {
		t.Fatalf("body reader %T does not implement RawBodyLenProvider", body)
	}
	return lp.RawBodyLen()
}

func TestRawBodyLen_TracksCapture(t *testing.T) {
	sem := bytes.Repeat([]byte("abcdefgh"), 512) // 4096 bytes
	var chunked bytes.Buffer
	for i := 0; i < len(sem); i += 16 {
		fmt.Fprintf(&chunked, "10\r\n%s\r\n", sem[i:i+16])
	}
	chunked.WriteString("0\r\n\r\n")
	cases := []struct {
		name      string
		head      string
		wire      []byte
		threshold int64 // raw spill threshold
	}{
		{name: "chunked in memory", head: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", wire: chunked.Bytes(), threshold: 1 << 20},
		{name: "chunked spilled", head: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", wire: chunked.Bytes(), threshold: 256},
		{name: "identity in memory", head: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(sem)), wire: sem, threshold: 1 << 20},
		{name: "identity spilled", head: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(sem)), wire: sem, threshold: 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := ParseResponse(bufio.NewReader(bytes.NewReader(append([]byte(tc.head), tc.wire...))))
			if err != nil {
				t.Fatalf("ParseResponse: %v", err)
			}
			enableSpill(t, resp.Body, t.TempDir(), tc.threshold, 1<<20)
			if got := rawLenOf(t, resp.Body); got != 0 {
				t.Errorf("RawBodyLen before any read = %d, want 0", got)
			}
			// Read half the semantic body, then compare against the wire
			// bytes the reader has consumed so far.
			half := make([]byte, len(sem)/2)
			if _, err := io.ReadFull(resp.Body, half); err != nil {
				t.Fatalf("read half: %v", err)
			}
			mid := rawLenOf(t, resp.Body)
			if mid <= 0 || mid > int64(len(tc.wire)) {
				t.Errorf("RawBodyLen after half = %d, want in (0, %d]", mid, len(tc.wire))
			}
			raw, fileBytes, _, spilled := drainAndCapture(t, resp.Body)
			captured := raw
			if spilled {
				captured = fileBytes
			}
			if got := rawLenOf(t, resp.Body); got != int64(len(captured)) || got != int64(len(tc.wire)) {
				t.Errorf("RawBodyLen after drain = %d, want %d (captured %d, spilled %v)", got, len(tc.wire), len(captured), spilled)
			}
		})
	}
}

func TestRawBodyLen_StopsGrowingAfterTap(t *testing.T) {
	wire := strings.Repeat("1\r\nx\r\n", 100) + "0\r\n\r\n"
	resp, err := ParseResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + wire)))
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	enableSpill(t, resp.Body, t.TempDir(), 1<<20, 1<<20)
	p := make([]byte, 10)
	if _, err := io.ReadFull(resp.Body, p); err != nil {
		t.Fatalf("read: %v", err)
	}
	before := rawLenOf(t, resp.Body)
	if before != 60 {
		t.Errorf("RawBodyLen after 10 one-byte chunks = %d, want 60", before)
	}
	var tapped bytes.Buffer
	resp.Body.(RawTapSetter).SetRawTap(func(b []byte) { tapped.Write(b) })
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if got := rawLenOf(t, resp.Body); got != before {
		t.Errorf("RawBodyLen after the tap = %d, want %d (unchanged)", got, before)
	}
	if int64(tapped.Len())+before != int64(len(wire)) {
		t.Errorf("tapped %d + captured %d bytes, want %d", tapped.Len(), before, len(wire))
	}
}

// TestMaxChunkFramingPerRead_Bound: one Read(p) adds at most
// len(p)+MaxChunkFramingPerRead raw bytes, even with chunk-size lines of
// the maximum length.
func TestMaxChunkFramingPerRead_Bound(t *testing.T) {
	ext := func(size int) string {
		// "<hex>;" + padding + CRLF, exactly maxChunkSizeLineLen bytes.
		h := fmt.Sprintf("%x;", size)
		return h + strings.Repeat("e", maxChunkSizeLineLen-len(h)-2) + "\r\n"
	}
	var wire bytes.Buffer
	for i := 0; i < 50; i++ {
		wire.WriteString(ext(64))
		wire.Write(bytes.Repeat([]byte{'d'}, 64))
		wire.WriteString("\r\n")
	}
	wire.WriteString("0\r\n\r\n")
	if MaxChunkFramingPerRead < maxChunkSizeLineLen+2 {
		t.Fatalf("MaxChunkFramingPerRead = %d, want >= %d", MaxChunkFramingPerRead, maxChunkSizeLineLen+2)
	}
	resp, err := ParseResponse(bufio.NewReader(bytes.NewReader(append([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), wire.Bytes()...))))
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	enableSpill(t, resp.Body, t.TempDir(), 1<<20, 1<<20)
	for _, n := range []int{1, 7, 64, 100} {
		p := make([]byte, n)
		before := rawLenOf(t, resp.Body)
		m, err := resp.Body.Read(p)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		grew := rawLenOf(t, resp.Body) - before
		if grew <= 0 || grew > int64(m)+MaxChunkFramingPerRead {
			t.Errorf("Read(%d) returned %d and grew the capture by %d, want in (0, %d]", n, m, grew, int64(m)+MaxChunkFramingPerRead)
		}
	}
}
