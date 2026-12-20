package mcptest

import (
	"bytes"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Unit self-checks for the SSE differential oracle (USK-1433): the
// reference parser follows WHATWG HTML §9.2.6 plus the recording's
// emission rule, the scripted upstream writes exactly its script, and
// every difference the oracle must catch is reported under its own
// invariant only.

func diffSSEEv(event, data, id, retry string) differentialSSEEvent {
	return differentialSSEEvent{Event: event, Data: data, ID: id, Retry: retry}
}

func TestParseDifferentialSSE_ReferenceModel(t *testing.T) {
	tests := []struct {
		name   string
		stream string
		want   []differentialSSEEvent
		blocks []string // every block's raw bytes, when checked
		rest   string
	}{
		{
			// WHATWG §9.2.6 example: two data lines join with LF.
			name:   "spec example multi-line data",
			stream: "data: YHOO\ndata: +2\ndata: 10\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "YHOO\n+2\n10", "", "")},
		},
		{
			// WHATWG example: a comment, then events with and without id.
			name:   "spec example comment and ids",
			stream: ": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n",
			want: []differentialSSEEvent{
				diffSSEEv("", "first event", "1", ""),
				diffSSEEv("", "second event", "", ""),
				diffSSEEv("", " third event", "", ""),
			},
			blocks: []string{": test stream\n\n", "data: first event\nid: 1\n\n", "data:second event\nid\n\n", "data:  third event\n\n"},
		},
		{
			// WHATWG example: "data" without a colon is an empty data field;
			// the second block emits data "\n" minus the trailing LF.
			name:   "spec example empty data fields",
			stream: "data\n\ndata\ndata\n\ndata:\n",
			want:   []differentialSSEEvent{diffSSEEv("", "", "", ""), diffSSEEv("", "\n", "", "")},
			rest:   "data:\n",
		},
		{
			name:   "spec example space after colon is optional once",
			stream: "data:test\n\ndata: test\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "test", "", ""), diffSSEEv("", "test", "", "")},
		},
		{
			name:   "CRLF, LF and CR end-of-lines mixed",
			stream: "data: a\r\n\r\nevent: e\rdata: b\n\r\ndata: c\r\rdata: d\r\n\n",
			want: []differentialSSEEvent{
				diffSSEEv("", "a", "", ""), diffSSEEv("e", "b", "", ""), diffSSEEv("", "c", "", ""), diffSSEEv("", "d", "", ""),
			},
			blocks: []string{"data: a\r\n\r\n", "event: e\rdata: b\n\r\n", "data: c\r\r", "data: d\r\n\n"},
		},
		{
			// CR then CRLF is two end-of-lines: the blank line is the CRLF
			// (the proxy's boundary reader cuts after "\r\r" instead).
			name:   "CR CR LF",
			stream: "data: a\r\r\ndata: b\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "a", "", ""), diffSSEEv("", "b", "", "")},
			blocks: []string{"data: a\r\r\n", "data: b\n\n"},
		},
		{
			name:   "first colon splits, later colons stay in the value",
			stream: "data: a: b:c\nevent:x:y\n\n",
			want:   []differentialSSEEvent{diffSSEEv("x:y", "a: b:c", "", "")},
		},
		{
			name:   "comment lines inside a block and unknown fields are ignored",
			stream: "data: a\n: note\nfoo: bar\ndata: b\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "a\nb", "", "")},
		},
		{
			name:   "last field wins per block, id is per block",
			stream: "event: a\nevent: b\nid: 1\nid: 2\ndata: x\n\ndata: y\n\n",
			want:   []differentialSSEEvent{diffSSEEv("b", "x", "2", ""), diffSSEEv("", "y", "", "")},
		},
		{
			name:   "retry digits kept, invalid dropped, leading zeros normalised",
			stream: "retry: 3000\ndata: a\n\nretry: x\ndata: b\n\nretry: 007\ndata: c\n\nretry: 0\ndata: d\n\nretry: +5\ndata: e\n\n",
			want: []differentialSSEEvent{
				diffSSEEv("", "a", "", "3000"), diffSSEEv("", "b", "", ""), diffSSEEv("", "c", "", "7"),
				diffSSEEv("", "d", "", ""), diffSSEEv("", "e", "", ""),
			},
		},
		{
			name:   "directive-only blocks emit, comment / unknown / empty blocks do not",
			stream: "id: 7\n\nevent: ping\n\nretry: x\n\n: keepalive\n\nfoo: bar\n\n\n\ndata: z\n\n",
			want: []differentialSSEEvent{
				diffSSEEv("", "", "7", ""), diffSSEEv("ping", "", "", ""), diffSSEEv("", "", "", ""), diffSSEEv("", "z", "", ""),
			},
			blocks: []string{"id: 7\n\n", "event: ping\n\n", "retry: x\n\n", ": keepalive\n\n", "foo: bar\n\n", "\n", "\n", "data: z\n\n"},
		},
		{
			name:   "id containing NUL is ignored, an earlier valid id survives",
			stream: "id: a\x00b\ndata: x\n\nid: 1\nid: z\x00\ndata: y\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "x", "", ""), diffSSEEv("", "y", "1", "")},
		},
		{
			// The ignored id still counts as a directive: the proxy
			// records the block, with an empty id.
			name:   "NUL-only id block emits an empty event",
			stream: "id: \x00\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "", "", "")},
		},
		{
			name:   "invalid retry is ignored per field, the last valid one is kept",
			stream: "retry: 5\nretry: -1\ndata: x\n\nretry: x\nretry: 9\ndata: y\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "x", "", "5"), diffSSEEv("", "y", "", "9")},
		},
		{
			// The BOM is skipped for fields only: the first block's raw
			// bytes start at stream offset 0, BOM included (USK-1457).
			name:   "leading BOM is skipped for fields, kept in the first block",
			stream: "\xef\xbb\xbfdata: x\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "x", "", "")},
			blocks: []string{"\xef\xbb\xbfdata: x\n\n"},
		},
		{
			name:   "BOM at a later block is not skipped, double BOM skips one",
			stream: "\xef\xbb\xbf\xef\xbb\xbfdata: x\nid: 1\n\n\xef\xbb\xbfdata: y\nid: 2\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "", "1", ""), diffSSEEv("", "", "2", "")},
			blocks: []string{"\xef\xbb\xbf\xef\xbb\xbfdata: x\nid: 1\n\n", "\xef\xbb\xbfdata: y\nid: 2\n\n"},
		},
		{
			name:   "incomplete trailing block is rest, not an event",
			stream: "data: x\n\ndata: y\n",
			want:   []differentialSSEEvent{diffSSEEv("", "x", "", "")},
			rest:   "data: y\n",
		},
		{
			name:   "UTF-8 data",
			stream: "data: 日本語 ✓\n\n",
			want:   []differentialSSEEvent{diffSSEEv("", "日本語 ✓", "", "")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks, rest := parseDifferentialSSE([]byte(tt.stream))
			got, _ := differentialSSEEmissions(blocks)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("events = %+v, want %+v", got, tt.want)
			}
			if string(rest) != tt.rest {
				t.Errorf("rest = %q, want %q", rest, tt.rest)
			}
			if tt.blocks != nil {
				var raws []string
				for _, b := range blocks {
					raws = append(raws, string(b.Raw))
				}
				if !reflect.DeepEqual(raws, tt.blocks) {
					t.Errorf("blocks = %q, want %q", raws, tt.blocks)
				}
			}
		})
	}
}

func TestDifferentialSSEEmissions_RawOfEmittingBlocks(t *testing.T) {
	blocks, _ := parseDifferentialSSE([]byte(": c\n\ndata: a\n\n\n\nfoo: x\n\nid: 1\n\n"))
	_, raw := differentialSSEEmissions(blocks)
	if want := "data: a\n\nid: 1\n\n"; string(raw) != want {
		t.Errorf("emitting blocks' raw = %q, want %q", raw, want)
	}
}

func TestFrameDifferentialSSEChunked_RoundTrip(t *testing.T) {
	body := []byte("data: hello\n\ndata: world\r\n\r\n")
	tests := []struct {
		name     string
		sizes    []int
		ext      string
		trailers string
		want     string
	}{
		{name: "one chunk", want: "1c\r\n" + string(body) + "\r\n0\r\n\r\n"},
		{name: "sizes then remainder", sizes: []int{3, 10},
			want: "3\r\ndat\r\na\r\na: hello\n\n\r\nf\r\ndata: world\r\n\r\n\r\n0\r\n\r\n"},
		{name: "extension and trailers", sizes: []int{20}, ext: "a=b", trailers: "X-T: 1\r\nx-u: 2\r\n",
			want: "14;a=b\r\n" + string(body[:20]) + "\r\n8;a=b\r\n" + string(body[20:]) + "\r\n0;a=b\r\nX-T: 1\r\nx-u: 2\r\n\r\n"},
		{name: "size larger than body", sizes: []int{100}, want: "1c\r\n" + string(body) + "\r\n0\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := frameDifferentialSSEChunked(body, tt.sizes, tt.ext, tt.trailers)
			if string(wire) != tt.want {
				t.Errorf("framed = %q, want %q", wire, tt.want)
			}
			got, n, complete, err := dechunkDifferentialSSE(wire)
			if err != nil || !complete || n != len(wire) || !bytes.Equal(got, body) {
				t.Errorf("dechunk = (%q, %d, %v, %v), want (%q, %d, true, nil)", got, n, complete, err, body, len(wire))
			}
			// Every proper prefix is incomplete, never an error.
			for i := 0; i < len(wire); i++ {
				if _, _, c, err := dechunkDifferentialSSE(wire[:i]); c || err != nil {
					t.Fatalf("prefix of %d bytes: complete=%v err=%v, want incomplete", i, c, err)
				}
			}
		})
	}
}

func TestDechunkDifferentialSSE_Malformed(t *testing.T) {
	for _, in := range []string{
		"z\r\nabc\r\n0\r\n\r\n",  // not hex
		"3\r\nabcd\r\n0\r\n\r\n", // no CRLF after the data
		"3\nabc\r\n0\r\n\r\n",    // bare LF after the size (stays in the size line)
		"0\r\nnocolon\r\n\r\n",   // trailer without a colon
		";x\r\n\r\n",             // empty size
		"80000000\r\nab\r\n",     // size over MaxInt32 (negative int on 32-bit)
	} {
		if _, _, _, err := dechunkDifferentialSSE([]byte(in)); err == nil {
			t.Errorf("dechunk(%q): want error", in)
		}
	}
	got, n, complete, err := dechunkDifferentialSSE([]byte("2\r\nab\r\n0\r\n\r\nEXTRA"))
	if err != nil || !complete || n != 12 || string(got) != "ab" {
		t.Errorf("dechunk with trailing bytes = (%q, %d, %v, %v), want (\"ab\", 12, true, nil)", got, n, complete, err)
	}
}

// diffSSEDirectRead plays the client side directly against the upstream:
// it writes a request head and reads everything until EOF or, when
// chunked, until the chunked body is complete.
func diffSSEDirectRead(t *testing.T, addr string, chunked bool) []byte {
	t.Helper()
	got, err := runDifferentialSSEClient(addr, addr, chunked, 5*time.Second)
	if err != nil {
		t.Fatalf("direct client: %v", err)
	}
	return got
}

func TestDifferentialSSEUpstream_WritesExactlyTheScript(t *testing.T) {
	stream := []byte("event: a\r\ndata: one\r\n\r\ndata: two\n\n")
	for _, f := range []DifferentialSSEFraming{DifferentialSSEConnectionClose, DifferentialSSEOpenEnded, DifferentialSSEChunked} {
		for _, maxWrite := range []int{0, 1, 5} {
			t.Run(fmt.Sprintf("%s/maxWrite=%d", f, maxWrite), func(t *testing.T) {
				chunked := f == DifferentialSSEChunked
				body := stream
				if chunked {
					body = frameDifferentialSSEChunked(stream, []int{4, 9}, "e=1", "X-T: v\r\n")
				}
				response := append(append([]byte(nil), differentialSSEHead(f)...), body...)
				up := startDifferentialSSEUpstream(t, response, maxWrite, chunked, 5*time.Second)
				got := diffSSEDirectRead(t, up.addr(), chunked)
				up.release()
				req, wrote, err := up.wait(5 * time.Second)
				if err != nil {
					t.Fatalf("upstream: %v", err)
				}
				if !bytes.Equal(got, response) {
					t.Errorf("client read %s", diffBytes(got, response))
				}
				if !bytes.Equal(wrote, response) {
					t.Errorf("upstream recorded as written: %s", diffBytes(wrote, response))
				}
				if !bytes.HasPrefix(req, []byte("GET http://")) || !bytes.HasSuffix(req, []byte("\r\n\r\n")) {
					t.Errorf("upstream read request head %q", req)
				}
				if n := up.acceptCount(); n != 1 {
					t.Errorf("upstream accepted %d connections, want 1", n)
				}
			})
		}
	}
}

// TestDifferentialSSEUpstream_SplitWritesArriveSeparately: with MaxWrite
// the pause between writes splits the response across more than one
// read on the peer, so the proxy really sees an event cut mid-line. The
// exact read boundaries are up to the kernel and are not asserted.
func TestDifferentialSSEUpstream_SplitWritesArriveSeparately(t *testing.T) {
	response := append(differentialSSEHead(DifferentialSSEConnectionClose), "data: abcdefghij\n\n"...)
	up := startDifferentialSSEUpstream(t, response, 4, false, 5*time.Second)
	c, err := net.DialTimeout("tcp", up.addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reads, total := 0, 0
	buf := make([]byte, 4096)
	for total < len(response) {
		n, err := c.Read(buf)
		reads, total = reads+1, total+n
		if err != nil {
			break
		}
	}
	if total != len(response) || reads < 2 {
		t.Errorf("read %d bytes in %d reads, want %d bytes in more than one read", total, reads, len(response))
	}
}

func TestDifferentialSSEUpstream_HoldOpenUntilRelease(t *testing.T) {
	response := append(differentialSSEHead(DifferentialSSEChunked), frameDifferentialSSEChunked([]byte("data: x\n\n"), nil, "", "")...)
	up := startDifferentialSSEUpstream(t, response, 0, true, 5*time.Second)
	_ = diffSSEDirectRead(t, up.addr(), true)
	if _, _, err := up.wait(200 * time.Millisecond); err == nil {
		t.Fatalf("upstream ended before release, want it held open")
	}
	up.release()
	if _, _, err := up.wait(5 * time.Second); err != nil {
		t.Fatalf("upstream after release: %v", err)
	}
}

func TestValidateDifferentialSSESpec(t *testing.T) {
	ok := []byte("data: x\n\n")
	tests := []struct {
		name string
		spec DifferentialSSESpec
		bad  bool
	}{
		{name: "close-delimited", spec: DifferentialSSESpec{Body: ok}},
		{name: "chunked with options", spec: DifferentialSSESpec{Framing: DifferentialSSEChunked, Body: ok, ChunkSizes: []int{1}, ChunkExt: "a", Trailers: "X: 1\r\n"}},
		{name: "no event", spec: DifferentialSSESpec{Body: []byte(": c\n\n")}, bad: true},
		{name: "ends inside a block", spec: DifferentialSSESpec{Body: []byte("data: x\n\ndata: y\n")}, bad: true},
		{name: "empty body", spec: DifferentialSSESpec{}, bad: true},
		{name: "chunk sizes without chunked", spec: DifferentialSSESpec{Body: ok, ChunkSizes: []int{1}}, bad: true},
		{name: "trailers without chunked", spec: DifferentialSSESpec{Framing: DifferentialSSEOpenEnded, Body: ok, Trailers: "X: 1\r\n"}, bad: true},
		{name: "zero chunk size", spec: DifferentialSSESpec{Framing: DifferentialSSEChunked, Body: ok, ChunkSizes: []int{0}}, bad: true},
		{name: "ext with CRLF", spec: DifferentialSSESpec{Framing: DifferentialSSEChunked, Body: ok, ChunkExt: "a\r\n"}, bad: true},
		{name: "trailers without CRLF", spec: DifferentialSSESpec{Framing: DifferentialSSEChunked, Body: ok, Trailers: "X: 1"}, bad: true},
		{name: "negative MaxWrite", spec: DifferentialSSESpec{Body: ok, MaxWrite: -1}, bad: true},
		{name: "unknown framing", spec: DifferentialSSESpec{Framing: 9, Body: ok}, bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateDifferentialSSESpec(tt.spec); (err != nil) != tt.bad {
				t.Errorf("validate = %v, want error %v", err, tt.bad)
			}
		})
	}
}

// The observation fixtures below take their shape from what the proxy
// records for an SSE response (pipeline projectSSE: body = data,
// metadata sse_event / sse_id / sse_retry_ms and protocol; h1-chunk
// overlay rows carry metadata protocol "http").

const diffSSETestStream = "event: greet\nid: 1\ndata: hello\n\n: keepalive\n\nretry: 250\ndata: two\ndata: lines\n\n"

// diffSSETestRows is the faithful recording of diffSSETestStream: one row
// per event, raw bytes cut like the boundary reader; the keepalive block
// is forwarded but not recorded.
func diffSSETestRows() []differentialRawChunk {
	row := func(seq int, raw, data string, md map[string]string) differentialRawChunk {
		md["protocol"] = "sse"
		return differentialRawChunk{
			ID: fmt.Sprintf("ev-%d", seq), Sequence: seq, Direction: "receive", WireLevel: "semantic",
			Metadata: md, Body: []byte(data), Raw: []byte(raw), HasRaw: true,
		}
	}
	return []differentialRawChunk{
		{ID: "req", Sequence: 0, Direction: "send", WireLevel: "semantic", Metadata: map[string]string{"protocol": "http"}, HasRaw: true},
		{ID: "head", Sequence: 1, Direction: "receive", WireLevel: "semantic", Metadata: map[string]string{"protocol": "http"}, HasRaw: true},
		row(2, "event: greet\nid: 1\ndata: hello\n\n", "hello", map[string]string{"sse_event": "greet", "sse_id": "1"}),
		row(3, "retry: 250\ndata: two\ndata: lines\n\n", "two\nlines", map[string]string{"sse_retry_ms": "250"}),
	}
}

func diffSSEChunkRows(wire []byte, sizes ...int) []differentialRawChunk {
	var out []differentialRawChunk
	for i, n := range append(sizes, len(wire)) {
		if n > len(wire) {
			n = len(wire)
		}
		out = append(out, differentialRawChunk{
			ID: fmt.Sprintf("ch-%d", i), Sequence: i, Direction: "receive", WireLevel: "h1-chunk",
			Metadata: map[string]string{"protocol": "http"}, Raw: append([]byte(nil), wire[:n]...), HasRaw: true,
		})
		wire = wire[n:]
	}
	return out
}

// diffSSEGoodObservation is a faithful exchange; chunked selects the
// chunked framing (the keepalive block makes the close-delimited form a
// strict-concatenation failure, so that form drops it).
func diffSSEGoodObservation(chunked bool) differentialSSEObservation {
	stream := []byte(diffSSETestStream)
	obs := differentialSSEObservation{
		Chunked:       chunked,
		UpstreamConns: 1,
		Recorded:      differentialSSERecording{Protocol: "sse", State: "complete", NewFlows: 1, Rows: diffSSETestRows()},
	}
	if !chunked {
		stream = []byte(strings.Replace(diffSSETestStream, ": keepalive\n\n", "", 1))
		obs.UpstreamHead = differentialSSEHead(DifferentialSSEConnectionClose)
		obs.UpstreamBody = stream
		obs.ClientBody = append([]byte(nil), stream...)
	} else {
		obs.UpstreamHead = differentialSSEHead(DifferentialSSEChunked)
		obs.UpstreamBody = frameDifferentialSSEChunked(stream, []int{7, 30}, "x=1", "X-T: 1\r\n")
		// The proxy's re-framing: one chunk per event block, the
		// keepalive block too, uppercase sizes, bare last chunk.
		var cb []byte
		for _, ev := range []string{"event: greet\nid: 1\ndata: hello\n\n", ": keepalive\n\n", "retry: 250\ndata: two\ndata: lines\n\n"} {
			cb = append(cb, fmt.Sprintf("%X\r\n%s\r\n", len(ev), ev)...)
		}
		obs.ClientBody = append(cb, "0\r\n\r\n"...)
		obs.Recorded.Rows = append(obs.Recorded.Rows, diffSSEChunkRows(obs.UpstreamBody, 10, 33)...)
	}
	obs.Stream = stream
	obs.ClientHead = append([]byte(nil), obs.UpstreamHead...)
	return obs
}

func TestCompareDifferentialSSE_FaithfulExchangePasses(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", chunked), func(t *testing.T) {
			if ms := compareDifferentialSSE(diffSSEGoodObservation(chunked)); len(ms) != 0 {
				t.Errorf("faithful exchange reported mismatches: %+v", ms)
			}
		})
	}
	t.Run("rows out of order, boundary byte moved to the next event", func(t *testing.T) {
		obs := diffSSEGoodObservation(false)
		obs.Stream = []byte("data: a\r\r\ndata: b\n\n")
		obs.UpstreamBody, obs.ClientBody = obs.Stream, obs.Stream
		obs.Recorded.Rows = []differentialRawChunk{
			{ID: "b", Sequence: 9, Direction: "receive", Metadata: map[string]string{"protocol": "sse"}, Body: []byte("b"), Raw: []byte("\ndata: b\n\n"), HasRaw: true},
			{ID: "a", Sequence: 4, Direction: "receive", Metadata: map[string]string{"protocol": "sse"}, Body: []byte("a"), Raw: []byte("data: a\r\r"), HasRaw: true},
		}
		if ms := compareDifferentialSSE(obs); len(ms) != 0 {
			t.Errorf("faithful exchange reported mismatches: %+v", ms)
		}
	})
}

func TestCompareDifferentialSSE_EachMutationUnderItsOwnInvariant(t *testing.T) {
	flip := func(b []byte, i int) []byte {
		b = append([]byte(nil), b...)
		b[i] ^= 0x20
		return b
	}
	// rowIdx returns the index of the n-th row matching wireLevel / protocol.
	rowIdx := func(o *differentialSSEObservation, wireLevel, protocol string, n int) int {
		for i, r := range o.Recorded.Rows {
			if r.WireLevel == wireLevel && r.Metadata["protocol"] == protocol && r.Direction == "receive" {
				if n == 0 {
					return i
				}
				n--
			}
		}
		t.Fatalf("no %s/%s row %d", wireLevel, protocol, n)
		return -1
	}
	event := func(o *differentialSSEObservation, n int) *differentialRawChunk {
		return &o.Recorded.Rows[rowIdx(o, "semantic", "sse", n)]
	}
	tests := []struct {
		name    string
		chunked bool
		mutate  func(*differentialSSEObservation)
		want    string // the only invariant reported
		substr  string // must appear in a detail
	}{
		{"client head 1 byte changed", false, func(o *differentialSSEObservation) { o.ClientHead = flip(o.ClientHead, 20) }, "(i)", "offset 20"},
		{"upstream leg failed", false, func(o *differentialSSEObservation) { o.UpstreamErr = "write: reset" }, "(i)", "did not finish"},
		{"upstream accepted two connections", false, func(o *differentialSSEObservation) { o.UpstreamConns = 2 }, "(i)", "2 connections"},

		{"client body 1 byte changed", false, func(o *differentialSSEObservation) { o.ClientBody = flip(o.ClientBody, 3) }, "(ii)", "offset 3"},
		{"client body one event missing", false, func(o *differentialSSEObservation) {
			o.ClientBody = bytes.Replace(o.ClientBody, []byte("event: greet\nid: 1\ndata: hello\n\n"), nil, 1)
		}, "(ii)", "client body"},
		{"client leg failed", false, func(o *differentialSSEObservation) { o.ClientErr = "i/o timeout" }, "(ii)", "did not finish"},
		{"chunked client body 1 data byte changed", true, func(o *differentialSSEObservation) {
			o.ClientBody = flip(o.ClientBody, bytes.Index(o.ClientBody, []byte("hello")))
		}, "(ii)", "de-chunked"},
		{"chunked client body one event chunk missing", true, func(o *differentialSSEObservation) {
			ev := "event: greet\nid: 1\ndata: hello\n\n"
			o.ClientBody = bytes.Replace(o.ClientBody, []byte(fmt.Sprintf("%X\r\n%s\r\n", len(ev), ev)), nil, 1)
		}, "(ii)", "de-chunked"},
		{"chunked client body without last chunk", true, func(o *differentialSSEObservation) {
			o.ClientBody = bytes.TrimSuffix(o.ClientBody, []byte("0\r\n\r\n"))
		}, "(ii)", "before the last chunk"},
		{"chunked client body malformed size", true, func(o *differentialSSEObservation) { o.ClientBody[0] = 'z' }, "(ii)", "not well-formed"},
		{"chunked client body trailing garbage", true, func(o *differentialSSEObservation) { o.ClientBody = append(o.ClientBody, 'x') }, "(ii)", "after the last chunk"},
		{"chunked client body with trailers", true, func(o *differentialSSEObservation) {
			o.ClientBody = append(bytes.TrimSuffix(o.ClientBody, []byte("\r\n")), "X: 1\r\n\r\n"...)
		}, "(ii)", "bare last chunk"},

		{"recorded event raw 1 byte changed", false, func(o *differentialSSEObservation) { e := event(o, 1); e.Raw = flip(e.Raw, 0) }, "(iii)", "event rows' raw_bytes"},
		{"chunked recorded event raw 1 byte changed", true, func(o *differentialSSEObservation) { e := event(o, 0); e.Raw = flip(e.Raw, 4) }, "(iii)", "event blocks"},
		{"recorded event raw missing from the export", false, func(o *differentialSSEObservation) { e := event(o, 0); e.HasRaw = false }, "(iii)", "no exported raw_bytes"},
		{"chunked overlay 1 byte changed", true, func(o *differentialSSEObservation) {
			i := rowIdx(o, "h1-chunk", "http", 1)
			o.Recorded.Rows[i].Raw = flip(o.Recorded.Rows[i].Raw, 0)
		}, "(iii)", "h1-chunk rows"},
		{"chunked overlay last chunk dropped", true, func(o *differentialSSEObservation) {
			i := rowIdx(o, "h1-chunk", "http", 2)
			o.Recorded.Rows = append(o.Recorded.Rows[:i], o.Recorded.Rows[i+1:]...)
		}, "(iii)", "h1-chunk rows"},
		{"overlay rows on a close-delimited body", false, func(o *differentialSSEObservation) {
			o.Recorded.Rows = append(o.Recorded.Rows, diffSSEChunkRows([]byte("x"))...)
		}, "(iii)", "h1-chunk rows recorded"},
		{"duplicate event sequence", false, func(o *differentialSSEObservation) { event(o, 1).Sequence = event(o, 0).Sequence }, "(iii)", "share sequence"},
		{"wrong protocol", false, func(o *differentialSSEObservation) { o.Recorded.Protocol = "http" }, "(iii)", "protocol"},
		{"wrong state", false, func(o *differentialSSEObservation) { o.Recorded.State = "error" }, "(iii)", "state"},
		{"extra stream", false, func(o *differentialSSEObservation) { o.Recorded.NewFlows = 2 }, "(iii)", "2 streams"},
		{"original_response present", false, func(o *differentialSSEObservation) { o.Recorded.HasOriginalResponse = true }, "(iii)", "original_response"},
		{"variant row", false, func(o *differentialSSEObservation) {
			r := *event(o, 0)
			r.Variant, r.Sequence = "original", 50
			o.Recorded.Rows = append(o.Recorded.Rows, r)
		}, "(iii)", "variant"},

		{"recorded event data changed", false, func(o *differentialSSEObservation) { event(o, 1).Body = []byte("two\nlinez") }, "(iv)", "Data:two\nlinez"},
		{"recorded sse_event changed", true, func(o *differentialSSEObservation) { event(o, 0).Metadata["sse_event"] = "greeT" }, "(iv)", "greeT"},
		{"recorded sse_id dropped", false, func(o *differentialSSEObservation) { delete(event(o, 0).Metadata, "sse_id") }, "(iv)", "event 0"},
		{"recorded sse_retry_ms changed", false, func(o *differentialSSEObservation) { event(o, 1).Metadata["sse_retry_ms"] = "25" }, "(iv)", "Retry:25"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffSSEGoodObservation(tt.chunked)
			tt.mutate(&obs)
			assertDiffSSEOnly(t, compareDifferentialSSE(obs), tt.want, tt.substr)
		})
	}

	// Dropping one recorded event changes both the raw concatenation and
	// the event list: it must fail (iii) and (iv), nothing else.
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("one event row dropped/chunked=%v", chunked), func(t *testing.T) {
			obs := diffSSEGoodObservation(chunked)
			i := rowIdx(&obs, "semantic", "sse", 0)
			obs.Recorded.Rows = append(obs.Recorded.Rows[:i], obs.Recorded.Rows[i+1:]...)
			ms := compareDifferentialSSE(obs)
			invs := map[string]bool{}
			for _, m := range ms {
				invs[m.Invariant] = true
			}
			if len(invs) != 2 || !invs["(iii)"] || !invs["(iv)"] {
				t.Errorf("got invariants %v, want exactly (iii) and (iv): %+v", invs, ms)
			}
		})
	}
}

// assertDiffSSEOnly requires ms to be non-empty, all under want, and one
// detail to contain substr.
func assertDiffSSEOnly(t *testing.T, ms []DifferentialMismatch, want, substr string) {
	t.Helper()
	if len(ms) == 0 {
		t.Fatalf("no mismatch reported, want %s", want)
	}
	found := false
	for _, m := range ms {
		if m.Invariant != want {
			t.Errorf("mismatch under %s, want only %s: %s", m.Invariant, want, m.Detail)
		}
		if strings.Contains(m.Detail, substr) {
			found = true
		}
	}
	if !found {
		t.Errorf("no detail contains %q: %+v", substr, ms)
	}
}
