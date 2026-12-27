package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// USK-1494: while a streamed HTTP body is forwarded, RecordStep keeps two
// record copies of it (decoded body, raw wire bytes). Each stays in memory
// up to body_spill_threshold and moves to a temp file in body_spill_dir past
// it; the saved record is the same as with no spill, the temp files are gone
// once the body ended, and a spill failure never stops the forwarding.

// spillFakeSource is a BodyStreamSource the shape the HTTP/1.x and HTTP/2
// producers have (copied from internal/envelope/bodystream_test.go): Read
// returns up to chunk semantic bytes, and the producer reports the wire
// bytes it consumed for them through EmitRaw — here the chunk with a
// two-byte framing prefix, so the raw copy differs from the decoded one.
type spillFakeSource struct {
	bs     *envelope.BodyStream
	data   []byte
	chunk  int
	endErr error
	result envelope.BodyResult
}

const spillRawPrefix = "R:"

func (f *spillFakeSource) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		if f.endErr != nil {
			return 0, f.endErr
		}
		return 0, io.EOF
	}
	n := len(p)
	if n > f.chunk {
		n = f.chunk
	}
	n = copy(p[:n], f.data)
	f.data = f.data[n:]
	f.bs.EmitRaw(append([]byte(spillRawPrefix), p[:n]...))
	return n, nil
}

// Finish reports a non-EOF cause as the result error, as the real producers
// do (BodyStream.Read then returns it to the reader).
func (f *spillFakeSource) Finish(cause error) envelope.BodyResult {
	res := f.result
	if res.Err == nil && cause != io.EOF {
		res.Err = cause
	}
	return res
}

// spillRawImage is the raw body the fake source reports for body.
func spillRawImage(body []byte, chunk int) []byte {
	var out []byte
	for len(body) > 0 {
		n := chunk
		if n > len(body) {
			n = len(body)
		}
		out = append(out, spillRawPrefix...)
		out = append(out, body[:n]...)
		body = body[n:]
	}
	return out
}

func spillBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// newSpillStreamedResponse builds the Receive envelope internal/layer/http1
// emits for a streamed response: Raw is the head only and the body is a
// BodyStream.
func newSpillStreamedResponse(body []byte, chunk int, head []byte) (*envelope.Envelope, *envelope.BodyStream, *spillFakeSource) {
	src := &spillFakeSource{data: append([]byte(nil), body...), chunk: chunk}
	bs := envelope.NewBodyStream(src)
	src.bs = bs
	if head == nil {
		head = []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
	}
	env := &envelope.Envelope{
		StreamID:  "s1",
		FlowID:    "f1",
		Direction: envelope.Receive,
		Sequence:  1,
		Protocol:  envelope.ProtocolHTTP,
		Raw:       head,
		Message: &envelope.HTTPMessage{
			Status:       200,
			StatusReason: "OK",
			Headers:      []envelope.KeyValue{{Name: "Transfer-Encoding", Value: "chunked"}},
			BodyStream:   bs,
		},
	}
	return env, bs, src
}

// readSpill reads n semantic bytes (or to the end when n < 0) from bs.
func readSpill(t *testing.T, bs *envelope.BodyStream, n int) ([]byte, error) {
	t.Helper()
	var got []byte
	p := make([]byte, 64<<10)
	for n < 0 || len(got) < n {
		want := len(p)
		if n >= 0 && n-len(got) < want {
			want = n - len(got)
		}
		k, err := bs.Read(p[:want])
		got = append(got, p[:k]...)
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// spillFiles lists the body-spill temp files in dir.
func spillFiles(t *testing.T, dir string) map[string]int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read spill dir: %v", err)
	}
	out := map[string]int64{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), config.BodySpillPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatalf("stat %s: %v", e.Name(), err)
		}
		out[e.Name()] = info.Size()
	}
	return out
}

// saveFlowFailWriter fails SaveFlow only, so the Stream row is created and
// the body observed as usual.
type saveFlowFailWriter struct{ mockWriter }

func (w *saveFlowFailWriter) SaveFlow(context.Context, *flow.Flow) error {
	return errors.New("injected SaveFlow failure")
}

// warnCounter is a slog.Handler that keeps every WARN record's message.
type warnCounter struct {
	mu   sync.Mutex
	msgs []string
}

func (h *warnCounter) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (h *warnCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.mu.Lock()
		h.msgs = append(h.msgs, r.Message)
		h.mu.Unlock()
	}
	return nil
}
func (h *warnCounter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *warnCounter) WithGroup(string) slog.Handler      { return h }

func (h *warnCounter) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.msgs)
}

const (
	spillTestThreshold = 64 << 10
	spillTestCap       = 1 << 20
	spillTestChunk     = 16 << 10
)

// TestRecordStep_StreamSpill_MidStreamAboveThreshold: once more than the
// threshold of a body was forwarded, both record copies are in temp files in
// the spill dir — every byte observed so far is on disk, none held in memory.
func TestRecordStep_StreamSpill_MidStreamAboveThreshold(t *testing.T) {
	dir := t.TempDir()
	w := &mockWriter{}
	step := NewRecordStep(w, nil,
		WithMaxBodySize(spillTestCap),
		WithBodySpillDir(dir),
		WithBodySpillThreshold(spillTestThreshold))
	body := spillBody(512 << 10)
	env, bs, _ := newSpillStreamedResponse(body, spillTestChunk, nil)
	head := append([]byte(nil), env.Raw...)

	step.Process(context.Background(), env)

	const readMid = 256 << 10
	if _, err := readSpill(t, bs, readMid); err != nil {
		t.Fatalf("read first part: %v", err)
	}
	files := spillFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("mid-stream spill files = %v, want 2 (decoded body + raw bytes)", files)
	}
	rawMid := int64(len(spillRawImage(body[:readMid], spillTestChunk)))
	var sizes []int64
	for _, n := range files {
		sizes = append(sizes, n)
	}
	if !(sizes[0] == readMid && sizes[1] == rawMid) && !(sizes[1] == readMid && sizes[0] == rawMid) {
		t.Errorf("spill file sizes = %v, want {%d, %d}: every observed byte on disk", sizes, readMid, rawMid)
	}

	rest, err := readSpill(t, bs, -1)
	if err != io.EOF {
		t.Fatalf("read rest: %v", err)
	}
	if got := int64(readMid + len(rest)); got != int64(len(body)) {
		t.Fatalf("forwarded %d bytes, want %d", got, len(body))
	}
	if len(w.flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(w.flows))
	}
	fl := w.flows[0]
	if !bytes.Equal(fl.Body, body) {
		t.Errorf("recorded Body len = %d, want %d (identical)", len(fl.Body), len(body))
	}
	wantRaw := append(append([]byte(nil), head...), spillRawImage(body, spillTestChunk)...)
	if !bytes.Equal(fl.RawBytes, wantRaw) {
		t.Errorf("recorded RawBytes len = %d, want %d (identical)", len(fl.RawBytes), len(wantRaw))
	}
	if left := spillFiles(t, dir); len(left) != 0 {
		t.Errorf("spill files left after the body ended: %v", left)
	}
}

// TestRecordStep_StreamSpill_RecordIdenticalToInMemory is a
// characterization test: the saved record (Body, RawBytes, BodyTruncated,
// metadata, trailers) is the same whether the copies spilled or not. It
// passes before USK-1494 (nothing spills) and must keep passing after.
func TestRecordStep_StreamSpill_RecordIdenticalToInMemory(t *testing.T) {
	bigHead := []byte("HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("h", 200<<10) + "\r\nTransfer-Encoding: chunked\r\n\r\n")
	// producerAnomaly: the source reports its own AnomalyRawBodyTruncated.
	// finishStreamedFlow writes producer anomalies after the record-cap mark,
	// so it overwrites that mark; it is kept to one dedicated case so the
	// other cases compare the cap mark itself. wantCapMark: the record cap
	// cut the raw copy, so the cap note must be present on both paths.
	cases := []struct {
		name            string
		cap             int64
		threshold       int64
		bodyLen         int
		head            []byte
		modified        bool
		producerAnomaly bool
		wantCapMark     bool
	}{
		{name: "below threshold", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: 10 << 10},
		{name: "above threshold below cap", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: 300 << 10},
		{name: "above cap", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: 3 << 19, wantCapMark: true},
		{name: "exactly cap", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: spillTestCap, wantCapMark: true},
		{name: "head over cap", cap: 128 << 10, threshold: 16 << 10, bodyLen: 100 << 10, head: bigHead, wantCapMark: true},
		{name: "modified variant", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: 300 << 10, modified: true},
		{name: "above cap with producer anomaly", cap: spillTestCap, threshold: spillTestThreshold, bodyLen: 3 << 19, producerAnomaly: true},
	}
	record := func(t *testing.T, cap, threshold int64, bodyLen int, head []byte, modified, producerAnomaly bool) []*flow.Flow {
		t.Helper()
		w := &mockWriter{}
		step := NewRecordStep(w, nil,
			WithMaxBodySize(cap),
			WithBodySpillDir(t.TempDir()),
			WithBodySpillThreshold(threshold))
		env, bs, src := newSpillStreamedResponse(spillBody(bodyLen), spillTestChunk, head)
		src.result = envelope.BodyResult{
			Trailers: []envelope.KeyValue{{Name: "X-Checksum", Value: "abc"}},
		}
		if producerAnomaly {
			src.result.Anomalies = []envelope.Anomaly{{Type: envelope.AnomalyRawBodyTruncated, Detail: "parser cut"}}
		}
		ctx := context.Background()
		if modified {
			snap := env.Clone()
			snap.Message.(*envelope.HTTPMessage).Headers = []envelope.KeyValue{{Name: "Transfer-Encoding", Value: "chunked"}, {Name: "X-Orig", Value: "1"}}
			ctx = withSnapshot(ctx, snap)
		}
		step.Process(ctx, env)
		if _, err := readSpill(t, bs, -1); err != io.EOF {
			t.Fatalf("read: %v", err)
		}
		return w.flows
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spilled := record(t, tc.cap, tc.threshold, tc.bodyLen, tc.head, tc.modified, tc.producerAnomaly)
			inMem := record(t, tc.cap, tc.cap+1, tc.bodyLen, tc.head, tc.modified, tc.producerAnomaly)
			if len(spilled) != len(inMem) || len(spilled) == 0 {
				t.Fatalf("flows: spill=%d in-memory=%d", len(spilled), len(inMem))
			}
			for i := range spilled {
				a, b := spilled[i], inMem[i]
				if !bytes.Equal(a.Body, b.Body) {
					t.Errorf("flow %d Body len %d vs %d", i, len(a.Body), len(b.Body))
				}
				if !bytes.Equal(a.RawBytes, b.RawBytes) {
					t.Errorf("flow %d RawBytes len %d vs %d", i, len(a.RawBytes), len(b.RawBytes))
				}
				if a.BodyTruncated != b.BodyTruncated {
					t.Errorf("flow %d BodyTruncated %v vs %v", i, a.BodyTruncated, b.BodyTruncated)
				}
				if !reflect.DeepEqual(a.Metadata, b.Metadata) {
					t.Errorf("flow %d Metadata\n spill:     %v\n in-memory: %v", i, a.Metadata, b.Metadata)
				}
				if !reflect.DeepEqual(a.Trailers, b.Trailers) {
					t.Errorf("flow %d Trailers %v vs %v", i, a.Trailers, b.Trailers)
				}
				if tc.wantCapMark {
					for side, fl := range map[string]*flow.Flow{"spill": a, "in-memory": b} {
						if note := fl.Metadata[rawTruncatedMetadataKey]; !strings.Contains(note, "max_record_body_size") {
							t.Errorf("flow %d %s %s = %q, want the record-cap note", i, side, rawTruncatedMetadataKey, note)
						}
					}
				}
			}
		})
	}
}

// TestRecordStep_StreamSpill_NoTempFileLeft: whichever way the body ends,
// the temp files that existed while it was forwarded are gone afterwards.
func TestRecordStep_StreamSpill_NoTempFileLeft(t *testing.T) {
	cases := []struct {
		name     string
		endErr   error
		saveFail bool
		end      func(t *testing.T, bs *envelope.BodyStream)
		// noSpill: the body ends before anything was observed.
		noSpill bool
	}{
		{name: "clean end", end: func(t *testing.T, bs *envelope.BodyStream) {
			if _, err := readSpill(t, bs, -1); err != io.EOF {
				t.Fatalf("read: %v", err)
			}
		}},
		{name: "source error", endErr: errors.New("peer reset"), end: func(t *testing.T, bs *envelope.BodyStream) {
			if _, err := readSpill(t, bs, -1); err == nil || err == io.EOF {
				t.Fatalf("read: err = %v, want the source error", err)
			}
		}},
		{name: "close mid-read", end: func(t *testing.T, bs *envelope.BodyStream) { _ = bs.Close() }},
		{name: "close before any read", noSpill: true, end: func(t *testing.T, bs *envelope.BodyStream) { _ = bs.Close() }},
		{name: "save flow fails", saveFail: true, end: func(t *testing.T, bs *envelope.BodyStream) {
			if _, err := readSpill(t, bs, -1); err != io.EOF {
				t.Fatalf("read: %v", err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var w flow.Writer = &mockWriter{}
			if tc.saveFail {
				w = &saveFlowFailWriter{}
			}
			step := NewRecordStep(w, nil,
				WithMaxBodySize(spillTestCap),
				WithBodySpillDir(dir),
				WithBodySpillThreshold(spillTestThreshold))
			env, bs, src := newSpillStreamedResponse(spillBody(512<<10), spillTestChunk, nil)
			src.endErr = tc.endErr

			step.Process(context.Background(), env)
			if !tc.noSpill {
				if _, err := readSpill(t, bs, 256<<10); err != nil {
					t.Fatalf("read first part: %v", err)
				}
				if files := spillFiles(t, dir); len(files) == 0 {
					t.Fatalf("no spill file while the body was forwarded past the threshold")
				}
			}
			tc.end(t, bs)

			if left := spillFiles(t, dir); len(left) != 0 {
				t.Errorf("spill files left after the body ended: %v", left)
			}
			if mw, ok := w.(*mockWriter); ok && len(mw.flows) != 1 {
				t.Errorf("flows = %d, want 1", len(mw.flows))
			}
		})
	}
}

// TestRecordStep_StreamSpill_UnusableDir: when the temp file cannot be
// created, the reader still gets every byte; the record keeps the leading
// threshold bytes of each copy, is marked cut, and one WARN per copy is
// logged.
func TestRecordStep_StreamSpill_UnusableDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does-not-exist")
	w := &mockWriter{}
	warns := &warnCounter{}
	step := NewRecordStep(w, slog.New(warns),
		WithMaxBodySize(spillTestCap),
		WithBodySpillDir(dir),
		WithBodySpillThreshold(spillTestThreshold))
	body := spillBody(512 << 10)
	env, bs, _ := newSpillStreamedResponse(body, spillTestChunk, nil)
	head := append([]byte(nil), env.Raw...)

	step.Process(context.Background(), env)
	got, err := readSpill(t, bs, -1)
	if err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("reader got %d bytes, want all %d", len(got), len(body))
	}
	if len(w.flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(w.flows))
	}
	fl := w.flows[0]
	if !bytes.Equal(fl.Body, body[:spillTestThreshold]) {
		t.Errorf("recorded Body len = %d, want the leading %d bytes", len(fl.Body), spillTestThreshold)
	}
	if !fl.BodyTruncated {
		t.Errorf("BodyTruncated = false, want true")
	}
	wantRaw := append(append([]byte(nil), head...), spillRawImage(body, spillTestChunk)[:spillTestThreshold]...)
	if !bytes.Equal(fl.RawBytes, wantRaw) {
		t.Errorf("recorded RawBytes len = %d, want %d (head + leading threshold bytes)", len(fl.RawBytes), len(wantRaw))
	}
	if d := fl.Metadata[rawTruncatedKey]; !strings.Contains(d, "body spill") {
		t.Errorf("metadata %s = %q, want a detail naming the spill failure", rawTruncatedKey, d)
	}
	if n := warns.count(); n != 2 {
		t.Errorf("WARN records = %d (%v), want 2 (one per copy)", n, warns.msgs)
	}
}
