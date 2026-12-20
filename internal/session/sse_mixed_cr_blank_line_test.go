package session

import (
	"bytes"
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
)

// A CR-only blank line after an LF- or CRLF-terminated line ends the
// event (WHATWG HTML §9.2 allows CR, LF or CRLF for every line, blank
// lines included). These tests drive driveSSEEventLoop — the seam shared
// by every SSE path — with the event stream of each mixed form:
//
//   - chunkedTE=true: HTTP/1.x with a chunked response body,
//   - chunkedTE=false: HTTP/1.x close-delimited, and the HTTP/2 path
//     (runUpgradeSSEOverH2 calls driveSSEEventLoop with chunkedTE=false;
//     testing the h2 contract at this seam instead of through a full h2
//     listener follows sse_event_too_large_h2_test.go).
var sseMixedCRBlankLineForms = []struct {
	name   string
	first  string // first event's wire bytes through its blank line
	second string
}{
	{name: "lf then cr blank line", first: "data: a\n\r", second: "data: b\n\n"},
	{name: "crlf then cr blank line", first: "data: a\r\n\r", second: "data: b\n\n"},
}

var sseMixedCRBlankLinePaths = []struct {
	name      string
	chunkedTE bool
}{
	{name: "h1 chunked", chunkedTE: true},
	{name: "h1 close-delimited", chunkedTE: false},
	{name: "h2 seam", chunkedTE: false},
}

// sseRecordedEventRaws returns the RawBytes of every recorded SSE event
// flow, in record order.
func sseRecordedEventRaws(store *sseH2RecordStub) []string {
	var out []string
	for _, fl := range store.snapshotFlows() {
		out = append(out, string(fl.RawBytes))
	}
	return out
}

// TestDriveSSEEventLoop_MixedCRBlankLine_RecordsBothEvents: each event
// is recorded on its own, with its own wire bytes as Raw.
func TestDriveSSEEventLoop_MixedCRBlankLine_RecordsBothEvents(t *testing.T) {
	for _, form := range sseMixedCRBlankLineForms {
		for _, path := range sseMixedCRBlankLinePaths {
			t.Run(form.name+"/"+path.name, func(t *testing.T) {
				store := &sseH2RecordStub{}
				p := pipeline.New(pipeline.NewRecordStep(store, nil))
				got := runSSERawWinsLoop(t, p, form.first+form.second, path.chunkedTE, 4096)

				raws := sseRecordedEventRaws(store)
				want := []string{form.first, form.second}
				if len(raws) != len(want) || raws[0] != want[0] || raws[1] != want[1] {
					t.Errorf("recorded event Raw = %q, want %q", raws, want)
				}
				wantWire := expectedSSEWire(t, path.chunkedTE, []byte(form.first), []byte(form.second))
				if !bytes.Equal(got, wantWire) {
					t.Errorf("client wire =\n%q\nwant\n%q", got, wantWire)
				}
			})
		}
	}
}

// dropSSEDataStep drops the SSE event whose data equals data.
type dropSSEDataStep struct{ data string }

func (s dropSSEDataStep) Process(_ context.Context, env *envelope.Envelope) pipeline.Result {
	if m, ok := env.Message.(*envelope.SSEMessage); ok && m.Data == s.data {
		return pipeline.Result{Action: pipeline.Drop}
	}
	return pipeline.Result{}
}

// TestDriveSSEEventLoop_MixedCRBlankLine_RewriteKeepsSecondEvent: a
// Transform that rewrites the first event re-encodes only that event, so
// the second must still reach the client in its upstream form; dropping
// the first must not drop the second either.
func TestDriveSSEEventLoop_MixedCRBlankLine_RewriteKeepsSecondEvent(t *testing.T) {
	newTE := func(t *testing.T) *sserules.TransformEngine {
		t.Helper()
		r, err := sserules.CompileTransformRule("set-a", 0, "", "", "", "^a$", nil, nil, nil,
			sserules.TransformSetData, "", "", "TRANSFORMED", "", "", "", "", 0)
		if err != nil {
			t.Fatalf("CompileTransformRule: %v", err)
		}
		te := sserules.NewTransformEngine()
		te.AddRule(*r)
		return te
	}
	for _, form := range sseMixedCRBlankLineForms {
		for _, path := range sseMixedCRBlankLinePaths {
			t.Run(form.name+"/transform/"+path.name, func(t *testing.T) {
				store := &sseH2RecordStub{}
				p := buildSSERawWinsPipeline(pluginv2.NewEngine(nil), newTE(t), store)
				got := runSSERawWinsLoop(t, p, form.first+form.second, path.chunkedTE, 4096)
				want := expectedSSEWire(t, path.chunkedTE,
					canonicalSSE(t, &envelope.SSEMessage{Data: "TRANSFORMED"}), []byte(form.second))
				if !bytes.Equal(got, want) {
					t.Errorf("client wire =\n%q\nwant\n%q", got, want)
				}
			})
			t.Run(form.name+"/drop/"+path.name, func(t *testing.T) {
				store := &sseH2RecordStub{}
				p := pipeline.New(dropSSEDataStep{data: "a"}, pipeline.NewRecordStep(store, nil))
				got := runSSERawWinsLoop(t, p, form.first+form.second, path.chunkedTE, 4096)
				want := expectedSSEWire(t, path.chunkedTE, []byte(form.second))
				if !bytes.Equal(got, want) {
					t.Errorf("client wire =\n%q\nwant\n%q", got, want)
				}
			})
		}
	}
}
