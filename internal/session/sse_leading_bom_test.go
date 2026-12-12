package session

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
)

// USK-1457: a UTF-8 BOM at the very start of an SSE stream is skipped
// when interpreting fields (WHATWG HTML §9.2.6), so the first event is
// recorded with its values; the recorded Raw and the client wire keep
// the BOM. These drive driveSSEEventLoop — the seam shared by the h1
// chunked, h1 close-delimited and h2 paths (sseMixedCRBlankLinePaths).

const sseBOM = "\xEF\xBB\xBF"

// sseRecordedEvent is the recorded value of one SSE event flow.
type sseRecordedEvent struct {
	data string
	id   string
	raw  string
}

func sseRecordedEvents(store *sseH2RecordStub) []sseRecordedEvent {
	var out []sseRecordedEvent
	for _, fl := range store.snapshotFlows() {
		out = append(out, sseRecordedEvent{data: string(fl.Body), id: fl.Metadata["sse_id"], raw: string(fl.RawBytes)})
	}
	return out
}

func TestDriveSSEEventLoop_LeadingBOM_Recording(t *testing.T) {
	tests := []struct {
		name   string
		blocks []string // the stream, one entry per event cut
		want   []sseRecordedEvent
	}{
		{
			name:   "leading BOM",
			blocks: []string{sseBOM + "data: a\n\n", "data: b\n\n"},
			want: []sseRecordedEvent{
				{data: "a", raw: sseBOM + "data: a\n\n"},
				{data: "b", raw: "data: b\n\n"},
			},
		},
		{
			name:   "leading BOM with a directive",
			blocks: []string{sseBOM + "data: a\nid: 1\n\n"},
			want:   []sseRecordedEvent{{data: "a", id: "1", raw: sseBOM + "data: a\nid: 1\n\n"}},
		},
		{
			name:   "BOM at the start of a later event is not skipped",
			blocks: []string{"data: a\n\n", sseBOM + "data: b\nid: 2\n\n"},
			want: []sseRecordedEvent{
				{data: "a", raw: "data: a\n\n"},
				{data: "", id: "2", raw: sseBOM + "data: b\nid: 2\n\n"},
			},
		},
		{
			name:   "double BOM at the start skips exactly one",
			blocks: []string{sseBOM + sseBOM + "data: a\nid: 1\n\n"},
			want:   []sseRecordedEvent{{data: "", id: "1", raw: sseBOM + sseBOM + "data: a\nid: 1\n\n"}},
		},
	}
	for _, tt := range tests {
		for _, path := range sseMixedCRBlankLinePaths {
			t.Run(tt.name+"/"+path.name, func(t *testing.T) {
				store := &sseH2RecordStub{}
				p := pipeline.New(pipeline.NewRecordStep(store, nil))
				var upstream string
				var payloads [][]byte
				for _, b := range tt.blocks {
					upstream += b
					payloads = append(payloads, []byte(b))
				}
				got := runSSERawWinsLoop(t, p, upstream, path.chunkedTE, 4096)

				rec := sseRecordedEvents(store)
				if len(rec) != len(tt.want) {
					t.Fatalf("recorded events = %+v, want %+v", rec, tt.want)
				}
				for i := range rec {
					if rec[i] != tt.want[i] {
						t.Errorf("recorded event %d = %+v, want %+v", i, rec[i], tt.want[i])
					}
				}
				wantWire := expectedSSEWire(t, path.chunkedTE, payloads...)
				if !bytes.Equal(got, wantWire) {
					t.Errorf("client wire =\n%q\nwant\n%q", got, wantWire)
				}
			})
		}
	}
}

// TestDriveSSEEventLoop_LeadingBOM_RewriteAndDrop: a Transform matching
// the first event's data fires (the BOM no longer hides the data field)
// and its re-encode is canonical, without the BOM; the second event
// goes out verbatim. Dropping the first event withholds its whole cut,
// BOM included.
func TestDriveSSEEventLoop_LeadingBOM_RewriteAndDrop(t *testing.T) {
	const first, second = sseBOM + "data: a\n\n", "data: b\n\n"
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
	for _, path := range sseMixedCRBlankLinePaths {
		t.Run("transform/"+path.name, func(t *testing.T) {
			store := &sseH2RecordStub{}
			p := buildSSERawWinsPipeline(pluginv2.NewEngine(nil), newTE(t), store)
			got := runSSERawWinsLoop(t, p, first+second, path.chunkedTE, 4096)
			canon := canonicalSSE(t, &envelope.SSEMessage{Data: "TRANSFORMED"})
			want := expectedSSEWire(t, path.chunkedTE, canon, []byte(second))
			if !bytes.Equal(got, want) {
				t.Errorf("client wire =\n%q\nwant\n%q", got, want)
			}
			assertSSEModifiedRaw(t, store, canon)
			var originalRaw string
			for _, fl := range store.snapshotFlows() {
				if fl.Metadata["variant"] == "original" {
					originalRaw = string(fl.RawBytes)
				}
			}
			if originalRaw != first {
				t.Errorf("original variant RawBytes = %q, want %q", originalRaw, first)
			}
		})
		t.Run("drop/"+path.name, func(t *testing.T) {
			store := &sseH2RecordStub{}
			p := pipeline.New(dropSSEDataStep{data: "a"}, pipeline.NewRecordStep(store, nil))
			got := runSSERawWinsLoop(t, p, first+second, path.chunkedTE, 4096)
			want := expectedSSEWire(t, path.chunkedTE, []byte(second))
			if !bytes.Equal(got, want) {
				t.Errorf("client wire =\n%q\nwant\n%q", got, want)
			}
		})
	}
}
