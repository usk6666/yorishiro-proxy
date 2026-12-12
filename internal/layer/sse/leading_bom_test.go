package sse

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// USK-1457: WHATWG HTML §9.2.6 skips one UTF-8 BOM at the very start of
// the stream. The BOM is skipped only when interpreting fields; RawBytes
// keeps it, as observed on the wire.

type bomWantEvent struct {
	data string
	id   string
	raw  string
}

func collectSSEEvents(t *testing.T, p *SSEParser) []bomWantEvent {
	t.Helper()
	var out []bomWantEvent
	for {
		ev, err := p.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("Next() error: %v", err)
		}
		out = append(out, bomWantEvent{data: ev.Data, id: ev.ID, raw: string(ev.RawBytes)})
	}
}

func TestSSEParser_Next_LeadingBOM(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []bomWantEvent
	}{
		{
			name:  "leading BOM is skipped for fields, kept in RawBytes",
			input: "\xEF\xBB\xBFdata: a\n\ndata: b\n\n",
			want: []bomWantEvent{
				{data: "a", raw: "\xEF\xBB\xBFdata: a\n\n"},
				{data: "b", raw: "data: b\n\n"},
			},
		},
		{
			name:  "leading BOM before a directive block",
			input: "\xEF\xBB\xBFdata: a\nid: 1\n\n",
			want:  []bomWantEvent{{data: "a", id: "1", raw: "\xEF\xBB\xBFdata: a\nid: 1\n\n"}},
		},
		{
			name:  "BOM at the start of a later event is not skipped",
			input: "data: a\n\n\xEF\xBB\xBFdata: b\nid: 2\n\n",
			want: []bomWantEvent{
				{data: "a", raw: "data: a\n\n"},
				{data: "", id: "2", raw: "\xEF\xBB\xBFdata: b\nid: 2\n\n"},
			},
		},
		{
			name:  "double BOM at the start skips exactly one",
			input: "\xEF\xBB\xBF\xEF\xBB\xBFdata: a\nid: 1\n\n",
			want:  []bomWantEvent{{data: "", id: "1", raw: "\xEF\xBB\xBF\xEF\xBB\xBFdata: a\nid: 1\n\n"}},
		},
	}
	readers := []struct {
		name string
		wrap func(io.Reader) io.Reader
	}{
		{name: "one read", wrap: func(r io.Reader) io.Reader { return r }},
		{name: "one byte per read", wrap: iotest.OneByteReader},
	}
	for _, tt := range tests {
		for _, rd := range readers {
			t.Run(tt.name+"/"+rd.name, func(t *testing.T) {
				p := NewSSEParser(rd.wrap(strings.NewReader(tt.input)), 0)
				got := collectSSEEvents(t, p)
				if len(got) != len(tt.want) {
					t.Fatalf("events = %+v, want %+v", got, tt.want)
				}
				for i := range got {
					if got[i] != tt.want[i] {
						t.Errorf("event %d = %+v, want %+v", i, got[i], tt.want[i])
					}
				}
			})
		}
	}
}

// TestParseEventBlock_StreamStart: the per-cut parse used by the live
// relay skips a leading BOM only for the cut that starts the stream.
func TestParseEventBlock_StreamStart(t *testing.T) {
	raw := []byte("\xEF\xBB\xBFdata: a\nid: 1\n\n")
	tests := []struct {
		name        string
		streamStart bool
		wantData    string
	}{
		{name: "stream start skips the BOM", streamStart: true, wantData: "a"},
		{name: "later cut keeps the BOM in the field name", streamStart: false, wantData: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := ParseEventBlock(raw, tt.streamStart)
			if err != nil {
				t.Fatalf("ParseEventBlock: %v", err)
			}
			if ev == nil {
				t.Fatal("ParseEventBlock returned no event")
			}
			if ev.Data != tt.wantData || ev.ID != "1" {
				t.Errorf("event data=%q id=%q, want data=%q id=%q", ev.Data, ev.ID, tt.wantData, "1")
			}
			if string(ev.RawBytes) != string(raw) {
				t.Errorf("RawBytes = %q, want %q", ev.RawBytes, raw)
			}
		})
	}
}
