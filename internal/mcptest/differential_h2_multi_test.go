package mcptest

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// Unit self-checks for the cascade note of AssertDifferentialH2Multi
// (USK-1446): once a stream leaves a shared HPACK decoder's table
// unknown, a later stream's failures are marked as a possible cascade.

// diffH2TestMultiObservations returns n good observations of one
// connection: every stream sends the same request and response, each
// direction's header blocks come from ONE encoder, so streams 2..n
// reference the dynamic-table entries stream 1 added.
func diffH2TestMultiObservations(n int) []differentialH2Observation {
	var sendBuf, recvBuf bytes.Buffer
	sendEnc, recvEnc := hpack.NewEncoder(&sendBuf), hpack.NewEncoder(&recvBuf)
	dump := func(enc *hpack.Encoder, buf *bytes.Buffer, m H2Message) []byte {
		buf.Reset()
		for _, f := range m.Headers {
			_ = enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value})
		}
		return append(append([]byte(nil), buf.Bytes()...), bytes.Join(m.Data, nil)...)
	}
	out := make([]differentialH2Observation, n)
	for i := range out {
		o := diffH2TestGoodObservation()
		o.Recorded.RawRequest = dump(sendEnc, &sendBuf, o.Result.Request)
		o.Recorded.RawResponse = dump(recvEnc, &recvBuf, o.Response)
		out[i] = o
	}
	return out
}

// runDiffH2TestMulti checks obs as one connection, with one shared
// decoder per direction, and returns each stream's error lines.
func runDiffH2TestMulti(obs []differentialH2Observation) [][]string {
	sendDec, recvDec := hpack.NewDecoder(4096, nil), hpack.NewDecoder(4096, nil)
	brokenAt := 0
	out := make([][]string, len(obs))
	for i, o := range obs {
		o.SendDec, o.RecvDec = sendDec, recvDec
		_, _, out[i] = checkDifferentialH2MultiStream(i, o, &brokenAt)
	}
	return out
}

func TestCheckDifferentialH2MultiStream_GoodConnectionHasNoLines(t *testing.T) {
	for i, lines := range runDiffH2TestMulti(diffH2TestMultiObservations(3)) {
		if len(lines) != 0 {
			t.Errorf("stream %d: %q, want no lines", i+1, lines)
		}
	}
}

// A stream whose raw dump cannot be split, or whose header block fails to
// decode, never feeds (all of) its blocks to the shared decoder: the next
// stream's lines must carry the cascade note, and the breaking stream's
// own lines must not.
func TestCheckDifferentialH2MultiStream_MarksCascadeAfterLostDecoderState(t *testing.T) {
	const cascade = "may cascade from the HPACK decode failure on stream 1"
	tests := []struct {
		name   string
		break1 func(o *differentialH2Observation)
	}{
		{"send raw dump cannot be split", func(o *differentialH2Observation) {
			raw := o.Recorded.RawRequest
			o.Recorded.RawRequest = append(raw[:len(raw)-1:len(raw)-1], 'X')
		}},
		{"receive raw dump cannot be split", func(o *differentialH2Observation) {
			raw := o.Recorded.RawResponse
			o.Recorded.RawResponse = append(raw[:len(raw)-1:len(raw)-1], 'X')
		}},
		{"send header block does not decode", func(o *differentialH2Observation) {
			o.Recorded.RawRequest = append([]byte{0xff}, o.Recorded.RawRequest...)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obs := diffH2TestMultiObservations(3)
			tc.break1(&obs[0])
			got := runDiffH2TestMulti(obs)
			if len(got[0]) == 0 {
				t.Fatalf("stream 1: no lines, want the broken recording reported")
			}
			for _, l := range got[0] {
				if strings.Contains(l, cascade) {
					t.Errorf("stream 1 line %q carries the cascade note, want it only on later streams", l)
				}
			}
			if len(got[1]) == 0 {
				t.Fatalf("stream 2: no lines, want the desynced decoder's failures reported")
			}
			for _, l := range got[1] {
				if !strings.Contains(l, cascade) {
					t.Errorf("stream 2 line %q lacks %q", l, cascade)
				}
			}
		})
	}
}
