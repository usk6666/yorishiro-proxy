package grpcweb

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1451: an application/grpc-web-text body may be the concatenation of
// separately padded base64 pieces (a peer that encodes each LPM frame on
// its own), so '=' appears in the middle of the body. The Layer decodes it
// piece by piece, records each message and the trailers, and still
// forwards the observed body byte for byte when nobody edited it.

func perMsgDataFrame1() []byte { return EncodeFrame(false, false, []byte("\x0a\x04hell")) }
func perMsgDataFrame2() []byte { return EncodeFrame(false, false, []byte("\x0a\x04abcd")) }
func perMsgTrailerFrame() []byte {
	return EncodeFrame(true, false, []byte("grpc-status:0\r\nx-trace:abc\r\n"))
}

// perMsgPaddedBody encodes each piece on its own with standard padded
// base64 and concatenates the results — the shape of a peer that encodes
// every message separately (e.g. grpc-web's text-mode server writer).
func perMsgPaddedBody(t *testing.T, pieces ...[]byte) []byte {
	t.Helper()
	var body []byte
	for _, p := range pieces {
		body = append(body, base64.StdEncoding.EncodeToString(p)...)
	}
	if bytes.IndexByte(bytes.TrimRight(body, "="), '=') < 0 {
		t.Fatalf("body %q has no padding inside it: the case would be vacuous", body)
	}
	return body
}

func concatBytes(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Test plan 2: decodeBase64 / DecodeBody accept per-piece padded bodies,
// and every shape that decoded before still decodes to the same bytes.
func TestDecodeBody_PerMessagePaddedBase64(t *testing.T) {
	f1, f2, tr := perMsgDataFrame1(), perMsgDataFrame2(), perMsgTrailerFrame()
	all := concatBytes(f1, f2, tr)
	// A frame of 10 bytes (5-byte payload) leaves a 2-character unpadded
	// remainder; 11 bytes leave 3.
	short := EncodeFrame(false, false, []byte("\x0a\x03abc"))
	if len(short)%3 != 1 {
		t.Fatalf("short frame is %d bytes, want len%%3 == 1", len(short))
	}

	tests := []struct {
		name      string
		body      []byte
		want      []byte
		wantData  int
		wantTrail bool
	}{
		{
			name:      "per_message_padded",
			body:      perMsgPaddedBody(t, f1, f2, tr),
			want:      all,
			wantData:  2,
			wantTrail: true,
		},
		{
			// The pieces need not follow frame boundaries: the first is cut
			// 3 bytes into the second LPM (inside its 5-byte prefix).
			name:      "padding_inside_a_frame",
			body:      perMsgPaddedBody(t, all[:len(f1)+3], all[len(f1)+3:]),
			want:      all,
			wantData:  2,
			wantTrail: true,
		},
		{
			name: "crlf_between_padded_pieces",
			body: concatBytes(
				[]byte(base64.StdEncoding.EncodeToString(f1)), []byte("\r\n"),
				[]byte(base64.StdEncoding.EncodeToString(f2)), []byte("\r\n"),
				[]byte(base64.StdEncoding.EncodeToString(tr))),
			want:      all,
			wantData:  2,
			wantTrail: true,
		},
		{
			// Whole-body decoding skips CR/LF between two '=' too.
			name: "crlf_inside_a_padding_run",
			body: concatBytes(
				[]byte(strings.Replace(base64.StdEncoding.EncodeToString(all[:len(f1)+3]), "==", "=\r\n=", 1)),
				[]byte(base64.StdEncoding.EncodeToString(all[len(f1)+3:]))),
			want:      all,
			wantData:  2,
			wantTrail: true,
		},
		{
			name: "padded_piece_then_unpadded_3char_tail",
			body: concatBytes(
				[]byte(base64.StdEncoding.EncodeToString(f1)),
				[]byte(base64.RawStdEncoding.EncodeToString(f2))),
			want:     concatBytes(f1, f2),
			wantData: 2,
		},
		{
			name: "padded_piece_then_unpadded_2char_tail",
			body: concatBytes(
				[]byte(base64.StdEncoding.EncodeToString(f1)),
				[]byte(base64.RawStdEncoding.EncodeToString(short))),
			want:     concatBytes(f1, short),
			wantData: 2,
		},
	}
	// Shapes that already decoded before USK-1451 must be unchanged.
	for _, shape := range textVerbatimShapes {
		tests = append(tests, struct {
			name      string
			body      []byte
			want      []byte
			wantData  int
			wantTrail bool
		}{
			name:     "existing_" + shape,
			body:     textVerbatimShape(t, shape, textVerbatimRequestFrames()),
			want:     textVerbatimRequestFrames(),
			wantData: 2,
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeBase64(tt.body)
			if err != nil {
				t.Fatalf("decodeBase64(%q) error = %v, want nil", tt.body, err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("decodeBase64(%q) = %x, want %x", tt.body, got, tt.want)
			}
			parsed, err := DecodeBody(tt.body, true)
			if err != nil {
				t.Fatalf("DecodeBody(%q) error = %v, want nil", tt.body, err)
			}
			if len(parsed.DataFrames) != tt.wantData {
				t.Errorf("DataFrames = %d, want %d", len(parsed.DataFrames), tt.wantData)
			}
			if (parsed.TrailerFrame != nil) != tt.wantTrail {
				t.Errorf("TrailerFrame present = %v, want %v", parsed.TrailerFrame != nil, tt.wantTrail)
			}
			if tt.wantTrail && (parsed.Trailers["grpc-status"] != "0" || parsed.Trailers["x-trace"] != "abc") {
				t.Errorf("Trailers = %v, want grpc-status 0 and x-trace abc", parsed.Trailers)
			}
		})
	}
}

// perMsgMalformedBodies are bodies that are not base64 even when read
// piece by piece: they must keep failing with ErrMalformedBase64.
func perMsgMalformedBodies() map[string][]byte {
	return map[string][]byte{
		"padded_piece_then_1char_tail": []byte("QQ==Q"),
		"padding_inside_a_quantum":     []byte("QQ=Q"),
		"padded_piece_then_junk":       []byte("QQ==!!!!"),
		"only_padding":                 []byte("===="),
		"too_much_padding":             []byte("QQ===QUJD"),
		"padded_piece_then_bang": append([]byte(base64.StdEncoding.EncodeToString(perMsgDataFrame1())),
			'!'),
		"url_safe_alphabet_after_padding": append([]byte(base64.StdEncoding.EncodeToString(perMsgDataFrame1())),
			[]byte("-_-_")...),
	}
}

// Test plan 3 (guard): really broken base64 stays ErrMalformedBase64.
func TestDecodeBody_PerMessagePaddedMalformedStillRejected(t *testing.T) {
	for name, body := range perMsgMalformedBodies() {
		t.Run(name, func(t *testing.T) {
			if got, err := decodeBase64(body); err == nil {
				t.Fatalf("decodeBase64(%q) = %x, want an error", body, got)
			}
			_, err := DecodeBody(body, true)
			if !errors.Is(err, ErrMalformedBase64) {
				t.Errorf("DecodeBody(%q) error = %v, want ErrMalformedBase64", body, err)
			}
		})
	}
}

// Test plan 3 (guard, through the Layer): really broken base64 still
// takes the malformed passthrough — Start carries the anomaly, the body
// is forwarded verbatim.
func TestRelay_TextMalformedBase64StillPassthrough(t *testing.T) {
	for name, body := range perMsgMalformedBodies() {
		t.Run(name, func(t *testing.T) {
			var emitted []*envelope.Envelope
			out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
				emitted = envs
				return envs
			})
			sm := startOf(t, emitted)
			if len(sm.Anomalies) != 1 || sm.Anomalies[0].Type != envelope.AnomalyMalformedGRPCWebBase64 {
				t.Errorf("Start.Anomalies = %v, want one %q", sm.Anomalies, envelope.AnomalyMalformedGRPCWebBase64)
			}
			for i, env := range emitted {
				if _, ok := env.Message.(*envelope.GRPCDataMessage); ok {
					t.Errorf("envs[%d] is a Data envelope; a malformed body must not be split into messages", i)
				}
			}
			assertTextBodyVerbatim(t, out, body)
		})
	}
}

// assertPerMsgEnvelopes checks a clean decode: a Start with no anomaly,
// one Data per data frame with its payload and canonical per-frame Raw,
// and no malformed anomaly anywhere.
func assertPerMsgEnvelopes(t *testing.T, envs []*envelope.Envelope, dataFrames [][]byte, payloads []string) {
	t.Helper()
	sm := startOf(t, envs)
	if len(sm.Anomalies) != 0 {
		t.Errorf("Start.Anomalies = %v, want none", sm.Anomalies)
	}
	var data []*envelope.Envelope
	for _, env := range envs {
		switch m := env.Message.(type) {
		case *envelope.GRPCDataMessage:
			data = append(data, env)
		case *envelope.GRPCEndMessage:
			for _, a := range m.Anomalies {
				if envelope.IsMalformedGRPCWebBodyAnomaly(a.Type) {
					t.Errorf("End carries malformed anomaly %q", a.Type)
				}
			}
		}
	}
	if len(data) != len(payloads) {
		t.Fatalf("got %d Data envelopes, want %d (envs: %d)", len(data), len(payloads), len(envs))
	}
	for i, env := range data {
		dm := env.Message.(*envelope.GRPCDataMessage)
		if string(dm.Payload) != payloads[i] {
			t.Errorf("Data[%d].Payload = %q, want %q", i, dm.Payload, payloads[i])
		}
		if want := base64.StdEncoding.EncodeToString(dataFrames[i]); string(env.Raw) != want {
			t.Errorf("Data[%d].Raw = %q, want canonical per-frame %q", i, env.Raw, want)
		}
	}
}

// Test plan 1 + 4 (request): a per-message padded request is recorded as
// two messages and forwarded verbatim.
func TestRelay_TextPerMessagePaddedRequestDecodedVerbatim(t *testing.T) {
	body := perMsgPaddedBody(t, perMsgDataFrame1(), perMsgDataFrame2())
	var emitted []*envelope.Envelope
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		emitted = envs
		return envs
	})
	assertTextBodyVerbatim(t, out, body)
	assertPerMsgEnvelopes(t, emitted,
		[][]byte{perMsgDataFrame1(), perMsgDataFrame2()},
		[]string{"\x0a\x04hell", "\x0a\x04abcd"})
}

// Test plan 1 + 4 (response): a per-message padded response (two data
// frames + trailer, each encoded on its own) is recorded as two messages
// plus an End with the trailers, and forwarded verbatim.
func TestRelay_TextPerMessagePaddedResponseDecodedVerbatim(t *testing.T) {
	body := perMsgPaddedBody(t, perMsgDataFrame1(), perMsgDataFrame2(), perMsgTrailerFrame())
	var emitted []*envelope.Envelope
	out := relay(t, textVerbatimResponse(body), RoleClient, RoleServer, func(envs []*envelope.Envelope) []*envelope.Envelope {
		emitted = envs
		return envs
	})
	assertTextBodyVerbatim(t, out, body)
	assertPerMsgEnvelopes(t, emitted,
		[][]byte{perMsgDataFrame1(), perMsgDataFrame2()},
		[]string{"\x0a\x04hell", "\x0a\x04abcd"})

	last := emitted[len(emitted)-1]
	end, ok := last.Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("last envelope = %T, want *GRPCEndMessage", last.Message)
	}
	if end.Status != 0 || len(end.Anomalies) != 0 {
		t.Errorf("End Status = %d Anomalies = %v, want 0 and none", end.Status, end.Anomalies)
	}
	var trace string
	for _, kv := range end.Trailers {
		if kv.Name == "x-trace" {
			trace = kv.Value
		}
	}
	if trace != "abc" {
		t.Errorf("End.Trailers = %v, want x-trace: abc", end.Trailers)
	}
	if want := base64.StdEncoding.EncodeToString(perMsgTrailerFrame()); string(last.Raw) != want {
		t.Errorf("End.Raw = %q, want canonical trailer frame %q", last.Raw, want)
	}
}

// Test plan 4 (edited): an edited Data payload re-encodes the whole body
// once as standard padded base64.
func TestRelay_TextPerMessagePaddedEditedReencodes(t *testing.T) {
	body := perMsgPaddedBody(t, perMsgDataFrame1(), perMsgDataFrame2())
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		dm, ok := envs[1].Message.(*envelope.GRPCDataMessage)
		if !ok {
			t.Fatalf("envs[1] = %T, want *GRPCDataMessage", envs[1].Message)
		}
		dm.Payload = []byte("\x0a\x04HELL")
		envs[1].Raw = nil
		return envs
	})
	assertTextBodyCanonical(t, out, concatBytes(EncodeFrame(false, false, []byte("\x0a\x04HELL")), perMsgDataFrame2()))
}
