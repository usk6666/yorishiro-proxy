package grpcweb

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1450: an application/grpc-web-text body that nobody edited reaches
// the next hop byte for byte, whatever base64 shape the peer used. Every
// test drives the real relay shape (one Layer's Next feeding the
// opposite-role Layer's Send).

const textVerbatimStdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// textVerbatimRequestFrames is two data frames totalling 22 bytes: not a
// multiple of 3, so the canonical base64 ends in "==" and the unpadded
// and non-zero-pad-bits shapes really differ from it.
func textVerbatimRequestFrames() []byte {
	b := append([]byte{}, EncodeFrame(false, false, []byte("\x0a\x04hell"))...)
	return append(b, EncodeFrame(false, false, []byte("\x0a\x04abcd"))...)
}

// textVerbatimResponseFrames is one data frame plus a trailer frame,
// 32 bytes (canonical base64 ends in "=").
func textVerbatimResponseFrames() []byte {
	b := append([]byte{}, EncodeFrame(false, false, []byte("\x0a\x05hello"))...)
	return append(b, EncodeFrame(true, false, []byte("grpc-status:0\r\n"))...)
}

// textVerbatimShape encodes frames in one of the base64 shapes a gRPC-Web
// peer may put on the wire.
func textVerbatimShape(t *testing.T, shape string, frames []byte) []byte {
	t.Helper()
	canonical := base64.StdEncoding.EncodeToString(frames)
	var out string
	switch shape {
	case "canonical":
		return []byte(canonical)
	case "unpadded":
		out = base64.RawStdEncoding.EncodeToString(frames)
	case "crlf_wrapped":
		var sb strings.Builder
		for i := 0; i < len(canonical); i += 8 {
			end := min(i+8, len(canonical))
			sb.WriteString(canonical[i:end])
			if end < len(canonical) {
				sb.WriteString("\r\n")
			}
		}
		out = sb.String()
	case "nonzero_pad_bits":
		trimmed := strings.TrimRight(canonical, "=")
		last := trimmed[len(trimmed)-1]
		idx := strings.IndexByte(textVerbatimStdAlphabet, last)
		out = trimmed[:len(trimmed)-1] + string(textVerbatimStdAlphabet[idx|1]) + canonical[len(trimmed):]
	default:
		t.Fatalf("unknown shape %q", shape)
	}
	if out == canonical {
		t.Fatalf("shape %q of %x is the canonical base64 %q: the case would be vacuous", shape, frames, canonical)
	}
	if dec, err := base64.StdEncoding.DecodeString(out); err != nil {
		if dec, err = base64.RawStdEncoding.DecodeString(out); err != nil || !bytes.Equal(dec, frames) {
			t.Fatalf("shape %q body %q does not decode to the frames: %v", shape, out, err)
		}
	} else if !bytes.Equal(dec, frames) {
		t.Fatalf("shape %q body %q decodes to %x, want %x", shape, out, dec, frames)
	}
	return []byte(out)
}

var textVerbatimShapes = []string{"canonical", "unpadded", "crlf_wrapped", "nonzero_pad_bits"}

func textRequestHeaders(body []byte) []envelope.KeyValue {
	return []envelope.KeyValue{
		{Name: "Content-Type", Value: "application/grpc-web-text"},
		{Name: "X-Grpc-Web", Value: "1"},
		{Name: "Content-Length", Value: strconv.Itoa(len(body))},
	}
}

func textResponseHeaders(body []byte) []envelope.KeyValue {
	return []envelope.KeyValue{
		{Name: "Content-Type", Value: "application/grpc-web-text+proto"},
		{Name: "Content-Length", Value: strconv.Itoa(len(body))},
	}
}

func textVerbatimRequest(body []byte) *envelope.Envelope {
	return requestEnv(textRequestHeaders(body), body, "/pkg.Svc/M", "")
}

func textVerbatimResponse(body []byte) *envelope.Envelope {
	return responseEnv(textResponseHeaders(body), body, 200, "OK")
}

// assertTextBodyVerbatim checks the forwarded body and its Content-Length.
func assertTextBodyVerbatim(t *testing.T, out *envelope.HTTPMessage, want []byte) {
	t.Helper()
	if !bytes.Equal(out.Body, want) {
		t.Errorf("forwarded body:\n got  %q\n want %q (verbatim)", out.Body, want)
	}
	if got := headerGet(out.Headers, "content-length"); got != strconv.Itoa(len(want)) {
		t.Errorf("forwarded Content-Length = %q, want %d (unchanged)", got, len(want))
	}
}

// assertTextBodyCanonical checks the forwarded body is frames in the
// standard padded base64 form with a matching Content-Length.
func assertTextBodyCanonical(t *testing.T, out *envelope.HTTPMessage, frames []byte) {
	t.Helper()
	want := base64.StdEncoding.EncodeToString(frames)
	if string(out.Body) != want {
		t.Errorf("forwarded body:\n got  %q\n want %q (standard base64 of the edited frames)", out.Body, want)
	}
	if got := headerGet(out.Headers, "content-length"); got != strconv.Itoa(len(want)) {
		t.Errorf("forwarded Content-Length = %q, want %d", got, len(want))
	}
}

// Test plan 1: an untouched -text request reaches the upstream byte for byte.
func TestRelay_TextRequestBodyVerbatim(t *testing.T) {
	for _, shape := range textVerbatimShapes {
		t.Run(shape, func(t *testing.T) {
			body := textVerbatimShape(t, shape, textVerbatimRequestFrames())
			out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, nil)
			assertTextBodyVerbatim(t, out, body)
		})
	}
}

// Test plan 2: an untouched -text response (data + trailer frame) reaches
// the client byte for byte.
func TestRelay_TextResponseBodyVerbatim(t *testing.T) {
	for _, shape := range textVerbatimShapes {
		t.Run(shape, func(t *testing.T) {
			body := textVerbatimShape(t, shape, textVerbatimResponseFrames())
			out := relay(t, textVerbatimResponse(body), RoleClient, RoleServer, nil)
			assertTextBodyVerbatim(t, out, body)
		})
	}
}

// Test plan 3: a header-only Start edit made on a Clone() (intercept
// modify_and_forward drops the Opaque) leaves the body verbatim.
func TestRelay_TextBodyVerbatimAfterStartClone(t *testing.T) {
	body := textVerbatimShape(t, "crlf_wrapped", textVerbatimRequestFrames())
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		start := envs[0].Clone()
		sm := start.Message.(*envelope.GRPCStartMessage)
		sm.Metadata = append(append([]envelope.KeyValue(nil), sm.Metadata...), envelope.KeyValue{Name: "X-Added", Value: "1"})
		if start.Opaque != nil {
			t.Fatal("Clone() kept the Opaque; the case no longer covers the fallback")
		}
		envs[0] = start
		return envs
	})
	assertTextBodyVerbatim(t, out, body)
	if headerGet(out.Headers, "x-added") != "1" {
		t.Errorf("forwarded headers %v lack the Start edit", out.Headers)
	}
}

// Test plan 4: an edited Data payload (Transform shape, Raw cleared)
// re-encodes the whole body once in the standard form.
func TestRelay_TextBodyEditedDataReencodesWholeBody(t *testing.T) {
	body := textVerbatimShape(t, "unpadded", textVerbatimRequestFrames())
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		envs[1].Message.(*envelope.GRPCDataMessage).Payload = []byte("\x0a\x04HELL")
		envs[1].Raw = nil
		return envs
	})
	want := append([]byte{}, EncodeFrame(false, false, []byte("\x0a\x04HELL"))...)
	want = append(want, EncodeFrame(false, false, []byte("\x0a\x04abcd"))...)
	assertTextBodyCanonical(t, out, want)
}

// Test plan 4 (response side): an End edit re-encodes the whole body.
func TestRelay_TextBodyEditedEndReencodesWholeBody(t *testing.T) {
	body := textVerbatimShape(t, "nonzero_pad_bits", textVerbatimResponseFrames())
	out := relay(t, textVerbatimResponse(body), RoleClient, RoleServer, func(envs []*envelope.Envelope) []*envelope.Envelope {
		last := envs[len(envs)-1]
		last.Message.(*envelope.GRPCEndMessage).Status = 13
		last.Raw = nil
		return envs
	})
	parsed, err := DecodeBody(out.Body, true)
	if err != nil {
		t.Fatalf("decode forwarded body %q: %v", out.Body, err)
	}
	if parsed.Trailers["grpc-status"] != "13" {
		t.Errorf("forwarded trailers = %v, want grpc-status 13", parsed.Trailers)
	}
	dec, _ := base64.StdEncoding.DecodeString(string(out.Body))
	assertTextBodyCanonical(t, out, dec)
}

// Test plan 5: a plugin message-only edit regenerates the Data Raw with
// EncodeWireBytes. A changed payload re-encodes; the same payload (an
// edit that lands on the same bytes) keeps the observed body.
func TestRelay_TextBodyPluginRegeneratedRaw(t *testing.T) {
	t.Run("payload changed", func(t *testing.T) {
		body := textVerbatimShape(t, "crlf_wrapped", textVerbatimRequestFrames())
		out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
			envs[2].Message.(*envelope.GRPCDataMessage).Payload = []byte("\x0a\x04ABCD")
			raw, err := EncodeWireBytes(envs[2])
			if err != nil || raw == nil {
				t.Fatalf("EncodeWireBytes = %q, %v", raw, err)
			}
			envs[2].Raw = raw
			return envs
		})
		want := append([]byte{}, EncodeFrame(false, false, []byte("\x0a\x04hell"))...)
		want = append(want, EncodeFrame(false, false, []byte("\x0a\x04ABCD"))...)
		assertTextBodyCanonical(t, out, want)
	})
	t.Run("payload same", func(t *testing.T) {
		body := textVerbatimShape(t, "crlf_wrapped", textVerbatimRequestFrames())
		out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
			for _, env := range envs[1:3] {
				raw, err := EncodeWireBytes(env)
				if err != nil || raw == nil {
					t.Fatalf("EncodeWireBytes = %q, %v", raw, err)
				}
				env.Raw = raw
			}
			return envs
		})
		assertTextBodyVerbatim(t, out, body)
	})
}

// Test plan 4 (frame count): a dropped Data frame re-encodes the body.
func TestRelay_TextBodyDroppedFrameReencodes(t *testing.T) {
	body := textVerbatimShape(t, "unpadded", textVerbatimRequestFrames())
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		return append([]*envelope.Envelope{envs[0], envs[1]}, envs[3:]...)
	})
	assertTextBodyCanonical(t, out, EncodeFrame(false, false, []byte("\x0a\x04hell")))
}

// Test plan 6: a concatenation of separately padded pieces (USK-1451
// shape) is decoded into its messages and still forwarded verbatim.
func TestRelay_TextPerMessagePaddedBodyDecodedVerbatim(t *testing.T) {
	var body []byte
	for _, f := range [][]byte{EncodeFrame(false, false, []byte("\x0a\x04hell")), EncodeFrame(false, false, []byte("\x0a\x04abcd"))} {
		body = append(body, base64.StdEncoding.EncodeToString(f)...)
	}
	if bytes.IndexByte(bytes.TrimRight(body, "="), '=') < 0 {
		t.Fatalf("body %q has no padding inside it", body)
	}
	var emitted []*envelope.Envelope
	out := relay(t, textVerbatimRequest(body), RoleServer, RoleClient, func(envs []*envelope.Envelope) []*envelope.Envelope {
		emitted = envs
		return envs
	})
	assertTextBodyVerbatim(t, out, body)
	if sm := startOf(t, emitted); len(sm.Anomalies) != 0 {
		t.Errorf("Start.Anomalies = %v, want none (the body is valid per-piece base64)", sm.Anomalies)
	}
	var data int
	for _, env := range emitted {
		if _, ok := env.Message.(*envelope.GRPCDataMessage); ok {
			data++
		}
	}
	if data != 2 {
		t.Errorf("emitted %d Data envelopes, want 2", data)
	}
}
