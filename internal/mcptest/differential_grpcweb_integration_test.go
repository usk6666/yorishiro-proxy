//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1437: the gRPC-Web differential oracle, binary and base64 text,
// over HTTP/1.1 (plain-HTTP forward proxy) and HTTP/2 (CONNECT + TLS,
// ALPN h2). Each case sends one call directly to a fresh verbatim
// upstream and through the proxy; AssertDifferentialGRPCWebH1 / H2
// check invariants (i)–(iii) in both directions. The gRPC-Web layer has
// no allowed difference: the body, base64 text included, and its frames
// with the trailer frame are strict on every leg.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const (
	diffGRPCWebPath       = "/mcptest.differential.Echo/Say"
	diffGRPCWebBinaryType = "application/grpc-web+proto"
	diffGRPCWebTextType   = "application/grpc-web-text+proto"
)

// diffGRPCWebFrame is one uncompressed data frame carrying s.
func diffGRPCWebFrame(s string) []byte { return mcptest.GRPCLPMBytes(0, []byte(s)) }

// diffGRPCWebTrailer is the trailer frame (flag 0x80) with grpc-web's
// "name:value\r\n" lines, unique names only.
func diffGRPCWebTrailer() []byte {
	return mcptest.GRPCLPMBytes(0x80, []byte("grpc-status:0\r\ngrpc-message:OK\r\nx-trailer:t1\r\n"))
}

// diffGRPCWebRequestFrames / diffGRPCWebResponseFrames are the binary
// frame streams every case carries (the response ends with the trailer
// frame). Payload lengths make each frame's own base64 end in padding,
// which the per-message padded case needs.
func diffGRPCWebRequestFrames() [][]byte {
	return [][]byte{diffGRPCWebFrame("\x0a\x04hell"), diffGRPCWebFrame("\x0a\x03abc")}
}

func diffGRPCWebResponseFrames() [][]byte {
	return [][]byte{diffGRPCWebFrame("\x0a\x06world!"), diffGRPCWebFrame("\x0a\x03oks"), diffGRPCWebTrailer()}
}

// diffGRPCWebBody encodes frames as one wire body: binary, or one
// canonical padded base64 string for -text.
func diffGRPCWebBody(text bool, frames [][]byte) []byte {
	bin := bytes.Join(frames, nil)
	if !text {
		return bin
	}
	return []byte(base64.StdEncoding.EncodeToString(bin))
}

// diffGRPCWebPerMessageBody base64-encodes each frame on its own, with
// padding, and concatenates the pieces (the shape some gRPC-Web
// implementations stream).
func diffGRPCWebPerMessageBody(t *testing.T, frames [][]byte) []byte {
	t.Helper()
	var out []byte
	for _, f := range frames {
		out = append(out, base64.StdEncoding.EncodeToString(f)...)
	}
	if bytes.IndexByte(bytes.TrimRight(out, "="), '=') < 0 {
		t.Fatalf("per-message body %q has no padding inside it; pick other payload lengths", out)
	}
	return out
}

func diffGRPCWebContentType(text bool) string {
	if text {
		return diffGRPCWebTextType
	}
	return diffGRPCWebBinaryType
}

// Control-header values the requests carry (USK-1452). "1S" is the
// discriminating timeout: the gRPC-Web Layer's own formatter would render
// it "1000m", so a recording that re-renders instead of keeping the wire
// value is caught. The accept-encoding list keeps its wire spacing, which
// a re-join of the parsed list would lose.
const (
	diffGRPCWebTimeout            = "1S"
	diffGRPCWebAcceptEncoding     = "gzip, identity"
	diffGRPCWebRespAcceptEncoding = "identity, gzip"
)

// diffGRPCWebH1Request is a grpc-web-js style request in absolute-form
// with a canonical head.
func diffGRPCWebH1Request(text bool, body []byte) func(string) []byte {
	return diffGRPCWebH1RequestTimeout(text, body, diffGRPCWebTimeout)
}

// diffGRPCWebH1RequestTimeout is diffGRPCWebH1Request with the given
// grpc-timeout value.
func diffGRPCWebH1RequestTimeout(text bool, body []byte, timeout string) func(string) []byte {
	return func(up string) []byte {
		return []byte(fmt.Sprintf("POST http://%s%s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Content-Type: %s\r\n"+
			"Accept: %s\r\n"+
			"X-Grpc-Web: 1\r\n"+
			"X-User-Agent: grpc-web-javascript/0.1\r\n"+
			"grpc-timeout: %s\r\n"+
			"grpc-accept-encoding: %s\r\n"+
			"Content-Length: %d\r\n"+
			"\r\n%s", up, diffGRPCWebPath, up, diffGRPCWebContentType(text), diffGRPCWebContentType(text),
			timeout, diffGRPCWebAcceptEncoding, len(body), body))
	}
}

func diffGRPCWebH1Response(text bool, body []byte) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\n"+
		"Content-Type: %s\r\n"+
		"Access-Control-Expose-Headers: grpc-status,grpc-message\r\n"+
		"X-Resp: r1\r\n"+
		"grpc-accept-encoding: "+diffGRPCWebRespAcceptEncoding+"\r\n"+
		"Content-Length: %d\r\n"+
		"\r\n%s", diffGRPCWebContentType(text), len(body), body))
}

// diffGRPCWebH2Request has the pseudo-headers in the proxy's default
// fingerprint order, like the HTTP/2 and gRPC oracles' requests.
func diffGRPCWebH2Request(text bool, data ...[]byte) func(string) mcptest.H2Message {
	return diffGRPCWebH2RequestTimeout(text, diffGRPCWebTimeout, data...)
}

// diffGRPCWebH2RequestTimeout is diffGRPCWebH2Request with the given
// grpc-timeout value.
func diffGRPCWebH2RequestTimeout(text bool, timeout string, data ...[]byte) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		return mcptest.H2Message{
			Headers: []mcptest.H2Field{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: diffGRPCWebPath},
				{Name: ":authority", Value: up},
				{Name: ":scheme", Value: "https"},
				{Name: "content-type", Value: diffGRPCWebContentType(text)},
				{Name: "accept", Value: diffGRPCWebContentType(text)},
				{Name: "x-grpc-web", Value: "1"},
				{Name: "x-user-agent", Value: "grpc-web-javascript/0.1"},
				{Name: "grpc-timeout", Value: timeout},
				{Name: "grpc-accept-encoding", Value: diffGRPCWebAcceptEncoding},
			},
			Data: data,
			End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
		}
	}
}

func diffGRPCWebH2Response(text bool, data ...[]byte) mcptest.H2Message {
	return mcptest.H2Message{
		Headers: []mcptest.H2Field{
			{Name: ":status", Value: "200"},
			{Name: "content-type", Value: diffGRPCWebContentType(text)},
			{Name: "access-control-expose-headers", Value: "grpc-status,grpc-message"},
			{Name: "x-resp", Value: "r1"},
			{Name: "grpc-accept-encoding", Value: diffGRPCWebRespAcceptEncoding},
		},
		Data: data,
		End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

func runDiffGRPCWebH1(t *testing.T, spec mcptest.DifferentialGRPCWebH1Spec) mcptest.DifferentialGRPCWebH1Result {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	return h.AssertDifferentialGRPCWebH1(t, diffStartForwardProxy(t, h), spec)
}

func runDiffGRPCWebH2(t *testing.T, spec mcptest.DifferentialGRPCWebH2Spec) mcptest.DifferentialGRPCWebH2Result {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	return h.AssertDifferentialGRPCWebH2(t, diffStartForwardProxy(t, h), spec)
}

// assertDiffGRPCWebFrames guards against a vacuous oracle: the recording
// rebuilt the sent frame counts (the response's includes the trailer
// frame), or nothing when (iii) was skipped.
func assertDiffGRPCWebFrames(t *testing.T, flowID string, req, resp []mcptest.GRPCLPM, wantReq, wantResp int) {
	t.Helper()
	if flowID == "" {
		t.Errorf("Result.FlowID is empty: no recorded flow was compared")
	}
	if len(req) != wantReq || len(resp) != wantResp {
		t.Errorf("recorded frames: %d request, %d response; want %d and %d", len(req), len(resp), wantReq, wantResp)
	}
	if wantResp > 0 && len(resp) == wantResp && resp[wantResp-1].Flag != 0x80 {
		t.Errorf("last recorded response frame has flag 0x%02x, want the trailer frame 0x80", resp[wantResp-1].Flag)
	}
}

func assertDiffGRPCWebH1Populated(t *testing.T, res mcptest.DifferentialGRPCWebH1Result, wantReq, wantResp int) {
	t.Helper()
	for name, b := range map[string][]byte{
		"UpstreamViaDirect": res.UpstreamViaDirect,
		"UpstreamViaProxy":  res.UpstreamViaProxy,
		"ClientViaDirect":   res.ClientViaDirect,
		"ClientViaProxy":    res.ClientViaProxy,
	} {
		if len(b) == 0 {
			t.Errorf("Result.%s is empty", name)
		}
	}
	assertDiffGRPCWebFrames(t, res.FlowID, res.RecordedRequestFrames, res.RecordedResponseFrames, wantReq, wantResp)
}

func assertDiffGRPCWebH2Populated(t *testing.T, res mcptest.DifferentialGRPCWebH2Result, wantReq, wantResp int) {
	t.Helper()
	for name, m := range map[string]mcptest.H2Message{
		"UpstreamViaDirect": res.UpstreamViaDirect,
		"UpstreamViaProxy":  res.UpstreamViaProxy,
		"ClientViaDirect":   res.ClientViaDirect,
		"ClientViaProxy":    res.ClientViaProxy,
	} {
		if len(m.Headers) == 0 || len(m.Data) == 0 {
			t.Errorf("Result.%s has %d headers and %d DATA frames, want both", name, len(m.Headers), len(m.Data))
		}
	}
	if res.UpstreamHits != 2 {
		t.Errorf("Result.UpstreamHits = %d, want 2 (one per leg)", res.UpstreamHits)
	}
	assertDiffGRPCWebFrames(t, res.FlowID, res.RecordedRequestFrames, res.RecordedResponseFrames, wantReq, wantResp)
}

// T1: binary gRPC-Web over HTTP/1.1.
func TestE2E_DifferentialGRPCWeb_H1_Binary(t *testing.T) {
	res := runDiffGRPCWebH1(t, mcptest.DifferentialGRPCWebH1Spec{
		Request:  diffGRPCWebH1Request(false, diffGRPCWebBody(false, diffGRPCWebRequestFrames())),
		Response: diffGRPCWebH1Response(false, diffGRPCWebBody(false, diffGRPCWebResponseFrames())),
	})
	assertDiffGRPCWebH1Populated(t, res, 2, 3)
}

// T2: base64 text gRPC-Web over HTTP/1.1, one canonical padded string.
func TestE2E_DifferentialGRPCWeb_H1_Text(t *testing.T) {
	res := runDiffGRPCWebH1(t, mcptest.DifferentialGRPCWebH1Spec{
		Request:  diffGRPCWebH1Request(true, diffGRPCWebBody(true, diffGRPCWebRequestFrames())),
		Response: diffGRPCWebH1Response(true, diffGRPCWebBody(true, diffGRPCWebResponseFrames())),
	})
	assertDiffGRPCWebH1Populated(t, res, 2, 3)
}

// T3: binary gRPC-Web over HTTP/2, frames cut across DATA frames (inside
// a frame prefix and inside a payload) so the h2-frame rows must keep
// the source framing.
func TestE2E_DifferentialGRPCWeb_H2_Binary(t *testing.T) {
	req := diffGRPCWebBody(false, diffGRPCWebRequestFrames())
	resp := diffGRPCWebBody(false, diffGRPCWebResponseFrames())
	res := runDiffGRPCWebH2(t, mcptest.DifferentialGRPCWebH2Spec{
		Request:  diffGRPCWebH2Request(false, diffGRPCSplit(req, 3, 12)...),
		Response: diffGRPCWebH2Response(false, diffGRPCSplit(resp, 9, len(resp)-4)...),
	})
	assertDiffGRPCWebH2Populated(t, res, 2, 3)
}

// T4: base64 text gRPC-Web over HTTP/2 with DATA frames cut inside
// 4-character base64 quanta, both ways.
func TestE2E_DifferentialGRPCWeb_H2_Text_SplitInsideQuanta(t *testing.T) {
	req := diffGRPCWebBody(true, diffGRPCWebRequestFrames())
	resp := diffGRPCWebBody(true, diffGRPCWebResponseFrames())
	res := runDiffGRPCWebH2(t, mcptest.DifferentialGRPCWebH2Spec{
		Request:  diffGRPCWebH2Request(true, diffGRPCSplit(req, 1, 6, len(req)-2)...),
		Response: diffGRPCWebH2Response(true, diffGRPCSplit(resp, 1, 6, len(resp)-2)...),
	})
	assertDiffGRPCWebH2Populated(t, res, 2, 3)
}

// T5: each frame base64-encoded on its own with padding, concatenated.
// The proxy decodes the body piece by piece (USK-1451): the wire legs
// stay verbatim and every message and the trailers are recorded.
func TestE2E_DifferentialGRPCWeb_PerMessagePaddedText(t *testing.T) {
	t.Run("h1", func(t *testing.T) {
		res := runDiffGRPCWebH1(t, mcptest.DifferentialGRPCWebH1Spec{
			Request:  diffGRPCWebH1Request(true, diffGRPCWebPerMessageBody(t, diffGRPCWebRequestFrames())),
			Response: diffGRPCWebH1Response(true, diffGRPCWebPerMessageBody(t, diffGRPCWebResponseFrames())),
		})
		assertDiffGRPCWebH1Populated(t, res, 2, 3)
	})
	t.Run("h2", func(t *testing.T) {
		res := runDiffGRPCWebH2(t, mcptest.DifferentialGRPCWebH2Spec{
			Request:  diffGRPCWebH2Request(true, diffGRPCWebPerMessageBody(t, diffGRPCWebRequestFrames())),
			Response: diffGRPCWebH2Response(true, diffGRPCWebPerMessageBody(t, diffGRPCWebResponseFrames())),
		})
		assertDiffGRPCWebH2Populated(t, res, 2, 3)
	})
}

// diffGRPCWebNonCanonicalRequestFrames is a request whose frames total
// 22 bytes — not a multiple of 3 — so its canonical base64 ends in
// padding and the unpadded / non-zero-pad-bits shapes really differ from
// it (diffGRPCWebRequestFrames totals 21 bytes and has no padding).
func diffGRPCWebNonCanonicalRequestFrames() [][]byte {
	return [][]byte{diffGRPCWebFrame("\x0a\x04hell"), diffGRPCWebFrame("\x0a\x04abcd")}
}

// diffGRPCWebNonCanonicalBody encodes frames as one -text body in the
// named non-canonical base64 shape. It fails the test when the shape
// came out canonical, which would make the case vacuous.
func diffGRPCWebNonCanonicalBody(t *testing.T, shape string, frames [][]byte) []byte {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	bin := bytes.Join(frames, nil)
	canonical := base64.StdEncoding.EncodeToString(bin)
	var out string
	switch shape {
	case "unpadded":
		out = base64.RawStdEncoding.EncodeToString(bin)
	case "crlf_wrapped":
		for i := 0; i < len(canonical); i += 16 {
			if i > 0 {
				out += "\r\n"
			}
			out += canonical[i:min(i+16, len(canonical))]
		}
	case "nonzero_pad_bits":
		trimmed := strings.TrimRight(canonical, "=")
		last := strings.IndexByte(alphabet, trimmed[len(trimmed)-1])
		out = trimmed[:len(trimmed)-1] + string(alphabet[last|1]) + canonical[len(trimmed):]
	default:
		t.Fatalf("unknown shape %q", shape)
	}
	if out == canonical {
		t.Fatalf("%s body %q is the canonical base64; pick other payload lengths", shape, out)
	}
	return []byte(out)
}

// T6: non-canonical base64 text bodies (unpadded, CRLF-wrapped,
// non-zero pad bits) reach each hop byte for byte (USK-1450), with the
// recording rebuilding the frames.
func TestE2E_DifferentialGRPCWeb_NonCanonicalText(t *testing.T) {
	for _, v := range []string{"unpadded", "crlf_wrapped", "nonzero_pad_bits"} {
		t.Run(v+"_h1", func(t *testing.T) {
			res := runDiffGRPCWebH1(t, mcptest.DifferentialGRPCWebH1Spec{
				Request:  diffGRPCWebH1Request(true, diffGRPCWebNonCanonicalBody(t, v, diffGRPCWebNonCanonicalRequestFrames())),
				Response: diffGRPCWebH1Response(true, diffGRPCWebNonCanonicalBody(t, v, diffGRPCWebResponseFrames())),
			})
			assertDiffGRPCWebH1Populated(t, res, 2, 3)
		})
		t.Run(v+"_h2", func(t *testing.T) {
			req := diffGRPCWebNonCanonicalBody(t, v, diffGRPCWebNonCanonicalRequestFrames())
			resp := diffGRPCWebNonCanonicalBody(t, v, diffGRPCWebResponseFrames())
			res := runDiffGRPCWebH2(t, mcptest.DifferentialGRPCWebH2Spec{
				Request:  diffGRPCWebH2Request(true, diffGRPCSplit(req, 5)...),
				Response: diffGRPCWebH2Response(true, diffGRPCSplit(resp, 7)...),
			})
			assertDiffGRPCWebH2Populated(t, res, 2, 3)
		})
	}
}

// T7: a grpc-timeout the Layer cannot parse ("soon") still reaches the
// upstream verbatim and is recorded verbatim as grpc_timeout (USK-1452),
// over HTTP/1.1 and HTTP/2. The iii_grpc_timeout_recording subtest holds
// the recording check.
func TestE2E_DifferentialGRPCWeb_UnparseableTimeout(t *testing.T) {
	t.Run("h1", func(t *testing.T) {
		res := runDiffGRPCWebH1(t, mcptest.DifferentialGRPCWebH1Spec{
			Request:  diffGRPCWebH1RequestTimeout(false, diffGRPCWebBody(false, diffGRPCWebRequestFrames()), "soon"),
			Response: diffGRPCWebH1Response(false, diffGRPCWebBody(false, diffGRPCWebResponseFrames())),
		})
		assertDiffGRPCWebH1Populated(t, res, 2, 3)
	})
	t.Run("h2", func(t *testing.T) {
		res := runDiffGRPCWebH2(t, mcptest.DifferentialGRPCWebH2Spec{
			Request:  diffGRPCWebH2RequestTimeout(false, "soon", diffGRPCWebBody(false, diffGRPCWebRequestFrames())),
			Response: diffGRPCWebH2Response(false, diffGRPCWebBody(false, diffGRPCWebResponseFrames())),
		})
		assertDiffGRPCWebH2Populated(t, res, 2, 3)
	})
}
