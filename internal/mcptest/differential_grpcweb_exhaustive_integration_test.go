//go:build e2e && !e2e_smoke

package mcptest_test

// The gRPC-Web differential cases other than the smoke-tier
// representatives, which stay in differential_grpcweb_integration_test.go
// with the helpers these cases share. Everything here runs only in the
// full e2e tier (make test-e2e).

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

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

func runDiffGRPCWebH1(t *testing.T, spec mcptest.DifferentialGRPCWebH1Spec) mcptest.DifferentialGRPCWebH1Result {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	return h.AssertDifferentialGRPCWebH1(t, diffStartForwardProxy(t, h), spec)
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
