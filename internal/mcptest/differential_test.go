package mcptest

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// Unit self-checks for the differential oracle (USK-1022). They prove the
// comparison is not vacuous: every corrupted observation is reported, with
// the right invariant tag.

const diffTestUpstream = "127.0.0.1:18080"

// diffTestProxyRequest is the curl 8.14.1 forward-proxy request shape used
// by forward_origin_form_integration_test.go (fwdClientRequest):
// absolute-form, Proxy-Connection, Proxy-Authorization, mixed casing, OWS.
func diffTestProxyRequest() []byte {
	return []byte("GET http://" + diffTestUpstream + "/echo?y2=1 HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"host: " + diffTestUpstream + "\r\n" +
		"proxy-authorization: Basic dXNlcjpwYXNz\r\n" +
		"User-Agent: curl/8.14.1\r\n" +
		"Accept: */*\r\n" +
		"Proxy-Connection: Keep-Alive\r\n" +
		"Connection: close\r\n" +
		"\r\n")
}

// diffTestDirectRequest is fwdUpstreamExpect for the same request: what
// the forward proxy sends upstream (USK-1117).
func diffTestDirectRequest() []byte {
	return []byte("GET /echo?y2=1 HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"host: " + diffTestUpstream + "\r\n" +
		"User-Agent: curl/8.14.1\r\n" +
		"Accept: */*\r\n" +
		"Connection: close\r\n" +
		"\r\n")
}

const diffTestResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// diffTestGoodObservation is an observation in which every invariant holds.
func diffTestGoodObservation() differentialHTTP1Observation {
	p := diffTestProxyRequest()
	d := diffTestDirectRequest()
	resp := []byte(diffTestResponse)
	return differentialHTTP1Observation{
		ProxyRequest: p,
		Response:     resp,
		Result: DifferentialHTTP1Result{
			FlowID:            "flow-1",
			ResendStreamID:    "flow-2",
			DirectRequest:     d,
			UpstreamViaDirect: d,
			UpstreamViaProxy:  d,
			UpstreamViaResend: d,
			ClientViaDirect:   resp,
			ClientViaProxy:    resp,
			RecordedRequest:   p,
			RecordedResponse:  resp,
		},
		Recorded: differentialRecording{
			Protocol: "http",
			Scheme:   "http",
			State:    "complete",
			Messages: []differentialMessage{
				{Direction: "send", RawBytes: p},
				{Direction: "receive"},
			},
		},
		ResendChecked: true,
	}
}

func TestCompareDifferentialHTTP1_IdenticalObservationHasNoMismatch(t *testing.T) {
	if got := compareDifferentialHTTP1(diffTestGoodObservation()); len(got) != 0 {
		t.Errorf("compareDifferentialHTTP1(good) = %+v, want no mismatch", got)
	}
}

func TestCompareDifferentialHTTP1_CorruptedFieldIsReportedOnce(t *testing.T) {
	// The proxied upstream bytes with Proxy-Connection left in: one byte
	// sequence that a forward proxy ignoring USK-1117 would produce.
	leaked := bytes.Replace(diffTestDirectRequest(), []byte("Connection: close\r\n"),
		[]byte("Proxy-Connection: Keep-Alive\r\nConnection: close\r\n"), 1)
	flip := func(b []byte) []byte {
		out := append([]byte(nil), b...)
		out[len(out)-1] ^= 0x01
		return out
	}
	tests := []struct {
		name    string
		corrupt func(o *differentialHTTP1Observation)
		want    string
	}{
		{"upstream via proxy leaks Proxy-Connection", func(o *differentialHTTP1Observation) { o.Result.UpstreamViaProxy = leaked }, "(i)"},
		{"upstream via proxy differs by one byte", func(o *differentialHTTP1Observation) { o.Result.UpstreamViaProxy = flip(o.Result.UpstreamViaProxy) }, "(i)"},
		{"client via proxy differs", func(o *differentialHTTP1Observation) { o.Result.ClientViaProxy = flip(o.Result.ClientViaProxy) }, "(ii)"},
		{"recorded request differs", func(o *differentialHTTP1Observation) { o.Result.RecordedRequest = flip(o.Result.RecordedRequest) }, "(iii)"},
		{"recorded response differs", func(o *differentialHTTP1Observation) { o.Result.RecordedResponse = flip(o.Result.RecordedResponse) }, "(iii)"},
		{"original_request variant recorded", func(o *differentialHTTP1Observation) { o.Recorded.HasOriginalRequest = true }, "(iii)"},
		{"state not complete", func(o *differentialHTTP1Observation) { o.Recorded.State = "active" }, "(iii)"},
		{"protocol not http", func(o *differentialHTTP1Observation) { o.Recorded.Protocol = "raw" }, "(iii)"},
		{"h1-chunk overlay row present", func(o *differentialHTTP1Observation) {
			o.Recorded.Messages = append(o.Recorded.Messages, differentialMessage{Direction: "receive", WireLevel: "h1-chunk"})
		}, "(iii)"},
		{"bodyless send raw_bytes differ", func(o *differentialHTTP1Observation) {
			o.Recorded.Messages[0].RawBytes = flip(o.Recorded.Messages[0].RawBytes)
		}, "(iii)"},
		{"resend upstream bytes differ", func(o *differentialHTTP1Observation) { o.Result.UpstreamViaResend = flip(o.Result.UpstreamViaResend) }, "(iv)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffTestGoodObservation()
			tt.corrupt(&obs)
			got := compareDifferentialHTTP1(obs)
			if len(got) != 1 || got[0].Invariant != tt.want {
				t.Fatalf("compareDifferentialHTTP1 = %+v, want exactly one %s mismatch", got, tt.want)
			}
			if got[0].Detail == "" {
				t.Errorf("mismatch %s has an empty Detail", tt.want)
			}
		})
	}
}

func TestCompareDifferentialHTTP1_ResendIgnoredWhenNotChecked(t *testing.T) {
	obs := diffTestGoodObservation()
	obs.ResendChecked = false
	obs.Result.UpstreamViaResend = nil
	if got := compareDifferentialHTTP1(obs); len(got) != 0 {
		t.Errorf("compareDifferentialHTTP1 with (iv) skipped = %+v, want none", got)
	}
}

func TestCompareDifferentialHTTP1_MismatchDetailNamesOffset(t *testing.T) {
	obs := diffTestGoodObservation()
	obs.Result.UpstreamViaProxy = append(append([]byte(nil), diffTestDirectRequest()...), 'X')
	got := compareDifferentialHTTP1(obs)
	if len(got) != 1 {
		t.Fatalf("got %+v, want one mismatch", got)
	}
	want := "offset " + strconv.Itoa(len(diffTestDirectRequest()))
	if !strings.Contains(got[0].Detail, want) {
		t.Errorf("Detail = %q, want it to contain %q", got[0].Detail, want)
	}
}

func TestApplyForwardTransforms(t *testing.T) {
	const up = diffTestUpstream
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"curl forward request", string(diffTestProxyRequest()), string(diffTestDirectRequest())},
		{"empty path becomes /", "GET http://" + up + " HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "GET / HTTP/1.1\r\nHost: " + up + "\r\n\r\n"},
		{"bare query gets /", "GET http://" + up + "?q=1 HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "GET /?q=1 HTTP/1.1\r\nHost: " + up + "\r\n\r\n"},
		{"empty OPTIONS path becomes *", "OPTIONS http://" + up + " HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "OPTIONS * HTTP/1.1\r\nHost: " + up + "\r\n\r\n"},
		{"proxy headers dropped in any casing, body kept",
			"POST http://" + up + "/p HTTP/1.1\r\nPROXY-CONNECTION: x\r\nHost: " + up + "\r\nProxy-Authorization: y\r\nContent-Length: 20\r\n\r\nProxy-Connection: z\n",
			"POST /p HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 20\r\n\r\nProxy-Connection: z\n"},
		{"lookalike names kept", "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nProxy-Connectionx: 1\r\nX-Proxy-Authorization: 2\r\n\r\n",
			"GET / HTTP/1.1\r\nHost: " + up + "\r\nProxy-Connectionx: 1\r\nX-Proxy-Authorization: 2\r\n\r\n"},
		{"origin-form request unchanged", "GET /a HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "GET /a HTTP/1.1\r\nHost: " + up + "\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(applyForwardTransforms([]byte(tt.in))); got != tt.want {
				t.Errorf("applyForwardTransforms:\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestValidateDifferentialHTTP1Spec(t *testing.T) {
	const up = diffTestUpstream
	okReq := "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\n\r\n"
	okResp := diffTestResponse
	tests := []struct {
		name    string
		req     string
		resp    string
		wantErr string // substring; "" = valid
	}{
		{"valid bodyless GET", okReq, okResp, ""},
		{"valid POST with Content-Length", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 2\r\n\r\nhi", okResp, ""},
		{"no Host header", "GET http://" + up + "/ HTTP/1.1\r\nAccept: */*\r\n\r\n", okResp, "not covered"},
		// Moved from "not covered" to valid (USK-1453).
		{"chunked request", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", okResp, ""},
		{"obs-fold request", "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nX-A: 1\r\n 2\r\n\r\n", okResp, ""},
		{"HEAD request", "HEAD http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", ""},
		{"response without Content-Length", okReq, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok", ""},
		{"1xx response", okReq, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + okResp, ""},
		{"chunked and Content-Length response", okReq, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", ""},
		{"multiple Content-Length response", okReq, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok", ""},
		// New valid shapes.
		{"chunked and Content-Length request", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5\r\nhello\r\n0\r\n\r\n", okResp, ""},
		{"identical duplicate Content-Length request", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\nhi", okResp, ""},
		{"100 Continue then final response", okReq, "HTTP/1.1 100 Continue\r\n\r\n" + okResp, ""},
		{"obs-fold response", okReq, "HTTP/1.1 200 OK\r\nX-Folded: first\r\n\tsecond\r\nContent-Length: 2\r\n\r\nok", ""},
		{"HEAD response with chunked", "HEAD http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", ""},
		// Still not covered.
		{"101 response", okReq, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", "not covered"},
		{"differing duplicate Content-Length request", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 2\r\ncontent-length: 3\r\n\r\nhi", okResp, "not covered"},
		{"gzip-then-chunked request", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", okResp, "not covered"},
		{"obs-fold continuing Proxy-Connection", "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nProxy-Connection: keep\r\n alive\r\n\r\n", okResp, "not covered"},
		{"obs-fold continuing Proxy-Authorization", "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nproxy-authorization: Basic\r\n\tdXNlcjpwYXNz\r\n\r\n", okResp, "not covered"},
		{"obs-fold continuing request Transfer-Encoding", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding:\r\n chunked\r\n\r\n0\r\n\r\n", okResp, "not covered"},
		{"obs-fold continuing response Content-Length", okReq, "HTTP/1.1 200 OK\r\nContent-Length:\r\n 2\r\n\r\nok", "not covered"},
		{"HEAD response with a body", "HEAD http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\n\r\n", okResp, "body"},
		{"chunked request with bytes after the terminal chunk", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra", okResp, "after"},
		{"valid chunked response", okReq, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", ""},
		{"valid chunked response with trailers", okReq, "HTTP/1.1 200 OK\r\nTrailer: X-T\r\ntransfer-encoding: chunked\r\n\r\n2;e=1\r\nok\r\n0\r\nX-T: 1\r\n\r\n", ""},
		{"valid 204 response", okReq, "HTTP/1.1 204 No Content\r\n\r\n", ""},
		{"valid 304 response with Content-Length", okReq, "HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 10\r\n\r\n", ""},
		{"204 response with a body", okReq, "HTTP/1.1 204 No Content\r\n\r\nok", "body"},
		{"304 response with a body", okReq, "HTTP/1.1 304 Not Modified\r\nContent-Length: 2\r\n\r\nok", "body"},
		{"204 response with Content-Length", okReq, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", "not covered"},
		{"gzip-then-chunked response", okReq, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", "not covered"},
		{"differing duplicate Content-Length response", okReq, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", "not covered"},
		{"chunked response with bytes after the terminal chunk", okReq, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra", "after"},
		{"truncated chunked response", okReq, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", "chunk"},
		{"origin-form request", "GET / HTTP/1.1\r\nHost: " + up + "\r\n\r\n", okResp, "USK-1028"},
		{"request body shorter than Content-Length", "POST http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 5\r\n\r\nhi", okResp, "Content-Length"},
		{"response body longer than Content-Length", okReq, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nok", "Content-Length"},
		{"request without blank line", "GET http://" + up + "/ HTTP/1.1\r\nHost: " + up + "\r\n", okResp, "header section"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDifferentialHTTP1Spec([]byte(tt.req), []byte(tt.resp))
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("validate = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("validate = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
