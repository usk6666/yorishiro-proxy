package mcptest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Metamorphic oracle (USK-1024, M49 P1).
//
// Instead of a fixed expected value, these helpers check that a relation
// between an input recording and an output recording holds:
//
//   - resend idempotence: resending a recorded flow unchanged re-records
//     the same request (per protocol: HTTP/1.1 raw bytes after the
//     allowed-transform table, WS data-frame fields, gRPC Start / Data
//     after the gRPC allowed-difference table, raw bytes exactly);
//   - override locality: overriding one field changes that field only;
//   - byte-patch locality: bytes outside a patched range are unchanged.
//
// The comparison functions are pure and unit-tested so each relation is
// proven able to fire.

// RecordedMessage is one semantic query(messages) row of a stream.
type RecordedMessage struct {
	Sequence  int
	Direction string
	Method    string
	URL       string
	Headers   map[string][]string
	// Body is the stored body, decoded from its body_encoding.
	Body []byte
	// RawBytes is set only for rows without a body (see query_tool.go).
	RawBytes []byte
	Metadata map[string]string
}

// RecordedExchange is a recorded stream as the MCP query tool returns it.
type RecordedExchange struct {
	Protocol string
	State    string
	// RawRequest / RawResponse are query(flow) raw_request / raw_response:
	// the wire bytes of the first send and receive message.
	RawRequest  []byte
	RawResponse []byte
	// Messages are the semantic query(messages) rows in sequence order.
	Messages []RecordedMessage
}

// RecordedExchange waits until streamID has left the "active" state and
// returns its recording. RawRequest / RawResponse are empty when the
// stream's head message stored no wire bytes.
func (h *Harness) RecordedExchange(t *testing.T, streamID string) RecordedExchange {
	t.Helper()
	var flow struct {
		Protocol    string `json:"protocol"`
		State       string `json:"state"`
		RawRequest  string `json:"raw_request"`
		RawResponse string `json:"raw_response"`
	}
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": streamID})
		if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
			t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
		}
		if flow.State != "" && flow.State != "active" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mcptest: stream %s still %q after %v", streamID, flow.State, differentialPollTimeout)
		}
		time.Sleep(30 * time.Millisecond)
	}
	return RecordedExchange{
		Protocol:    flow.Protocol,
		State:       flow.State,
		RawRequest:  differentialB64(t, "raw_request", flow.RawRequest),
		RawResponse: differentialB64(t, "raw_response", flow.RawResponse),
		Messages:    h.recordedMessages(t, streamID),
	}
}

func (h *Harness) recordedMessages(t *testing.T, streamID string) []RecordedMessage {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "messages", "id": streamID, "limit": 1000})
	var parsed struct {
		Messages []struct {
			Sequence     int                 `json:"sequence"`
			Direction    string              `json:"direction"`
			Method       string              `json:"method"`
			URL          string              `json:"url"`
			Headers      map[string][]string `json:"headers"`
			Body         string              `json:"body"`
			BodyEncoding string              `json:"body_encoding"`
			RawBytes     string              `json:"raw_bytes"`
			Metadata     map[string]string   `json:"metadata"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("mcptest: decode query(messages): %v (text=%q)", err, res.Text)
	}
	out := make([]RecordedMessage, 0, len(parsed.Messages))
	for _, m := range parsed.Messages {
		body := []byte(m.Body)
		if m.BodyEncoding == "base64" {
			body = differentialB64(t, "body", m.Body)
		}
		out = append(out, RecordedMessage{
			Sequence:  m.Sequence,
			Direction: m.Direction,
			Method:    m.Method,
			URL:       m.URL,
			Headers:   m.Headers,
			Body:      body,
			RawBytes:  differentialB64(t, "raw_bytes", m.RawBytes),
			Metadata:  m.Metadata,
		})
	}
	return out
}

// ForwardTransformedRequest is what the plain-HTTP forward proxy sends
// upstream for proxyReq, per the allowed-transform table
// (http1ForwardRequestTransforms).
func ForwardTransformedRequest(proxyReq []byte) []byte {
	return applyForwardTransforms(proxyReq)
}

// HTTP1CaptureUpstream is a plain-TCP HTTP/1.1 upstream that keeps the
// exact bytes of every request it reads and answers each with a fixed
// response (the differential oracle's upstream). Resends are pointed at
// it with override_host so their wire bytes can be compared.
type HTTP1CaptureUpstream struct{ u *differentialUpstream }

// StartHTTP1CaptureUpstream listens on loopback until test cleanup.
// response must be Content-Length framed.
func StartHTTP1CaptureUpstream(t *testing.T, response []byte) *HTTP1CaptureUpstream {
	t.Helper()
	return &HTTP1CaptureUpstream{u: startDifferentialUpstream(t, response)}
}

// Addr is the upstream's host:port.
func (c *HTTP1CaptureUpstream) Addr() string { return c.u.addr() }

// WaitRequest returns the n-th (1-based) request the upstream read.
func (c *HTTP1CaptureUpstream) WaitRequest(t *testing.T, n int) []byte {
	t.Helper()
	return differentialWaitHit(t, c.u, n)
}

// RequestCount is the number of requests read so far.
func (c *HTTP1CaptureUpstream) RequestCount() int { return c.u.hitCount() }

// FirstMessage returns the lowest-sequence row of direction (the head
// message: HTTP request, gRPC Start, first raw chunk).
func FirstMessage(t *testing.T, msgs []RecordedMessage, direction string) RecordedMessage {
	t.Helper()
	for _, m := range msgs {
		if m.Direction == direction {
			return m
		}
	}
	t.Fatalf("mcptest: no %s message among %d rows", direction, len(msgs))
	return RecordedMessage{}
}

// AssertHTTPRequestL7Equal checks the structured view query rebuilds for
// two recorded HTTP request rows: method, URL, header multimap and body.
func AssertHTTPRequestL7Equal(t *testing.T, got, want RecordedMessage) {
	t.Helper()
	reportMetamorphic(t, "http request (query view)", checkHTTPRequestL7(got, want))
}

// AssertBytesEqual reports a mismatch between got and want with the first
// differing offset.
func AssertBytesEqual(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s: %s", what, diffBytes(got, want))
	}
}

// AssertRequestTargetLocality checks that got equals baseline with only
// the request-target of the request line replaced by target.
func AssertRequestTargetLocality(t *testing.T, baseline, got []byte, target string) {
	t.Helper()
	reportMetamorphic(t, "override locality", checkRequestTargetLocality(baseline, got, target))
}

// AssertPatchLocality checks that got equals original with only
// [offset, offset+len(data)) replaced by data.
func AssertPatchLocality(t *testing.T, original, got []byte, offset int, data []byte) {
	t.Helper()
	reportMetamorphic(t, "byte-patch locality", checkPatchLocality(original, got, offset, data))
}

// AssertWSDataFrameEqual checks the L7 fields of two recorded WebSocket
// data frames: opcode, FIN, compression and the unmasked payload. The
// mask key and the raw frame bytes are not compared (RFC 6455 §5.3: the
// mask is random per frame).
func AssertWSDataFrameEqual(t *testing.T, got, want RecordedMessage) {
	t.Helper()
	reportMetamorphic(t, "ws data frame", checkWSDataFrame(got, want))
}

// AssertGRPCStartEqual checks two recorded gRPC send Start rows: the same
// URL (service / method) and the same metadata multiset, after the
// gRPC allowed-difference table (grpcResendAllowedMetadata).
func AssertGRPCStartEqual(t *testing.T, got, want RecordedMessage) {
	t.Helper()
	reportMetamorphic(t, "grpc start", checkGRPCStart(got, want))
}

// AssertGRPCContentTypeEqual checks the recorded content-type of two gRPC
// Start rows (metadata grpc_content_type).
func AssertGRPCContentTypeEqual(t *testing.T, got, want RecordedMessage) {
	t.Helper()
	reportMetamorphic(t, "grpc start", checkMetadataKeys(got, want, "grpc_content_type"))
}

// AssertGRPCDataEqual checks two recorded gRPC Data rows: the LPM payload
// byte for byte and the compressed flag.
func AssertGRPCDataEqual(t *testing.T, got, want RecordedMessage) {
	t.Helper()
	p := checkMetadataKeys(got, want, "grpc_compressed")
	if !bytes.Equal(got.Body, want.Body) {
		p = append(p, "payload differs: "+diffBytes(got.Body, want.Body))
	}
	reportMetamorphic(t, "grpc data", p)
}

// WSDataFrames returns the WebSocket data-frame rows (text / binary /
// continuation opcodes) of direction, skipping the Upgrade exchange and
// control frames.
func WSDataFrames(msgs []RecordedMessage, direction string) []RecordedMessage {
	var out []RecordedMessage
	for _, m := range msgs {
		if m.Direction != direction {
			continue
		}
		switch m.Metadata["ws_opcode"] {
		case "0", "1", "2":
			out = append(out, m)
		}
	}
	return out
}

// GRPCEvents returns the rows of direction whose grpc_event metadata is
// event ("start", "data" or "end").
func GRPCEvents(msgs []RecordedMessage, direction, event string) []RecordedMessage {
	var out []RecordedMessage
	for _, m := range msgs {
		if m.Direction == direction && m.Metadata["grpc_event"] == event {
			out = append(out, m)
		}
	}
	return out
}

func reportMetamorphic(t *testing.T, relation string, problems []string) {
	t.Helper()
	for _, p := range problems {
		t.Errorf("%s: %s", relation, p)
	}
}

// checkRequestTargetLocality: the request line of got is baseline's with
// its second space-separated field replaced by target, and every byte from
// the first CRLF on is identical.
func checkRequestTargetLocality(baseline, got []byte, target string) []string {
	bEOL, gEOL := bytes.Index(baseline, []byte("\r\n")), bytes.Index(got, []byte("\r\n"))
	if bEOL < 0 || gEOL < 0 {
		return []string{fmt.Sprintf("no request line CRLF (baseline at %d, got at %d)", bEOL, gEOL)}
	}
	var out []string
	parts := strings.SplitN(string(baseline[:bEOL]), " ", 3)
	if len(parts) != 3 {
		return []string{fmt.Sprintf("baseline request line %q is not METHOD SP target SP version", baseline[:bEOL])}
	}
	want := parts[0] + " " + target + " " + parts[2]
	if string(got[:gEOL]) != want {
		out = append(out, fmt.Sprintf("request line = %q, want %q", got[:gEOL], want))
	}
	if !bytes.Equal(got[gEOL:], baseline[bEOL:]) {
		out = append(out, "bytes after the request line differ: "+diffBytes(got[gEOL:], baseline[bEOL:]))
	}
	return out
}

func checkPatchLocality(original, got []byte, offset int, data []byte) []string {
	end := offset + len(data)
	if offset < 0 || end > len(original) {
		return []string{fmt.Sprintf("patch [%d,%d) is outside the %d-byte original", offset, end, len(original))}
	}
	if len(got) != len(original) {
		return []string{fmt.Sprintf("length = %d, want %d (an in-range patch keeps the length)", len(got), len(original))}
	}
	var out []string
	if !bytes.Equal(got[:offset], original[:offset]) {
		out = append(out, "bytes before the patch differ: "+diffBytes(got[:offset], original[:offset]))
	}
	if !bytes.Equal(got[offset:end], data) {
		out = append(out, "patched range differs from the patch data: "+diffBytes(got[offset:end], data))
	}
	if !bytes.Equal(got[end:], original[end:]) {
		out = append(out, "bytes after the patch differ: "+diffBytes(got[end:], original[end:]))
	}
	return out
}

func checkWSDataFrame(got, want RecordedMessage) []string {
	out := checkMetadataKeys(got, want, "ws_opcode", "ws_fin", "ws_compressed")
	if !bytes.Equal(got.Body, want.Body) {
		out = append(out, "payload differs: "+diffBytes(got.Body, want.Body))
	}
	return out
}

func checkMetadataKeys(got, want RecordedMessage, keys ...string) []string {
	var out []string
	for _, k := range keys {
		if got.Metadata[k] != want.Metadata[k] {
			out = append(out, fmt.Sprintf("metadata %s = %q, want %q", k, got.Metadata[k], want.Metadata[k]))
		}
	}
	return out
}

func checkHTTPRequestL7(got, want RecordedMessage) []string {
	var out []string
	if got.Method != want.Method {
		out = append(out, fmt.Sprintf("method = %q, want %q", got.Method, want.Method))
	}
	if got.URL != want.URL {
		out = append(out, fmt.Sprintf("url = %q, want %q", got.URL, want.URL))
	}
	out = append(out, compareHeaderMaps(got.Headers, want.Headers)...)
	if !bytes.Equal(got.Body, want.Body) {
		out = append(out, "body differs: "+diffBytes(got.Body, want.Body))
	}
	return out
}

// grpcResendAllowedMetadata is the complete allowed-difference table for
// resend_grpc {flow_id}: metadata names (lower-case) a resend may
// legitimately add, drop or change relative to the recorded original
// Start, with the reason. Keep it minimal; every entry weakens the gRPC
// idempotence relation.
//
// It is empty: against the harness gRPC upstream, resend_grpc re-sends
// the recorded te and user-agent unchanged and adds nothing to the
// recorded header view; content-type, grpc-encoding and
// grpc-accept-encoding are not part of that view (content-type is checked
// separately by AssertGRPCContentTypeEqual).
var grpcResendAllowedMetadata = map[string]string{}

func checkGRPCStart(got, want RecordedMessage) []string {
	var out []string
	if got.URL != want.URL {
		out = append(out, fmt.Sprintf("url = %q, want %q", got.URL, want.URL))
	}
	return append(out, compareHeaderMaps(grpcMetadataMultiset(got.Headers), grpcMetadataMultiset(want.Headers))...)
}

// compareHeaderMaps reports every name whose value list differs.
func compareHeaderMaps(g, w map[string][]string) []string {
	var out []string
	names := make([]string, 0, len(g)+len(w))
	for n := range g {
		names = append(names, n)
	}
	for n := range w {
		if _, ok := g[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		if !slices.Equal(g[n], w[n]) {
			out = append(out, fmt.Sprintf("header %q = %q, want %q", n, g[n], w[n]))
		}
	}
	return out
}

// grpcMetadataMultiset lower-cases names, drops allowed-difference names
// and sorts each value list, so order (USK-1430) is not compared.
func grpcMetadataMultiset(h map[string][]string) map[string][]string {
	out := map[string][]string{}
	for name, vals := range h {
		n := strings.ToLower(name)
		if _, ok := grpcResendAllowedMetadata[n]; ok {
			continue
		}
		out[n] = append(out[n], vals...)
	}
	for n := range out {
		slices.Sort(out[n])
	}
	return out
}
