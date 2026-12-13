package mcptest

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

const differentialPollTimeout = 10 * time.Second

// differentialQueryBodyCap is the body_max_bytes of the oracle's
// query(flow) and query(messages) calls. The oracle compares only
// raw_request / raw_response (never capped) and the raw_bytes of bodyless
// rows (heads, far below the cap; a capped one would still differ from
// the wire), so the cap only keeps bodies past body_spill_threshold from
// being returned again in the body fields.
const differentialQueryBodyCap = 1 << 20

// differentialFlowIDs returns the ids of every recorded proxy flow, so the
// flow a leg creates can be told apart from earlier ones.
func (h *Harness) differentialFlowIDs(t *testing.T) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, f := range h.differentialListFlows(t) {
		ids[f.ID] = true
	}
	return ids
}

// differentialProxyCAPool returns a pool holding the proxy's CA
// certificate (query resource=ca_cert), so an oracle client can verify the
// MITM leaf the proxy presents instead of skipping verification.
func (h *Harness) differentialProxyCAPool(t *testing.T) *x509.CertPool {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "ca_cert"})
	pemStr, _ := res.Decoded["pem"].(string)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pemStr)) {
		t.Fatalf("mcptest: query(ca_cert) returned no usable PEM (text=%q)", res.Text)
	}
	return pool
}

type differentialFlowRow struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

func (h *Harness) differentialListFlows(t *testing.T) []differentialFlowRow {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{
		"resource": "flows",
		"limit":    1000,
		"filter":   map[string]any{"origin": "proxy"},
	})
	var parsed struct {
		Flows []differentialFlowRow `json:"flows"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("mcptest: decode query(flows): %v (text=%q)", err, res.Text)
	}
	return parsed.Flows
}

// waitDifferentialFlow waits for exactly one proxy flow not in seen to
// reach state "complete" and returns its id.
func (h *Harness) waitDifferentialFlow(t *testing.T, seen map[string]bool) string {
	t.Helper()
	return h.waitDifferentialFlowState(t, seen, "complete")
}

// waitDifferentialFlowState waits for exactly one proxy flow not in seen
// to reach state want and returns its id.
func (h *Harness) waitDifferentialFlowState(t *testing.T, seen map[string]bool, want string) string {
	t.Helper()
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		var fresh []differentialFlowRow
		for _, f := range h.differentialListFlows(t) {
			if !seen[f.ID] {
				fresh = append(fresh, f)
			}
		}
		if len(fresh) > 1 {
			t.Fatalf("mcptest: the proxy leg recorded %d flows, want 1: %+v", len(fresh), fresh)
		}
		if len(fresh) == 1 && fresh[0].State == want {
			return fresh[0].ID
		}
		if time.Now().After(deadline) {
			t.Fatalf("mcptest: no %s flow for the proxy leg within %v (new flows: %+v)", want, differentialPollTimeout, fresh)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// fetchDifferentialRecording reads the recorded flow: the raw dumps of
// query(flow) once both are stored (the Stream row lands before its Flow
// rows), and every message row of query(messages, wire_level=all).
func (h *Harness) fetchDifferentialRecording(t *testing.T, id string) (req, resp []byte, rec differentialRecording) {
	t.Helper()
	var flow struct {
		Protocol         string          `json:"protocol"`
		Scheme           string          `json:"scheme"`
		State            string          `json:"state"`
		RawRequest       string          `json:"raw_request"`
		RawResponse      string          `json:"raw_response"`
		OriginalRequest  json.RawMessage `json:"original_request"`
		OriginalResponse json.RawMessage `json:"original_response"`
	}
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id, "body_max_bytes": differentialQueryBodyCap})
		if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
			t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
		}
		if flow.RawRequest != "" && flow.RawResponse != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mcptest: flow %s has no raw_request/raw_response within %v", id, differentialPollTimeout)
		}
		time.Sleep(30 * time.Millisecond)
	}
	req = differentialB64(t, "raw_request", flow.RawRequest)
	resp = differentialB64(t, "raw_response", flow.RawResponse)
	rec = differentialRecording{
		Protocol:            flow.Protocol,
		Scheme:              flow.Scheme,
		State:               flow.State,
		HasOriginalRequest:  len(flow.OriginalRequest) > 0 && string(flow.OriginalRequest) != "null",
		HasOriginalResponse: len(flow.OriginalResponse) > 0 && string(flow.OriginalResponse) != "null",
	}

	rec.Messages = h.fetchDifferentialMessages(t, id)
	return req, resp, rec
}

// fetchDifferentialMessages reads every query(messages) row of stream id,
// overlay rows included (filter.wire_level=all).
func (h *Harness) fetchDifferentialMessages(t *testing.T, id string) []differentialMessage {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{
		"resource":       "messages",
		"id":             id,
		"limit":          1000,
		"filter":         map[string]any{"wire_level": "all"},
		"body_max_bytes": differentialQueryBodyCap,
	})
	var msgs struct {
		Messages []struct {
			Sequence  int               `json:"sequence"`
			Direction string            `json:"direction"`
			WireLevel string            `json:"wire_level"`
			RawBytes  string            `json:"raw_bytes"`
			Metadata  map[string]string `json:"metadata"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(res.Text), &msgs); err != nil {
		t.Fatalf("mcptest: decode query(messages): %v (text=%q)", err, res.Text)
	}
	out := make([]differentialMessage, 0, len(msgs.Messages))
	for _, m := range msgs.Messages {
		out = append(out, differentialMessage{
			Sequence:  m.Sequence,
			Direction: m.Direction,
			WireLevel: m.WireLevel,
			RawBytes:  differentialB64(t, "raw_bytes", m.RawBytes),
			Metadata:  m.Metadata,
		})
	}
	return out
}

// differentialResend calls resend_http with only flow_id and returns the
// new stream id.
func (h *Harness) differentialResend(t *testing.T, flowID string) string {
	t.Helper()
	res := h.MustOK(t, "resend_http", map[string]any{"flow_id": flowID})
	id, _ := res.Decoded["stream_id"].(string)
	if id == "" {
		t.Fatalf("mcptest: resend_http returned no stream_id: %s", res.Text)
	}
	return id
}

func differentialB64(t *testing.T, field, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("mcptest: decode %s: %v", field, err)
	}
	return b
}
