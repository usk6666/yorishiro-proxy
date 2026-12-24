//go:build e2e

package mcptest

// Wire fidelity of the two SafetyFilter engines on the real proxy path
// (CLAUDE.md MITM Principle 7, RFC-001 §3.7):
//
//   - Input Filter (pipeline SafetyStep, Send direction) blocks a
//     destructive request on the live wire: the client gets a 403, the
//     upstream reads nothing, and an audit Stream records the request.
//   - Output Filter (MCP control plane) masks sensitive bytes only in the
//     MCP tool results. The bytes on the wire — what the upstream reads,
//     what the client reads, what the Flow Store holds, and what
//     resend_http sends again — stay exactly as observed.
//
// One harness carries both filters, so a regression that hooked the
// Output engine into the live path (or the store) fails here on real
// wire bytes, not on a hand-built envelope. Every comparison is exact
// byte equality.

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// wireFidelitySafetyConfig enables the Input destructive-sql block and the
// Output credit-card mask (default replacement) together.
const wireFidelitySafetyConfig = `{
  "safety_filter": {
    "enabled": true,
    "input": {
      "action": "block",
      "rules": [{"preset": "destructive-sql"}]
    },
    "output": {
      "action": "mask",
      "rules": [{"preset": "credit-card"}]
    }
  }
}`

const (
	// wireFidelityCard is a Luhn-valid Visa test number: the credit-card
	// preset masks it, the destructive-sql preset does not match it.
	wireFidelityCard = "4111111111111111"
	// wireFidelityMask is the credit-card preset's default replacement.
	wireFidelityMask = "[MASKED:credit_card]"
)

func wireFidelityHTTP1(head string, body []byte) []byte {
	return append([]byte(head+"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"), body...)
}

// wireFidelityMasked is the expected MCP view of wire bytes: built here,
// independently of the safety engine, by replacing the card literally.
func wireFidelityMasked(wire []byte) []byte {
	return bytes.ReplaceAll(wire, []byte(wireFidelityCard), []byte(wireFidelityMask))
}

// TestE2E_WireFidelity_SafetyInputBlocksOutputMasksOnlyMCP drives the
// plain-HTTP forward proxy with both SafetyFilter engines active.
func TestE2E_WireFidelity_SafetyInputBlocksOutputMasksOnlyMCP(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wire-fidelity.db")
	h := StartHarness(t, HarnessOptions{
		ConfigJSON: wireFidelitySafetyConfig,
		// ExtraArgs is appended after the harness's own -db, and
		// flag.FlagSet keeps the last value, so the server writes here.
		ExtraArgs: []string{"-db", dbPath},
	})
	startRes := h.MustOK(t, "proxy_start", map[string]any{"listen_addr": "127.0.0.1:0"})
	proxyAddr, _ := startRes.Decoded["listen_addr"].(string)
	if proxyAddr == "" {
		t.Fatalf("proxy_start: no listen_addr: %s", startRes.Text)
	}

	response := wireFidelityHTTP1("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
		[]byte(`{"status":"ok","mirror":"`+wireFidelityCard+`"}`))
	up := startDifferentialUpstream(t, response)

	// --- Output Filter: the card crosses the wire untouched ---
	passReq := wireFidelityHTTP1("POST http://"+up.addr()+"/api/pay HTTP/1.1\r\nHost: "+up.addr()+"\r\nContent-Type: application/json\r\n",
		[]byte(`{"holder":"alice","card":"`+wireFidelityCard+`"}`))
	seen := h.differentialFlowIDs(t)
	clientGot, err := differentialRoundTrip(proxyAddr, passReq)
	if err != nil {
		t.Fatalf("proxied request: %v", err)
	}
	upstreamGot := differentialWaitHit(t, up, 1)
	streamID := h.waitDifferentialFlow(t, seen)

	if want := applyForwardTransforms(passReq); !bytes.Equal(upstreamGot, want) {
		t.Errorf("upstream read via proxy:\n got  %q\n want %q", upstreamGot, want)
	}
	if !bytes.Equal(clientGot, response) {
		t.Errorf("client read via proxy:\n got  %q\n want %q", clientGot, response)
	}

	store := wireFidelityOpenStore(t, dbPath)
	// The Stream row can reach "complete" before its Flow rows land.
	wireFidelityWaitRows(t, store, streamID, 2)
	wireFidelityAssertStored(t, store, streamID, passReq, response, "before query")

	// The MCP results are masked: query(flow) raw dumps and the
	// query(messages) send / receive rows.
	reqView, respView, _ := h.fetchDifferentialRecording(t, streamID)
	if want := wireFidelityMasked(passReq); !bytes.Equal(reqView, want) {
		t.Errorf("query(flow) raw_request:\n got  %q\n want %q", reqView, want)
	}
	if want := wireFidelityMasked(response); !bytes.Equal(respView, want) {
		t.Errorf("query(flow) raw_response:\n got  %q\n want %q", respView, want)
	}
	wireFidelityAssertMessagesMasked(t, h, streamID, passReq, response)

	// The MCP queries left the store as recorded.
	wireFidelityAssertStored(t, store, streamID, passReq, response, "after query")

	// resend_http sends the recorded (pre-mask) bytes, not the MCP view.
	resendID := h.differentialResend(t, streamID)
	if resendID == streamID {
		t.Errorf("resend_http stream_id = original %q; want a new stream", resendID)
	}
	if got, want := differentialWaitHit(t, up, 2), applyForwardTransforms(passReq); !bytes.Equal(got, want) {
		t.Errorf("upstream read via resend_http:\n got  %q\n want %q", got, want)
	}

	// --- Input Filter: the destructive request stops at the proxy ---
	hitsBefore := up.hitCount()
	blockReq := wireFidelityHTTP1("POST http://"+up.addr()+"/api/query HTTP/1.1\r\nHost: "+up.addr()+"\r\nContent-Type: text/plain\r\n",
		[]byte("DROP TABLE users"))
	blockResp, err := differentialRoundTrip(proxyAddr, blockReq)
	if err != nil {
		t.Fatalf("blocked request: %v (read %q)", err, blockResp)
	}
	if !bytes.HasPrefix(blockResp, []byte("HTTP/1.1 403 ")) {
		t.Errorf("blocked request: client read %q, want a 403 response", blockResp)
	}
	auditID := wireFidelityWaitBlocked(t, h)
	wireFidelityAssertBlockedStored(t, store, auditID)
	// Best-effort negative check: the 403 and the audit Stream above are
	// the primary evidence of the block. Counted after the audit row (which
	// is written after the drop decision), with a short grace period for a
	// (wrongly) forwarded request to reach the upstream.
	time.Sleep(50 * time.Millisecond)
	if got := up.hitCount(); got != hitsBefore {
		t.Errorf("upstream read %d requests after the blocked one, want %d", got, hitsBefore)
	}
}

func wireFidelityOpenStore(t *testing.T, path string) *flow.SQLiteStore {
	t.Helper()
	store, err := flow.NewSQLiteStore(context.Background(), path, testutil.DiscardLogger())
	if err != nil {
		t.Fatalf("open harness store %s: %v", path, err)
	}
	// Registered after StartHarness, so it runs before the server stops.
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// wireFidelityWaitRows waits until the store holds at least n Flow rows
// for streamID.
func wireFidelityWaitRows(t *testing.T, store *flow.SQLiteStore, streamID string, n int) {
	t.Helper()
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		flows, err := store.GetFlows(context.Background(), streamID, flow.FlowListOptions{})
		if err != nil {
			t.Fatalf("GetFlows(%s): %v", streamID, err)
		}
		if len(flows) >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("store holds %d Flow rows for %s after %v, want %d", len(flows), streamID, differentialPollTimeout, n)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// wireFidelityAssertStored checks the Stream holds exactly one send and one
// receive row (no modified variant) whose raw bytes are the wire bytes.
func wireFidelityAssertStored(t *testing.T, store *flow.SQLiteStore, streamID string, req, resp []byte, when string) {
	t.Helper()
	flows, err := store.GetFlows(context.Background(), streamID, flow.FlowListOptions{})
	if err != nil {
		t.Fatalf("GetFlows(%s) %s: %v", streamID, when, err)
	}
	var sends, recvs []*flow.Flow
	for _, f := range flows {
		switch f.Direction {
		case "send":
			sends = append(sends, f)
		case "receive":
			recvs = append(recvs, f)
		}
	}
	if len(flows) != 2 || len(sends) != 1 || len(recvs) != 1 {
		t.Fatalf("store %s: %d rows (%d send, %d receive), want exactly 1 send + 1 receive", when, len(flows), len(sends), len(recvs))
	}
	if !bytes.Equal(sends[0].RawBytes, req) {
		t.Errorf("store %s: send RawBytes:\n got  %q\n want %q", when, sends[0].RawBytes, req)
	}
	if !bytes.Equal(recvs[0].RawBytes, resp) {
		t.Errorf("store %s: receive RawBytes:\n got  %q\n want %q", when, recvs[0].RawBytes, resp)
	}
	// The L7 Body column must hold the wire body too: query(messages) reads
	// it, so a mask applied there would otherwise pass as the expected view.
	for _, c := range []struct {
		dir  string
		got  []byte
		wire []byte
	}{{"send", sends[0].Body, req}, {"receive", recvs[0].Body, resp}} {
		split, err := splitHTTP1Message(c.wire)
		if err != nil {
			t.Fatalf("split %s wire bytes: %v", c.dir, err)
		}
		if !bytes.Equal(c.got, split.Body) {
			t.Errorf("store %s: %s Body:\n got  %q\n want %q", when, c.dir, c.got, split.Body)
		}
	}
}

// wireFidelityAssertMessagesMasked checks query(messages): the send and
// receive bodies are the masked wire bodies. (HTTP rows carry no raw_bytes
// there; the raw dumps are checked through query(flow).)
func wireFidelityAssertMessagesMasked(t *testing.T, h *Harness, streamID string, req, resp []byte) {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "messages", "id": streamID, "body_max_bytes": differentialQueryBodyCap})
	var parsed struct {
		Messages []struct {
			Direction    string `json:"direction"`
			Body         string `json:"body"`
			BodyEncoding string `json:"body_encoding"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatalf("decode query(messages): %v (text=%q)", err, res.Text)
	}
	wire := map[string][]byte{"send": req, "receive": resp}
	seen := map[string]int{}
	for _, m := range parsed.Messages {
		w, ok := wire[m.Direction]
		if !ok {
			t.Errorf("query(messages): unexpected direction %q", m.Direction)
			continue
		}
		seen[m.Direction]++
		split, err := splitHTTP1Message(w)
		if err != nil {
			t.Fatalf("split %s wire bytes: %v", m.Direction, err)
		}
		body := []byte(m.Body)
		if m.BodyEncoding == "base64" {
			body = differentialB64(t, m.Direction+" body", m.Body)
		}
		if want := wireFidelityMasked(split.Body); !bytes.Equal(body, want) {
			t.Errorf("query(messages) %s body:\n got  %q\n want %q", m.Direction, body, want)
		}
	}
	if seen["send"] != 1 || seen["receive"] != 1 {
		t.Errorf("query(messages): rows by direction %v, want 1 send + 1 receive", seen)
	}
}

// wireFidelityWaitBlocked returns the id of the single blocked_by=safety_filter
// Stream.
func wireFidelityWaitBlocked(t *testing.T, h *Harness) string {
	t.Helper()
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		res := h.MustOK(t, "query", map[string]any{
			"resource": "flows",
			"filter":   map[string]any{"blocked_by": "safety_filter"},
		})
		var parsed struct {
			Flows []differentialFlowRow `json:"flows"`
		}
		if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
			t.Fatalf("decode query(flows): %v (text=%q)", err, res.Text)
		}
		if len(parsed.Flows) > 1 {
			t.Fatalf("query(flows, blocked_by=safety_filter): %d Streams, want 1: %s", len(parsed.Flows), res.Text)
		}
		if len(parsed.Flows) == 1 {
			return parsed.Flows[0].ID
		}
		if time.Now().After(deadline) {
			t.Fatalf("no blocked_by=safety_filter Stream within %v", differentialPollTimeout)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// wireFidelityAssertBlockedStored checks the audit Stream in the store: the
// SafetyStep drop recorder writes it as an error Stream attributed to
// safety_filter. The blocked request runs no RecordStep, so the audit
// Stream carries no Flow rows to compare against the wire.
func wireFidelityAssertBlockedStored(t *testing.T, store *flow.SQLiteStore, auditID string) {
	t.Helper()
	st, err := store.GetStream(context.Background(), auditID)
	if err != nil {
		t.Fatalf("GetStream(%s): %v", auditID, err)
	}
	if st.BlockedBy != "safety_filter" || st.State != "error" {
		t.Errorf("audit Stream blocked_by=%q state=%q, want safety_filter / error", st.BlockedBy, st.State)
	}
}
