//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1461: an intercepted gRPC / gRPC-Web request Start released with
// modify_and_forward reaches the upstream with the header list the client
// sent — order, grpc-timeout's wire value, nothing added — except the
// values the operator changed. The HoldQueue hands the control plane
// Envelope.Clone snapshots, which drop the Layer's Opaque (its observed
// header layout); without it the Layer re-synthesizes the control headers
// (content-type first, grpc-timeout re-formatted, te: trailers added).
//
// Each case drives the real MCP intercept path: proxy_start with a gRPC
// intercept rule, the intercept tool releasing the held Start, and an
// h2 upstream that decodes the header block. The direct leg is the
// reference for what the upstream should see.

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// interceptGRPCRequest is a gRPC request whose content-type sits after a
// metadata entry, so a Layer that re-synthesizes the control headers at
// the front is caught by position as well as by value.
func interceptGRPCRequest(timeout string) func(string) mcptest.H2Message {
	return func(up string) mcptest.H2Message {
		return mcptest.H2Message{
			Headers: []mcptest.H2Field{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: diffGRPCPath + "Unary"},
				{Name: ":authority", Value: up},
				{Name: ":scheme", Value: "https"},
				{Name: "user-agent", Value: "grpc-go/1.70.0"},
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: timeout},
				{Name: "grpc-accept-encoding", Value: "gzip, identity"},
				{Name: "x-call", Value: "Unary"},
			},
			Data: [][]byte{diffGRPCLPM("\x0a\x05hello")},
			End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
		}
	}
}

// interceptGRPCStartRule holds request-direction gRPC Starts. The payload
// pattern keeps Data out of the queue (it gates Data only); any other
// held entry is released unchanged by releaseHeldGRPCStart.
func interceptGRPCStartRule() []map[string]any {
	return []map[string]any{{
		"id":        "hold-grpc-start",
		"enabled":   true,
		"protocol":  "grpc",
		"direction": "send",
		"grpc": map[string]any{
			"payload_pattern": "^never-matches-usk1461$",
		},
	}}
}

// releaseHeldGRPCStart returns a release callback for
// DifferentialH2InterceptLegs: it releases the first held send gRPC
// Start with modify_and_forward, passing the grpc_start payload edit
// builds from the held entry's view, and releases every other held entry
// unchanged, until the proxy leg is done. It fails the test when no Start
// was held.
func releaseHeldGRPCStart(t *testing.T, h *mcptest.Harness, edit func(held map[string]any) map[string]any) func(<-chan struct{}) {
	return func(legDone <-chan struct{}) {
		t.Helper()
		modified := false
		deadline := time.Now().Add(10 * time.Second)
		for {
			for _, it := range queryHeldItems(t, h) {
				id, _ := it["id"].(string)
				if !modified && it["protocol"] == "grpc_start" && it["direction"] == "send" {
					view, _ := it["grpc_start"].(map[string]any)
					h.MustOK(t, "intercept", map[string]any{
						"action":     "modify_and_forward",
						"params":     map[string]any{"intercept_id": id},
						"grpc_start": edit(view),
					})
					modified = true
					continue
				}
				h.MustOK(t, "intercept", map[string]any{
					"action": "release",
					"params": map[string]any{"intercept_id": id},
				})
			}
			select {
			case <-legDone:
				if !modified {
					t.Fatalf("the proxy leg finished but no request gRPC Start was held")
				}
				return
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("proxy leg still running after %v (Start modified: %v)", 10*time.Second, modified)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// noEdit is a modify_and_forward that changes nothing.
func noEdit(map[string]any) map[string]any { return map[string]any{} }

// editMetadataValue replaces the held Start's metadata with the same list
// in which name's value is set to value.
func editMetadataValue(t *testing.T, name, value string) func(map[string]any) map[string]any {
	return func(view map[string]any) map[string]any {
		raw, _ := view["metadata"].([]any)
		var md []map[string]any
		found := false
		for _, e := range raw {
			kv, _ := e.(map[string]any)
			n, _ := kv["name"].(string)
			v, _ := kv["value"].(string)
			if n == name {
				v, found = value, true
			}
			md = append(md, map[string]any{"name": n, "value": v})
		}
		if !found {
			t.Errorf("held Start metadata %v has no %q entry", raw, name)
		}
		return map[string]any{"metadata": md}
	}
}

// withFieldValue returns fs with every name entry's value set to value.
func withFieldValue(fs []mcptest.H2Field, name, value string) []mcptest.H2Field {
	out := append([]mcptest.H2Field{}, fs...)
	for i := range out {
		if out[i].Name == name {
			out[i].Value = value
		}
	}
	return out
}

func runInterceptGRPCStart(t *testing.T, req func(string) mcptest.H2Message, resp mcptest.H2Message, edit func(map[string]any) map[string]any) (*mcptest.Harness, mcptest.DifferentialH2InterceptResult) {
	t.Helper()
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := startProxyWithRules(t, h, interceptGRPCStartRule(), nil)
	res := h.DifferentialH2InterceptLegs(t, proxyAddr, mcptest.DifferentialH2Spec{Request: req, Response: resp},
		releaseHeldGRPCStart(t, h, edit))
	if len(res.UpstreamViaDirect.Headers) == 0 || len(res.UpstreamViaProxy.Headers) == 0 {
		t.Fatalf("upstream decoded no header block: direct %v, via proxy %v", res.UpstreamViaDirect.Headers, res.UpstreamViaProxy.Headers)
	}
	return h, res
}

func assertUpstreamHeaders(t *testing.T, got, want []mcptest.H2Field) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("upstream header block via the proxy differs from the one the client sent\n got: %v\nwant: %v", got, want)
	}
}

// TestE2E_InterceptGRPCStart_ModifyKeepsObservedHeaders (Test Plan #1).
func TestE2E_InterceptGRPCStart_ModifyKeepsObservedHeaders(t *testing.T) {
	resp := diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("\x0a\x05world"))
	t.Run("no_edit", func(t *testing.T) {
		_, res := runInterceptGRPCStart(t, interceptGRPCRequest("1000m"), resp, noEdit)
		assertUpstreamHeaders(t, res.UpstreamViaProxy.Headers, res.UpstreamViaDirect.Headers)
	})
	t.Run("edit_one_metadata_value", func(t *testing.T) {
		_, res := runInterceptGRPCStart(t, interceptGRPCRequest("1000m"), resp, editMetadataValue(t, "x-call", "Edited"))
		assertUpstreamHeaders(t, res.UpstreamViaProxy.Headers, withFieldValue(res.UpstreamViaDirect.Headers, "x-call", "Edited"))
	})
}

// TestE2E_InterceptGRPCStart_ModifyKeepsUnparseableTimeout (Test Plan
// #2): a grpc-timeout the Layer cannot parse reaches the upstream and is
// recorded on the modified variant as observed.
func TestE2E_InterceptGRPCStart_ModifyKeepsUnparseableTimeout(t *testing.T) {
	resp := diffGRPCResponse(diffGRPCOKTrailers(), diffGRPCLPM("\x0a\x05world"))
	h, res := runInterceptGRPCStart(t, interceptGRPCRequest("soon"), resp, noEdit)
	assertUpstreamHeaders(t, res.UpstreamViaProxy.Headers, res.UpstreamViaDirect.Headers)

	q := h.MustOK(t, "query", map[string]any{"resource": "messages", "id": res.FlowID, "limit": 1000})
	var page struct {
		Messages []struct {
			Direction string            `json:"direction"`
			Metadata  map[string]string `json:"metadata"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(q.Text), &page); err != nil {
		t.Fatalf("decode query(messages): %v (text=%q)", err, q.Text)
	}
	variants := map[string]string{}
	for _, m := range page.Messages {
		if m.Direction != "send" || m.Metadata["grpc_event"] != "start" {
			continue
		}
		v, ok := m.Metadata["grpc_timeout"]
		if !ok {
			v = "<absent>"
		}
		variants[m.Metadata["variant"]] = v
	}
	if got, ok := variants["modified"]; !ok {
		t.Errorf("no modified send Start row recorded; send Start rows by variant: %v", variants)
	} else if got != "soon" {
		t.Errorf("modified send Start grpc_timeout = %q, want %q (send Start rows by variant: %v)", got, "soon", variants)
	}
}

// TestE2E_InterceptGRPCWebStart_ModifyKeepsObservedHeaders (Test Plan
// #3): the gRPC-Web twin over HTTP/2.
func TestE2E_InterceptGRPCWebStart_ModifyKeepsObservedHeaders(t *testing.T) {
	_, res := runInterceptGRPCStart(t,
		diffGRPCWebH2RequestTimeout(false, diffGRPCWebTimeout, diffGRPCWebBody(false, diffGRPCWebRequestFrames())),
		diffGRPCWebH2Response(false, diffGRPCWebBody(false, diffGRPCWebResponseFrames())), noEdit)
	assertUpstreamHeaders(t, res.UpstreamViaProxy.Headers, res.UpstreamViaDirect.Headers)
}
