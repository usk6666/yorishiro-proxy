//go:build e2e && !e2e_smoke

package mcptest_test

// USK-1438: under the default tls_fingerprint (unset, "none") a request
// whose head a Transform rule or a plugin on_request hook edited still
// reaches the upstream with the client's pseudo-header order, and the
// recorded modified variant's raw bytes carry that same order.

import (
	"bytes"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

var pseudoOrderPathFirst = []string{":path", ":method", ":authority", ":scheme"}

func pseudoOrderEditRequest(up string) mcptest.H2Message {
	return mcptest.H2Message{
		Headers: []mcptest.H2Field{
			{Name: ":path", Value: "/pseudo-order/edit"},
			{Name: ":method", Value: "GET"},
			{Name: ":authority", Value: up},
			{Name: ":scheme", Value: "https"},
			{Name: "accept", Value: "*/*"},
		},
		End: mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

func pseudoOrderResponse() mcptest.H2Message {
	return mcptest.H2Message{
		Headers: []mcptest.H2Field{
			{Name: ":status", Value: "200"},
			{Name: "content-type", Value: "text/plain"},
		},
		Data: [][]byte{[]byte("ok")},
		End:  mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	}
}

func pseudoNamesOf(fields []mcptest.H2Field) []string {
	var out []string
	for _, f := range fields {
		if len(f.Name) > 0 && f.Name[0] == ':' {
			out = append(out, f.Name)
		}
	}
	return out
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// modifiedVariantPseudoOrder decodes the first HEADERS frame of the
// recorded modified send variant of streamID and returns its pseudo-header
// names. It fails the test when there is no modified variant.
func modifiedVariantPseudoOrder(t *testing.T, h *mcptest.Harness, streamID string) []string {
	t.Helper()
	for _, row := range h.RecordedRawRows(t, streamID, "http") {
		if row.Direction != "send" || row.Metadata["variant"] != "modified" {
			continue
		}
		if !row.HasRaw || len(row.Raw) == 0 {
			t.Fatalf("modified send variant has no raw bytes")
		}
		fr := http2.NewFramer(nil, bytes.NewReader(row.Raw))
		fr.ReadMetaHeaders = hpack.NewDecoder(65536, nil)
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				t.Fatalf("decode modified variant raw: %v (raw %x)", err, row.Raw)
			}
			if mh, ok := f.(*http2.MetaHeadersFrame); ok {
				var names []string
				for _, hf := range mh.Fields {
					if len(hf.Name) > 0 && hf.Name[0] == ':' {
						names = append(names, hf.Name)
					}
				}
				return names
			}
		}
	}
	t.Fatalf("no modified send variant recorded for stream %s", streamID)
	return nil
}

func assertEditedRelayKeepsOrder(t *testing.T, h *mcptest.Harness, proxyAddr, wantHeader string) {
	t.Helper()
	res := h.DifferentialH2InterceptLegs(t, proxyAddr, mcptest.DifferentialH2Spec{
		Request:  pseudoOrderEditRequest,
		Response: pseudoOrderResponse(),
	}, func(legDone <-chan struct{}) { <-legDone })

	if got := pseudoNamesOf(res.UpstreamViaProxy.Headers); !sameNames(got, pseudoOrderPathFirst) {
		t.Errorf("upstream pseudo order = %v, want %v", got, pseudoOrderPathFirst)
	}
	edited := false
	for _, f := range res.UpstreamViaProxy.Headers {
		if f.Name == wantHeader {
			edited = true
		}
	}
	if !edited {
		t.Fatalf("upstream headers %v lack %q: the edit did not apply", res.UpstreamViaProxy.Headers, wantHeader)
	}
	if got := modifiedVariantPseudoOrder(t, h, res.FlowID); !sameNames(got, pseudoOrderPathFirst) {
		t.Errorf("modified variant pseudo order = %v, want %v", got, pseudoOrderPathFirst)
	}
}

func TestE2E_PseudoOrder_TransformEditKeepsClientOrder(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	proxyAddr := startProxyWithRules(t, h, nil, []map[string]any{
		{
			"id":           "pseudo-order-transform",
			"enabled":      true,
			"priority":     1,
			"direction":    "request",
			"path_pattern": ".*",
			"action_type":  "set_header",
			"header_name":  "x-transformed",
			"header_value": "yes",
		},
	})
	assertEditedRelayKeepsOrder(t, h, proxyAddr, "x-transformed")
}

const pseudoOrderPluginScript = `
def on_request(msg, ctx):
    msg["headers"].append("x-plugin-edit", "1")

register_hook("http", "on_request", on_request, phase="pre_pipeline")
`

func TestE2E_PseudoOrder_PluginEditKeepsClientOrder(t *testing.T) {
	path := writePluginScript(t, "pseudo_order.star", pseudoOrderPluginScript)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: pluginsConfigJSON(t, path)})
	proxyAddr := diffStartForwardProxy(t, h)
	assertEditedRelayKeepsOrder(t, h, proxyAddr, "x-plugin-edit")
}
