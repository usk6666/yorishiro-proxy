//go:build e2e && !e2e_smoke

package mcptest_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// TestE2E_ResendHTTPH2CRecordsSendRaw (USK-1454): a resend_http sent over
// h2c records, on its send row, the request it put on the wire in the
// live HTTP/2 shape — the unframed HPACK header block followed by the
// DATA payloads — and that recording decodes to the same header fields
// and body the upstream received.
func TestE2E_ResendHTTPH2CRecordsSendRaw(t *testing.T) {
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{})
	up := mcptest.StartH2CCaptureUpstream(t, mcptest.H2Message{
		Headers: []mcptest.H2Field{{Name: ":status", Value: "200"}},
		Data:    [][]byte{[]byte("ok")},
		End:     mcptest.H2StreamEnd{Kind: mcptest.H2EndStream},
	})
	body := []byte("resend h2c body")
	out := h.MustOK(t, "resend_http", map[string]any{
		"method":       "POST",
		"scheme":       "http",
		"authority":    up.Addr(),
		"path":         "/resend/h2c",
		"headers":      []map[string]any{{"name": "x-resend", "value": "1"}},
		"body":         string(body),
		"http_version": "h2c",
	})
	id, _ := out.Decoded["stream_id"].(string)
	if id == "" {
		t.Fatalf("resend_http returned no stream_id: %s", out.Text)
	}
	wire := up.WaitRequest(t, 1)
	got := h.RecordedH2Send(t, id)
	if !reflect.DeepEqual(got.Headers, wire.Headers) {
		t.Errorf("recorded send header block (got) vs upstream received (want):\n got: %v\nwant: %v", got.Headers, wire.Headers)
	}
	if g, w := bytes.Join(got.Data, nil), bytes.Join(wire.Data, nil); !bytes.Equal(g, w) {
		t.Errorf("recorded send body (got) %q vs upstream received (want) %q", g, w)
	}
}
