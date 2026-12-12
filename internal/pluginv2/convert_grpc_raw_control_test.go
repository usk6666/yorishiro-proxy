package pluginv2

import (
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// TestGRPCStart_RawControlHeadersAcrossRebuild pins USK-1452: the
// wire-verbatim RawTimeout / RawAcceptEncoding overlay is carried across a
// plugin rebuild while the parsed field it mirrors is unchanged, and
// cleared once the plugin edits that field, so the recording never shows a
// stale wire value for an edited variant. Neither is a dict key (hook
// surface, RFC-001 §9.3).
func TestGRPCStart_RawControlHeadersAcrossRebuild(t *testing.T) {
	cases := []struct {
		name        string
		src         string
		wantTimeout string
		wantAccept  string
	}{
		{
			name: "metadata_edit_keeps_both",
			src: `
def hook(msg):
    msg["metadata"].append("x-added", "1")
`,
			wantTimeout: "soon",
			wantAccept:  "gzip, identity",
		},
		{
			name: "same_parsed_timeout_keeps_raw",
			src: `
def hook(msg):
    msg["timeout"] = 0
    msg["metadata"].append("x-added", "1")
`,
			wantTimeout: "soon",
			wantAccept:  "gzip, identity",
		},
		{
			name: "timeout_edit_clears_raw_timeout",
			src: `
def hook(msg):
    msg["timeout"] = 2000000000
`,
			wantTimeout: "",
			wantAccept:  "gzip, identity",
		},
		{
			name: "accept_encoding_edit_clears_raw_accept_encoding",
			src: `
def hook(msg):
    msg["accept_encoding"] = ["identity"]
`,
			wantTimeout: "soon",
			wantAccept:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &envelope.GRPCStartMessage{
				Service:           "greeter.Greeter",
				Method:            "SayHello",
				ContentType:       "application/grpc",
				RawTimeout:        "soon",
				AcceptEncoding:    []string{"gzip", "identity"},
				RawAcceptEncoding: "gzip, identity",
			}
			d, err := runHook(t, &envelope.Envelope{Message: m}, tc.src)
			if err != nil {
				t.Fatalf("hook: %v", err)
			}
			if d.classify() != MutationMessageOnly {
				t.Fatalf("classify = %s, want message_only (the rebuild path must run)", d.classify())
			}
			got, _, _, err := dictToMessage(d)
			if err != nil {
				t.Fatalf("dictToMessage: %v", err)
			}
			gm, ok := got.(*envelope.GRPCStartMessage)
			if !ok {
				t.Fatalf("rebuilt message type = %T, want *envelope.GRPCStartMessage", got)
			}
			if gm.RawTimeout != tc.wantTimeout {
				t.Errorf("RawTimeout = %q, want %q", gm.RawTimeout, tc.wantTimeout)
			}
			if gm.RawAcceptEncoding != tc.wantAccept {
				t.Errorf("RawAcceptEncoding = %q, want %q", gm.RawAcceptEncoding, tc.wantAccept)
			}
		})
	}
}

// TestGRPCStart_RawControlHeaderPresenceAcrossRebuild: a header observed
// with an empty value (RawTimeout == "" but present) keeps its presence
// across a rebuild that leaves the parsed field alone, and loses it once
// the plugin edits that field — the same rule as the Raw* strings.
func TestGRPCStart_RawControlHeaderPresenceAcrossRebuild(t *testing.T) {
	cases := []struct {
		name               string
		src                string
		wantTimeoutPresent bool
		wantAcceptPresent  bool
	}{
		{
			name: "metadata_edit_keeps_presence",
			src: `
def hook(msg):
    msg["metadata"].append("x-added", "1")
`,
			wantTimeoutPresent: true,
			wantAcceptPresent:  true,
		},
		{
			name: "timeout_edit_clears_timeout_presence",
			src: `
def hook(msg):
    msg["timeout"] = 2000000000
`,
			wantAcceptPresent: true,
		},
		{
			name: "accept_encoding_edit_clears_accept_presence",
			src: `
def hook(msg):
    msg["accept_encoding"] = ["identity"]
`,
			wantTimeoutPresent: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &envelope.GRPCStartMessage{
				Service:                  "greeter.Greeter",
				Method:                   "SayHello",
				ContentType:              "application/grpc",
				RawTimeoutPresent:        true,
				RawAcceptEncodingPresent: true,
			}
			d, err := runHook(t, &envelope.Envelope{Message: m}, tc.src)
			if err != nil {
				t.Fatalf("hook: %v", err)
			}
			got, _, _, err := dictToMessage(d)
			if err != nil {
				t.Fatalf("dictToMessage: %v", err)
			}
			gm, ok := got.(*envelope.GRPCStartMessage)
			if !ok {
				t.Fatalf("rebuilt message type = %T, want *envelope.GRPCStartMessage", got)
			}
			if gm.RawTimeoutPresent != tc.wantTimeoutPresent {
				t.Errorf("RawTimeoutPresent = %v, want %v", gm.RawTimeoutPresent, tc.wantTimeoutPresent)
			}
			if gm.RawAcceptEncodingPresent != tc.wantAcceptPresent {
				t.Errorf("RawAcceptEncodingPresent = %v, want %v", gm.RawAcceptEncodingPresent, tc.wantAcceptPresent)
			}
		})
	}
}

// TestGRPCStart_RawControlHeadersAreNotPluginKeys keeps the overlay off
// the documented hook surface.
func TestGRPCStart_RawControlHeadersAreNotPluginKeys(t *testing.T) {
	m := &envelope.GRPCStartMessage{RawTimeout: "1S", RawAcceptEncoding: "gzip"}
	d, err := convertMessageToDict(&envelope.Envelope{Message: m}, defaultMaxPluginBodySize)
	if err != nil {
		t.Fatalf("convertMessageToDict: %v", err)
	}
	present := map[string]bool{}
	for _, k := range d.sortedKeysForTest() {
		present[k] = true
	}
	for _, k := range []string{"raw_timeout", "raw_accept_encoding"} {
		if present[k] {
			t.Errorf("dict key %q is present; the overlay must stay off the plugin hook surface", k)
		}
	}
}
