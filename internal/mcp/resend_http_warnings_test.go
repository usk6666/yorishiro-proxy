package mcp

import (
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// TestResendHTTPResponseTruncatedWarnings covers the agent-facing warning
// on a partial response body: an upstream cut (USK-1424) and, since
// USK-1486, a buffered body over max_body_size whose leading bytes are all
// the result holds.
func TestResendHTTPResponseTruncatedWarnings(t *testing.T) {
	resp := func(body []byte, anomalies ...envelope.Anomaly) *envelope.Envelope {
		return &envelope.Envelope{Direction: envelope.Receive, Message: &envelope.HTTPMessage{
			Status: 200, Body: body, Anomalies: anomalies,
		}}
	}
	cases := []struct {
		name string
		env  *envelope.Envelope
		want []string // substrings of the single warning; nil: no warning
	}{
		{name: "nil envelope", env: nil},
		{name: "complete response", env: resp([]byte("whole"))},
		{
			name: "upstream cut",
			env:  resp([]byte("part"), envelope.Anomaly{Type: envelope.AnomalyTruncatedBody, Detail: "closed after 4 of 9 bytes"}),
			want: []string{"response body was truncated", "after 4 bytes", "closed after 4 of 9 bytes"},
		},
		{
			name: "over max_body_size",
			env:  resp([]byte("lead"), envelope.Anomaly{Type: envelope.AnomalyBodyTooLarge, Detail: "max_body_size=4"}),
			want: []string{"exceeded max_body_size (4 bytes)", "leading 4 bytes"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resendHTTPResponseTruncatedWarnings(tc.env)
			if tc.want == nil {
				if len(got) != 0 {
					t.Errorf("warnings = %q, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("warnings = %q, want exactly one", got)
			}
			for _, sub := range tc.want {
				if !strings.Contains(got[0], sub) {
					t.Errorf("warning %q lacks %q", got[0], sub)
				}
			}
		})
	}
}
