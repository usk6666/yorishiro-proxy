package mcptest

import "encoding/json"

// transcriptBinder maps live values (uuids, loopback addresses) to stable
// placeholders for one replay run.
type transcriptBinder struct{}

func newTranscriptBinder() *transcriptBinder { return &transcriptBinder{} }

// prebind binds placeholder to live before the run starts.
func (b *transcriptBinder) prebind(placeholder, live string) {}

// normalizeToolResult normalizes a marshalled CallToolResult.
func (b *transcriptBinder) normalizeToolResult(raw json.RawMessage) (json.RawMessage, error) {
	return raw, nil
}

// normalizeString applies the value rules to one string.
func (b *transcriptBinder) normalizeString(s string) string { return s }

// denormalize swaps bound placeholders in s for their live values.
func (b *transcriptBinder) denormalize(s string) (string, error) { return s, nil }

// denormalizeJSON swaps bound placeholders in every string of raw.
func (b *transcriptBinder) denormalizeJSON(raw json.RawMessage) (json.RawMessage, error) {
	return raw, nil
}
