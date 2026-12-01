package mcptest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Transcript normalization (USK-1026). A replay produces values that
// change on every run — stream / connection / intercept ids, ephemeral
// ports, timestamps and timings. The normalizer turns them into stable
// tokens so two runs of the same session produce byte-identical JSON:
//
//   - Value rules, applied to every string (including decoded raw bytes):
//     a uuid becomes <uuid:N> and a loopback address with a port becomes
//     <addr:N>, N counting distinct values by first appearance; an
//     RFC 3339 timestamp becomes <timestamp>.
//   - Key rules: the value of a key in transcriptVolatileKeys becomes a
//     sentinel naming its JSON kind ("<number>", "<string>", ...). The
//     list is explicit — no suffix matching — so config fields such as
//     timeout_ms or request_timeout_ms keep their values.
//   - raw_request / raw_response / raw_bytes holding base64 of valid
//     UTF-8 become {"base64_text": <normalized text>}.
//   - A text content block whose text is a JSON object or array is
//     stored parsed, under text_json instead of text.
//
// Objects are walked in sorted key order (the order they are written
// in), so placeholder numbering follows the file. The bindings live in a
// transcriptBinder for one run, which also swaps placeholders in later
// requests back to the live values they stand for.

// transcriptVolatileKeys are the keys whose values are replaced by a kind
// sentinel. Only fields the tools of the representative sessions emit are
// listed; send_ms / wait_ms / receive_ms are omitted from query(flow)
// unless timing was recorded, so they appear only on some runs.
var transcriptVolatileKeys = map[string]bool{
	"timestamp":            true,
	"held_at":              true,
	"duration_ms":          true,
	"send_ms":              true,
	"wait_ms":              true,
	"receive_ms":           true,
	"forwarded_at_unix_ms": true,
	"timing_ms":            true,
}

// transcriptRawKeys hold base64 wire bytes.
var transcriptRawKeys = map[string]bool{
	"raw_request":  true,
	"raw_response": true,
	"raw_bytes":    true,
}

// transcriptValueRE matches, in one pass so numbering follows the text
// order: a uuid, a loopback address with a port, or an RFC 3339
// timestamp.
var transcriptValueRE = regexp.MustCompile(
	`(?P<uuid>\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)` +
		`|(?P<addr>(?:\b127\.0\.0\.1|\[::1\]|\blocalhost):\d{1,5}\b)` +
		`|(?P<ts>\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))`)

// transcriptPlaceholderRE matches the placeholders a request may carry.
var transcriptPlaceholderRE = regexp.MustCompile(`<(?:uuid|addr):\d+>|<upstream>`)

// transcriptBinder maps live values (uuids, loopback addresses) to stable
// placeholders for one replay run.
type transcriptBinder struct {
	toPlaceholder map[string]string
	toLive        map[string]string
	counts        map[string]int
}

func newTranscriptBinder() *transcriptBinder {
	return &transcriptBinder{
		toPlaceholder: map[string]string{},
		toLive:        map[string]string{},
		counts:        map[string]int{},
	}
}

// prebind binds placeholder to live before the run starts.
func (b *transcriptBinder) prebind(placeholder, live string) {
	b.toPlaceholder[live] = placeholder
	b.toLive[placeholder] = live
}

// bind returns the placeholder of live, numbering a new one of kind.
func (b *transcriptBinder) bind(kind, live string) string {
	if p, ok := b.toPlaceholder[live]; ok {
		return p
	}
	b.counts[kind]++
	p := "<" + kind + ":" + strconv.Itoa(b.counts[kind]) + ">"
	b.prebind(p, live)
	return p
}

// normalizeString applies the value rules to one string.
func (b *transcriptBinder) normalizeString(s string) string {
	names := transcriptValueRE.SubexpNames()
	return transcriptValueRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := transcriptValueRE.FindStringSubmatch(m)
		for i := 1; i < len(sub); i++ {
			if sub[i] == "" {
				continue
			}
			switch names[i] {
			case "uuid":
				return b.bind("uuid", m)
			case "addr":
				return b.bind("addr", m)
			case "ts":
				return "<timestamp>"
			}
		}
		return m
	})
}

// normalizeToolResult normalizes a marshalled CallToolResult.
func (b *transcriptBinder) normalizeToolResult(raw json.RawMessage) (json.RawMessage, error) {
	v, err := decodeTranscriptJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("decode tool result: %w", err)
	}
	if m, ok := v.(map[string]any); ok {
		parseTranscriptTextContent(m)
	}
	return encodeTranscriptJSON(b.normalizeValue(v))
}

// parseTranscriptTextContent moves JSON text content of a CallToolResult
// from text to text_json.
func parseTranscriptTextContent(result map[string]any) {
	content, _ := result["content"].([]any)
	for _, c := range content {
		block, ok := c.(map[string]any)
		if !ok || block["type"] != "text" {
			continue
		}
		text, ok := block["text"].(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(text)
		if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
			continue
		}
		parsed, err := decodeTranscriptJSON([]byte(text))
		if err != nil {
			continue
		}
		delete(block, "text")
		block["text_json"] = parsed
	}
}

// normalizeValue walks v in sorted key order, applying the key and value
// rules.
func (b *transcriptBinder) normalizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for _, k := range sortedTranscriptKeys(x) {
			val := x[k]
			switch {
			case transcriptVolatileKeys[k]:
				out[k] = transcriptKindSentinel(val)
			case transcriptRawKeys[k]:
				out[k] = b.normalizeRaw(val, x[k+"_encoding"])
			default:
				out[k] = b.normalizeValue(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = b.normalizeValue(e)
		}
		return out
	case string:
		return b.normalizeString(x)
	default:
		return v
	}
}

// normalizeRaw decodes a base64 raw field; valid UTF-8 is normalized
// and stored as {"base64_text": ...}, other bytes are left as base64.
// A field whose sibling <key>_encoding says "text" (the intercept queue
// sends UTF-8 raw bytes as text), or that is not base64 at all, is
// normalized as a plain string.
func (b *transcriptBinder) normalizeRaw(v, encoding any) any {
	s, ok := v.(string)
	if !ok || encoding == "text" {
		return b.normalizeValue(v)
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return b.normalizeString(s)
	}
	if !utf8.Valid(dec) {
		return s
	}
	return map[string]any{"base64_text": b.normalizeString(string(dec))}
}

// transcriptKindSentinel replaces a volatile value with its JSON kind;
// null stays null so presence is still compared.
func transcriptKindSentinel(v any) any {
	switch v.(type) {
	case nil:
		return nil
	case json.Number:
		return "<number>"
	case string:
		return "<string>"
	case bool:
		return "<bool>"
	case []any:
		return "<array>"
	case map[string]any:
		return "<object>"
	}
	return "<unknown>"
}

// denormalize swaps bound placeholders in s for their live values. An
// unbound placeholder is an error.
func (b *transcriptBinder) denormalize(s string) (string, error) {
	var unbound []string
	out := transcriptPlaceholderRE.ReplaceAllStringFunc(s, func(p string) string {
		live, ok := b.toLive[p]
		if !ok {
			unbound = append(unbound, p)
			return p
		}
		return live
	})
	if len(unbound) > 0 {
		return "", fmt.Errorf("unbound placeholder(s) %s", strings.Join(unbound, ", "))
	}
	return out, nil
}

// denormalizeJSON swaps bound placeholders in every string of raw.
func (b *transcriptBinder) denormalizeJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	v, err := decodeTranscriptJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("decode arguments: %w", err)
	}
	v, err = b.denormalizeValue(v)
	if err != nil {
		return nil, err
	}
	return encodeTranscriptJSON(v)
}

func (b *transcriptBinder) denormalizeValue(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			d, err := b.denormalizeValue(e)
			if err != nil {
				return nil, err
			}
			x[k] = d
		}
	case []any:
		for i, e := range x {
			d, err := b.denormalizeValue(e)
			if err != nil {
				return nil, err
			}
			x[i] = d
		}
	case string:
		return b.denormalize(x)
	}
	return v, nil
}

// decodeTranscriptJSON decodes one JSON value keeping numbers as
// json.Number, so integers and floats round-trip byte-for-byte.
func decodeTranscriptJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

// encodeTranscriptJSON encodes v compactly with sorted keys and without
// HTML escaping, so placeholders stay readable.
func encodeTranscriptJSON(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func sortedTranscriptKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
