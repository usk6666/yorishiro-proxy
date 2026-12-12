package sse

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1458: WHATWG HTML §9.2.6 ignores an id: field whose value contains
// U+0000 NULL. The parser must not set ev.ID from it (an earlier valid id:
// in the same block survives), must flag AnomalySSEIgnoredID, must not
// count it toward AnomalySSEDuplicateID, and must still emit a block whose
// only directive was the ignored id. RawBytes stay byte-identical.
func TestSSEParser_NULIDIgnored(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantID    string
		wantData  string
		wantDupID bool
	}{
		{name: "NUL inside value", input: "id: a\x00b\ndata: x\n\n", wantID: "", wantData: "x"},
		{name: "earlier valid id kept", input: "id: 1\nid: z\x00\ndata: y\n\n", wantID: "1", wantData: "y"},
		{name: "NUL-only directive block still emitted", input: "id: \x00\n\n", wantID: ""},
		{name: "two valid ids plus NUL id counts two", input: "id: 1\nid: \x00\nid: 2\ndata: d\n\n", wantID: "2", wantData: "d", wantDupID: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := NewSSEParser(strings.NewReader(tt.input), 0).Next()
			if err != nil {
				t.Fatalf("Next() error: %v", err)
			}
			if ev.ID != tt.wantID {
				t.Errorf("ID = %q, want %q", ev.ID, tt.wantID)
			}
			if ev.Data != tt.wantData {
				t.Errorf("Data = %q, want %q", ev.Data, tt.wantData)
			}
			if string(ev.RawBytes) != tt.input {
				t.Errorf("RawBytes = %q, want %q", ev.RawBytes, tt.input)
			}
			if !containsAnomaly(ev.Anomalies, envelope.AnomalySSEIgnoredID) {
				t.Errorf("expected AnomalySSEIgnoredID, got %v", anomalyTypes(ev.Anomalies))
			}
			if got := containsAnomaly(ev.Anomalies, envelope.AnomalySSEDuplicateID); got != tt.wantDupID {
				t.Errorf("AnomalySSEDuplicateID present = %v, want %v (%v)", got, tt.wantDupID, anomalyTypes(ev.Anomalies))
			}
			for _, a := range ev.Anomalies {
				if strings.IndexByte(a.Detail, 0) >= 0 {
					t.Errorf("anomaly %s Detail echoes a NUL byte: %q", a.Type, a.Detail)
				}
			}
		})
	}
}

// USK-1458: WHATWG HTML §9.2.6 ignores a retry: field whose value is not
// one or more ASCII digits. Per field, so an earlier valid retry: in the
// same block survives. Ignored values flag AnomalySSEInvalidRetry; valid
// values (including "0" and "007") do not.
func TestSSEParser_RetryValidation(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantRetry   string
		wantAnomaly bool
	}{
		{name: "plus sign", input: "retry: +5\ndata: x\n\n", wantAnomaly: true},
		{name: "plus sign no space", input: "retry:+7\ndata: x\n\n", wantAnomaly: true},
		{name: "negative", input: "retry: -1\ndata: x\n\n", wantAnomaly: true},
		{name: "exponent", input: "retry: 1e3\ndata: x\n\n", wantAnomaly: true},
		{name: "hex", input: "retry: 0x10\ndata: x\n\n", wantAnomaly: true},
		{name: "leading space after the stripped one", input: "retry:  5\ndata: x\n\n", wantAnomaly: true},
		{name: "empty value", input: "retry:\ndata: x\n\n", wantAnomaly: true},
		{name: "no colon", input: "retry\ndata: x\n\n", wantAnomaly: true},
		{name: "earlier valid kept", input: "retry: 5\nretry: -1\ndata: x\n\n", wantRetry: "5", wantAnomaly: true},
		{name: "later valid overrides", input: "retry: x\nretry: 9\ndata: x\n\n", wantRetry: "9", wantAnomaly: true},
		{name: "zero is valid", input: "retry: 0\ndata: x\n\n", wantRetry: "0"},
		{name: "leading zeros valid", input: "retry: 007\ndata: x\n\n", wantRetry: "007"},
		{name: "plain digits", input: "retry: 3000\ndata: x\n\n", wantRetry: "3000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := NewSSEParser(strings.NewReader(tt.input), 0).Next()
			if err != nil {
				t.Fatalf("Next() error: %v", err)
			}
			if ev.Retry != tt.wantRetry {
				t.Errorf("Retry = %q, want %q", ev.Retry, tt.wantRetry)
			}
			if string(ev.RawBytes) != tt.input {
				t.Errorf("RawBytes = %q, want %q", ev.RawBytes, tt.input)
			}
			if got := containsAnomaly(ev.Anomalies, envelope.AnomalySSEInvalidRetry); got != tt.wantAnomaly {
				t.Errorf("AnomalySSEInvalidRetry present = %v, want %v (%v)", got, tt.wantAnomaly, anomalyTypes(ev.Anomalies))
			}
		})
	}
}

// USK-1458: an invalid retry-only block is still a directive block and
// is emitted with the anomaly; the Detail quotes the value, truncated.
func TestSSEParser_InvalidRetryOnlyBlockEmitted(t *testing.T) {
	long := strings.Repeat("z", 200)
	ev, err := NewSSEParser(strings.NewReader("retry: "+long+"\n\n"), 0).Next()
	if err != nil {
		t.Fatalf("Next() error: %v", err)
	}
	if ev.Retry != "" {
		t.Errorf("Retry = %q, want empty", ev.Retry)
	}
	var detail string
	for _, a := range ev.Anomalies {
		if a.Type == envelope.AnomalySSEInvalidRetry {
			detail = a.Detail
		}
	}
	if detail == "" {
		t.Fatalf("expected AnomalySSEInvalidRetry with a Detail, got %v", ev.Anomalies)
	}
	if len(detail) > 128 {
		t.Errorf("Detail length = %d, want <= 128 (value truncated): %q", len(detail), detail)
	}
}

// USK-1458: RetryDuration converts the parser's validated retry string to
// a time.Duration; anything other than ASCII digits, and values that
// would overflow time.Duration, yield 0.
func TestRetryDuration(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"0", 0},
		{"5", 5 * time.Millisecond},
		{"007", 7 * time.Millisecond},
		{"3000", 3 * time.Second},
		{"+5", 0},
		{"-1", 0},
		{" 5", 0},
		{"1e3", 0},
		{"99999999999999999999", 0},
		{"9223372036855", 0}, // * time.Millisecond overflows int64 nanoseconds
		{"9223372036854", 9223372036854 * time.Millisecond},
	}
	for _, tt := range tests {
		if got := RetryDuration(tt.in); got != tt.want {
			t.Errorf("RetryDuration(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// USK-1458: the Channel path records the parser's WHATWG view — a "+5"
// retry and a NUL id are not recorded, and both anomalies are attached.
func TestSSEChannel_WHATWGIgnoredFields(t *testing.T) {
	t.Parallel()
	body := strings.NewReader("retry: +5\nid: a\x00b\ndata: x\n\n")
	stub := newStubChannel("stream-1")
	first := makeFirstResponse("stream-1", 0)

	ch := Wrap(stub, first, body)
	defer ch.Close()

	if _, err := ch.Next(context.Background()); err != nil {
		t.Fatalf("first Next: %v", err)
	}
	env, err := ch.Next(context.Background())
	if err != nil {
		t.Fatalf("event Next: %v", err)
	}
	msg := env.Message.(*envelope.SSEMessage)
	if msg.Retry != 0 {
		t.Errorf("Retry = %v, want 0", msg.Retry)
	}
	if msg.ID != "" {
		t.Errorf("ID = %q, want empty", msg.ID)
	}
	if !containsAnomaly(msg.Anomalies, envelope.AnomalySSEInvalidRetry) || !containsAnomaly(msg.Anomalies, envelope.AnomalySSEIgnoredID) {
		t.Errorf("anomalies = %v, want SSEInvalidRetry and SSEIgnoredID", anomalyTypes(msg.Anomalies))
	}
	if string(env.Raw) != "retry: +5\nid: a\x00b\ndata: x\n\n" {
		t.Errorf("Raw = %q, want wire bytes verbatim", env.Raw)
	}
}

// USK-1458 review F-1/S-1: ignored id: / retry: fields are bounded to one
// anomaly per type per block, mirroring AnomalySSEDuplicateID (one entry
// with a count). The Detail quotes the first offending retry value and
// reports how many fields of that kind were ignored. RawBytes stay
// byte-identical.
func TestSSEParser_IgnoredFieldAnomaliesBounded(t *testing.T) {
	const n = 5000
	var b strings.Builder
	b.WriteString("retry: first\n")
	for i := 0; i < n-1; i++ {
		b.WriteString("retry\nid:\x00\n")
	}
	b.WriteString("id: \x00\ndata: x\n\n")
	input := b.String()

	ev, err := NewSSEParser(strings.NewReader(input), 0).Next()
	if err != nil {
		t.Fatalf("Next() error: %v", err)
	}
	if string(ev.RawBytes) != input {
		t.Errorf("RawBytes differ from wire input (len %d vs %d)", len(ev.RawBytes), len(input))
	}
	counts := map[envelope.AnomalyType]int{}
	details := map[envelope.AnomalyType]string{}
	for _, a := range ev.Anomalies {
		counts[a.Type]++
		details[a.Type] = a.Detail
	}
	if counts[envelope.AnomalySSEInvalidRetry] != 1 {
		t.Errorf("AnomalySSEInvalidRetry count = %d, want 1", counts[envelope.AnomalySSEInvalidRetry])
	}
	if counts[envelope.AnomalySSEIgnoredID] != 1 {
		t.Errorf("AnomalySSEIgnoredID count = %d, want 1", counts[envelope.AnomalySSEIgnoredID])
	}
	if d := details[envelope.AnomalySSEInvalidRetry]; !strings.Contains(d, `"first"`) || !strings.Contains(d, "5000") {
		t.Errorf("AnomalySSEInvalidRetry Detail = %q, want first value and count 5000", d)
	}
	if d := details[envelope.AnomalySSEIgnoredID]; !strings.Contains(d, "5000") {
		t.Errorf("AnomalySSEIgnoredID Detail = %q, want count 5000", d)
	}
}
