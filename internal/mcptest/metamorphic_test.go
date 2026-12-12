package mcptest

import (
	"strings"
	"testing"
)

// The USK-1024 relations must hold on equal inputs and fire on every kind
// of injected difference; otherwise the e2e tests could pass vacuously.

func TestCheckRequestTargetLocality(t *testing.T) {
	base := []byte("GET /a HTTP/1.1\r\nHost: h\r\n\r\n")
	tests := []struct {
		name   string
		got    string
		target string
		want   string // substring of the first problem; "" means none
	}{
		{"only the target replaced", "GET /other HTTP/1.1\r\nHost: h\r\n\r\n", "/other", ""},
		{"target not replaced", "GET /a HTTP/1.1\r\nHost: h\r\n\r\n", "/other", "request line"},
		{"method changed too", "POST /other HTTP/1.1\r\nHost: h\r\n\r\n", "/other", "request line"},
		{"version changed too", "GET /other HTTP/1.0\r\nHost: h\r\n\r\n", "/other", "request line"},
		{"header changed", "GET /other HTTP/1.1\r\nHost: x\r\n\r\n", "/other", "after the request line"},
		{"header added", "GET /other HTTP/1.1\r\nHost: h\r\nX: 1\r\n\r\n", "/other", "after the request line"},
		{"no CRLF", "GET /other HTTP/1.1", "/other", "no request line CRLF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertFirstProblem(t, checkRequestTargetLocality(base, []byte(tt.got), tt.target), tt.want)
		})
	}
}

func TestCheckPatchLocality(t *testing.T) {
	orig := []byte("0123456789")
	tests := []struct {
		name   string
		got    string
		offset int
		data   string
		want   string
	}{
		{"patch applied in place", "012XY56789", 3, "XY", ""},
		{"patch at start", "XY23456789", 0, "XY", ""},
		{"patch at end", "01234567XY", 8, "XY", ""},
		{"byte before changed", "0X2XY56789", 3, "XY", "before the patch"},
		{"byte after changed", "012XY5678X", 3, "XY", "after the patch"},
		{"patch not applied", "0123456789", 3, "XY", "patched range"},
		{"patch inserted", "012XY3456789", 3, "XY", "length"},
		{"patch out of range", "0123456789", 9, "XY", "outside"},
		{"negative offset", "0123456789", -1, "XY", "outside"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertFirstProblem(t, checkPatchLocality(orig, []byte(tt.got), tt.offset, []byte(tt.data)), tt.want)
		})
	}
}

func TestCheckWSDataFrame(t *testing.T) {
	want := RecordedMessage{Body: []byte("\x00p\xff"), Metadata: map[string]string{
		"ws_opcode": "2", "ws_fin": "true", "ws_compressed": "false",
	}}
	mut := func(f func(m *RecordedMessage)) RecordedMessage {
		m := RecordedMessage{Body: append([]byte(nil), want.Body...), Metadata: map[string]string{}}
		for k, v := range want.Metadata {
			m.Metadata[k] = v
		}
		f(&m)
		return m
	}
	tests := []struct {
		name string
		got  RecordedMessage
		want string
	}{
		{"equal", mut(func(*RecordedMessage) {}), ""},
		{"raw bytes ignored", mut(func(m *RecordedMessage) { m.RawBytes = []byte("masked") }), ""},
		{"opcode", mut(func(m *RecordedMessage) { m.Metadata["ws_opcode"] = "1" }), "ws_opcode"},
		{"fin", mut(func(m *RecordedMessage) { m.Metadata["ws_fin"] = "false" }), "ws_fin"},
		{"compressed", mut(func(m *RecordedMessage) { m.Metadata["ws_compressed"] = "true" }), "ws_compressed"},
		{"payload", mut(func(m *RecordedMessage) { m.Body[1] = 'q' }), "payload"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertFirstProblem(t, checkWSDataFrame(tt.got, want), tt.want)
		})
	}
}

func TestCheckHTTPRequestL7(t *testing.T) {
	want := RecordedMessage{Method: "GET", URL: "http://h/a", Headers: map[string][]string{"Host": {"h"}}}
	tests := []struct {
		name string
		got  RecordedMessage
		want string
	}{
		{"equal", RecordedMessage{Method: "GET", URL: "http://h/a", Headers: map[string][]string{"Host": {"h"}}}, ""},
		{"method", RecordedMessage{Method: "POST", URL: "http://h/a", Headers: map[string][]string{"Host": {"h"}}}, "method"},
		{"url", RecordedMessage{Method: "GET", URL: "http://h/b", Headers: map[string][]string{"Host": {"h"}}}, "url"},
		{"header value", RecordedMessage{Method: "GET", URL: "http://h/a", Headers: map[string][]string{"Host": {"x"}}}, `header "Host"`},
		{"header added", RecordedMessage{Method: "GET", URL: "http://h/a", Headers: map[string][]string{"Host": {"h"}, "X": {"1"}}}, `header "X"`},
		{"header dropped", RecordedMessage{Method: "GET", URL: "http://h/a"}, `header "Host"`},
		{"body", RecordedMessage{Method: "GET", URL: "http://h/a", Headers: map[string][]string{"Host": {"h"}}, Body: []byte("b")}, "body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertFirstProblem(t, checkHTTPRequestL7(tt.got, want), tt.want)
		})
	}
}

func TestCheckGRPCStart(t *testing.T) {
	want := RecordedMessage{URL: "https://h/pkg.S/M", Headers: map[string][]string{
		"te": {"trailers"}, "x-dup": {"a", "b"},
	}}
	tests := []struct {
		name string
		got  RecordedMessage
		want string
	}{
		{"equal", RecordedMessage{URL: want.URL, Headers: map[string][]string{"te": {"trailers"}, "x-dup": {"a", "b"}}}, ""},
		{"value order ignored", RecordedMessage{URL: want.URL, Headers: map[string][]string{"te": {"trailers"}, "x-dup": {"b", "a"}}}, ""},
		{"name case ignored", RecordedMessage{URL: want.URL, Headers: map[string][]string{"TE": {"trailers"}, "x-dup": {"a", "b"}}}, ""},
		{"method", RecordedMessage{URL: "https://h/pkg.S/N", Headers: want.Headers}, "url"},
		{"value dropped", RecordedMessage{URL: want.URL, Headers: map[string][]string{"te": {"trailers"}, "x-dup": {"a"}}}, `header "x-dup"`},
		{"name injected", RecordedMessage{URL: want.URL, Headers: map[string][]string{"te": {"trailers"}, "x-dup": {"a", "b"}, "user-agent": {"x"}}}, `header "user-agent"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertFirstProblem(t, checkGRPCStart(tt.got, want), tt.want)
		})
	}
}

func TestCheckMetadataKeys(t *testing.T) {
	a := RecordedMessage{Metadata: map[string]string{"grpc_content_type": "application/grpc+raw", "other": "1"}}
	b := RecordedMessage{Metadata: map[string]string{"grpc_content_type": "application/grpc+proto", "other": "2"}}
	assertFirstProblem(t, checkMetadataKeys(a, a, "grpc_content_type"), "")
	assertFirstProblem(t, checkMetadataKeys(a, b, "grpc_content_type"), "grpc_content_type")
	assertFirstProblem(t, checkMetadataKeys(a, RecordedMessage{}, "grpc_content_type"), "grpc_content_type")
}

func assertFirstProblem(t *testing.T, problems []string, want string) {
	t.Helper()
	if want == "" {
		if len(problems) != 0 {
			t.Errorf("problems = %q, want none", problems)
		}
		return
	}
	if len(problems) == 0 || !strings.Contains(problems[0], want) {
		t.Errorf("problems = %q, want the first to mention %q", problems, want)
	}
}
