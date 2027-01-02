package parser

import (
	"bufio"
	"strings"
	"testing"
)

// USK-1544: RFC 9112 §3 — "recipients MAY instead parse on whitespace-
// delimited word boundaries and, aside from the CRLF terminator, treat any
// form of whitespace as the SP separator while ignoring preceding or
// trailing whitespace; such whitespace includes one or more of the
// following octets: SP, HTAB, VT (%x0B), FF (%x0C), or bare CR". Lenient
// servers (e.g. ones that split the line on whitespace runs) act on the
// line read that way, so the parser reads it the same way, records the
// RequestLineWhitespace anomaly, and keeps the wire bytes untouched.

func TestParseRequest_RequestLineWhitespace(t *testing.T) {
	const headers = "Host: a\r\n\r\n"
	tests := []struct {
		name        string
		line        string
		wantMethod  string
		wantURI     string
		wantProto   string
		wantAnomaly bool
		wantLeading int // StartLineOffset (CR / LF only)
	}{
		{name: "single SP", line: "GET /admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1"},
		{name: "HTAB after method", line: "GET\t/admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "HTAB both separators", line: "GET\t/admin\tHTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "VT separator", line: "GET\v/admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "FF separator", line: "GET\f/admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "bare CR separator", line: "GET\r/admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "doubled SP", line: "GET  /admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "mixed run", line: "GET \t\v/admin \f HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "leading SP", line: " GET /admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "leading HTAB", line: "\tGET /admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "HTAB HTTP/0.9 style", line: "GET\t/admin\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true},
		{name: "CRLF prefix and leading HTAB", line: "\r\n\tGET /admin HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1", wantAnomaly: true, wantLeading: 2},
		{name: "trailing HTAB after version", line: "GET /admin HTTP/1.1\t\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1\t", wantAnomaly: true},
		{name: "trailing SP after version", line: "GET /admin HTTP/1.0 \r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.0 ", wantAnomaly: true},
		{name: "trailing SP after target", line: "GET /admin \r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "", wantAnomaly: true},
		{name: "extra word after version", line: "GET /admin HTTP/1.1 x\r\n", wantMethod: "GET", wantURI: "/admin", wantProto: "HTTP/1.1 x", wantAnomaly: true},
		{name: "U+00A0 in target is not a separator", line: "GET /a\xc2\xa0b HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/a\xc2\xa0b", wantProto: "HTTP/1.1"},
		{name: "U+0085 in target is not a separator", line: "GET /a\xc2\x85b HTTP/1.1\r\n", wantMethod: "GET", wantURI: "/a\xc2\x85b", wantProto: "HTTP/1.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := tt.line + headers
			req, err := ParseRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			if req.Method != tt.wantMethod || req.RequestURI != tt.wantURI || req.Proto != tt.wantProto {
				t.Errorf("request line = %q %q %q, want %q %q %q",
					req.Method, req.RequestURI, req.Proto, tt.wantMethod, tt.wantURI, tt.wantProto)
			}
			if len(req.Headers) != 1 || req.Headers[0].Name != "Host" {
				t.Errorf("headers = %+v, want exactly Host", req.Headers)
			}
			if string(req.WireHead) != wire {
				t.Errorf("WireHead = %q, want the bytes read %q", req.WireHead, wire)
			}
			if string(req.RawBytes) != wire {
				t.Errorf("RawBytes = %q, want the bytes read %q", req.RawBytes, wire)
			}
			if req.StartLineOffset != tt.wantLeading {
				t.Errorf("StartLineOffset = %d, want %d", req.StartLineOffset, tt.wantLeading)
			}
			want := 0
			if tt.wantAnomaly {
				want = 1
			}
			if got := countAnomaly(req.Anomalies, AnomalyRequestLineWhitespace); got != want {
				t.Errorf("RequestLineWhitespace anomalies = %d, want %d (all: %+v)", got, want, req.Anomalies)
			}
			if tt.wantLeading > 0 && countAnomaly(req.Anomalies, AnomalyLeadingEmptyLines) != 1 {
				t.Errorf("anomalies = %+v, want LeadingEmptyLines too", req.Anomalies)
			}
		})
	}
}

// TestParseRequest_RequestLineWhitespace_Detail checks that the anomaly
// detail names what was seen.
func TestParseRequest_RequestLineWhitespace_Detail(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"GET\t/ HTTP/1.1\r\n", []string{"HTAB separator"}},
		{" GET / HTTP/1.1\r\n", []string{"leading whitespace"}},
		{"GET  / HTTP/1.1\r\n", []string{"repeated separator"}},
		{"GET\v/ HTTP/1.1\r\n", []string{"VT separator"}},
		{"GET\f/ HTTP/1.1\r\n", []string{"FF separator"}},
		{"GET\r/ HTTP/1.1\r\n", []string{"bare CR separator"}},
		{"\tGET\t\t/ HTTP/1.1\r\n", []string{"leading whitespace", "HTAB separator", "repeated separator"}},
		{"GET / HTTP/1.1\t\r\n", []string{"trailing whitespace"}},
		{"GET / HTTP/1.1 x\r\n", []string{"extra words after version"}},
	}
	for _, tt := range tests {
		req, err := ParseRequest(bufio.NewReader(strings.NewReader(tt.line + "Host: a\r\n\r\n")))
		if err != nil {
			t.Fatalf("ParseRequest(%q): %v", tt.line, err)
		}
		var detail string
		for _, a := range req.Anomalies {
			if a.Type == AnomalyRequestLineWhitespace {
				detail = a.Detail
			}
		}
		for _, w := range tt.want {
			if !strings.Contains(detail, w) {
				t.Errorf("%q: detail = %q, want it to mention %q", tt.line, detail, w)
			}
		}
	}
}

// TestParseRequestLine_Whitespace checks that the request-line-only reader
// (the capacity-rejection path) shares the split.
func TestParseRequestLine_Whitespace(t *testing.T) {
	method, target, proto, err := ParseRequestLine(bufio.NewReader(strings.NewReader("\tCONNECT\th:443\tHTTP/1.1\r\n")))
	if err != nil {
		t.Fatalf("ParseRequestLine: %v", err)
	}
	if method != "CONNECT" || target != "h:443" || proto != "HTTP/1.1" {
		t.Errorf("ParseRequestLine = (%q, %q, %q), want (CONNECT, h:443, HTTP/1.1)", method, target, proto)
	}
}
