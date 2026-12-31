package parser

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

// USK-1541: RFC 9112 §2.2 — "a server that is expecting to receive and
// parse a request-line SHOULD ignore at least one empty line (CRLF)
// received prior to the request-line". The parser skips every CR / LF
// byte before the request line (as nginx, haproxy and http_parser do in
// their start state), keeps the skipped bytes in the captured head so the
// wire is forwarded and recorded as received, and records the skip as the
// LeadingEmptyLines anomaly.

func TestParseRequest_LeadingEmptyLines(t *testing.T) {
	const line = "GET /admin HTTP/1.1\r\nHost: a\r\n\r\n"
	tests := []struct {
		name   string
		prefix string
	}{
		{name: "CRLF", prefix: "\r\n"},
		{name: "bare LF", prefix: "\n"},
		{name: "two CRLF", prefix: "\r\n\r\n"},
		{name: "CR CR LF", prefix: "\r\r\n"},
		{name: "LF CRLF", prefix: "\n\r\n"},
		{name: "no prefix", prefix: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := tt.prefix + line
			req, err := ParseRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("ParseRequest: %v", err)
			}
			if req.Method != "GET" || req.RequestURI != "/admin" || req.Proto != "HTTP/1.1" {
				t.Errorf("request line = %q %q %q, want GET /admin HTTP/1.1", req.Method, req.RequestURI, req.Proto)
			}
			if len(req.Headers) != 1 || req.Headers[0].Name != "Host" || req.Headers[0].Value != "a" {
				t.Errorf("headers = %+v, want exactly Host: a", req.Headers)
			}
			if string(req.WireHead) != wire {
				t.Errorf("WireHead = %q, want the bytes read %q", req.WireHead, wire)
			}
			if string(req.RawBytes) != wire {
				t.Errorf("RawBytes = %q, want the bytes read %q", req.RawBytes, wire)
			}
			if req.StartLineOffset != len(tt.prefix) {
				t.Errorf("StartLineOffset = %d, want %d", req.StartLineOffset, len(tt.prefix))
			}
			want := 0
			if tt.prefix != "" {
				want = 1
			}
			if got := countAnomaly(req.Anomalies, AnomalyLeadingEmptyLines); got != want {
				t.Errorf("LeadingEmptyLines anomalies = %d, want %d (all: %+v)", got, want, req.Anomalies)
			}
		})
	}
}

// TestParseRequest_LeadingEmptyLines_SecondRequest checks that the skip
// applies to every request read from the same reader, not only the first.
func TestParseRequest_LeadingEmptyLines_SecondRequest(t *testing.T) {
	br := bufio.NewReader(strings.NewReader(
		"GET /a HTTP/1.1\r\nHost: a\r\n\r\n" + "\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n"))
	first, err := ParseRequest(br)
	if err != nil {
		t.Fatalf("ParseRequest #1: %v", err)
	}
	if first.RequestURI != "/a" || first.StartLineOffset != 0 {
		t.Errorf("#1 = %q offset %d, want /a offset 0", first.RequestURI, first.StartLineOffset)
	}
	second, err := ParseRequest(br)
	if err != nil {
		t.Fatalf("ParseRequest #2: %v", err)
	}
	if second.Method != "GET" || second.RequestURI != "/b" {
		t.Errorf("#2 request line = %q %q, want GET /b", second.Method, second.RequestURI)
	}
	if string(second.WireHead) != "\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n" {
		t.Errorf("#2 WireHead = %q, want the CRLF kept", second.WireHead)
	}
	if countAnomaly(second.Anomalies, AnomalyLeadingEmptyLines) != 1 {
		t.Errorf("#2 anomalies = %+v, want one LeadingEmptyLines", second.Anomalies)
	}
}

// TestParseRequest_LeadingEmptyLines_SharesRequestLineBudget checks that
// the skipped bytes count toward the request-line limit, so a client
// cannot make the parser read an unbounded run of CR / LF bytes, and that
// an over-limit run is the typed ErrRequestLineTooLong — never an empty
// line taken as the request line.
func TestParseRequest_LeadingEmptyLines_SharesRequestLineBudget(t *testing.T) {
	const reqLine = "GET /x HTTP/1.1\r\n"
	tail := "Host: a\r\n\r\n"

	within := strings.Repeat("\r\n", (maxRequestLineSize-len(reqLine))/2) + reqLine
	if len(within) > maxRequestLineSize {
		t.Fatalf("fixture: %d bytes > limit", len(within))
	}
	req, err := ParseRequest(bufio.NewReader(strings.NewReader(within + tail)))
	if err != nil {
		t.Fatalf("within budget: ParseRequest: %v", err)
	}
	if req.Method != "GET" || req.RequestURI != "/x" {
		t.Errorf("within budget: request line = %q %q, want GET /x", req.Method, req.RequestURI)
	}

	over := strings.Repeat("\n", maxRequestLineSize-len(reqLine)+1) + reqLine
	req, err = ParseRequest(bufio.NewReader(strings.NewReader(over + tail)))
	if !errors.Is(err, ErrRequestLineTooLong) {
		t.Errorf("one byte over budget: err = %v, want ErrRequestLineTooLong", err)
	}
	if req != nil {
		t.Errorf("one byte over budget: got request %q %q, want none", req.Method, req.RequestURI)
	}

	onlyCRLF := strings.Repeat("\r\n", maxRequestLineSize)
	req, err = ParseRequest(bufio.NewReader(strings.NewReader(onlyCRLF + reqLine + tail)))
	if !errors.Is(err, ErrRequestLineTooLong) {
		t.Errorf("CR/LF run past the budget: err = %v, want ErrRequestLineTooLong", err)
	}
	if req != nil {
		t.Errorf("CR/LF run past the budget: got request %q %q, want none", req.Method, req.RequestURI)
	}
	var perr *PartialRequestError
	if !errors.As(err, &perr) || len(perr.Raw) == 0 || strings.Trim(string(perr.Raw), "\r\n") != "" {
		t.Errorf("CR/LF run past the budget: PartialRequestError.Raw should hold the CR/LF bytes read, got %v", err)
	}
}

// TestParseRequestLine_LeadingEmptyLines checks the exported request-line
// reader (used by the connector's capacity-rejection path) applies the
// same skip.
func TestParseRequestLine_LeadingEmptyLines(t *testing.T) {
	method, target, proto, err := ParseRequestLine(bufio.NewReader(strings.NewReader("\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n")))
	if err != nil {
		t.Fatalf("ParseRequestLine: %v", err)
	}
	if method != "GET" || target != "/admin" || proto != "HTTP/1.1" {
		t.Errorf("ParseRequestLine = %q %q %q, want GET /admin HTTP/1.1", method, target, proto)
	}
}

// TestParseRequest_LeadingEmptyLinesThenEOF: a connection that sends only
// CR / LF bytes and closes ends in io.EOF (a clean close), not in a
// request with an empty request line.
func TestParseRequest_LeadingEmptyLinesThenEOF(t *testing.T) {
	req, err := ParseRequest(bufio.NewReader(strings.NewReader("\r\n\r\n")))
	if !errors.Is(err, io.EOF) {
		t.Errorf("CR/LF then EOF: err = %v, want io.EOF", err)
	}
	if req != nil {
		t.Errorf("CR/LF then EOF: got request %q %q, want none", req.Method, req.RequestURI)
	}
}
