package connector

import (
	"regexp"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/docs/help"
)

// This test checks docs/help/protocol-http.md's "How detection works"
// section against the detector: its first bullet lists exactly the HTTP/1.x
// methods in httpMethodsWithSpace (in that order), and CONNECT, which DetectKind
// classifies on its own, is named outside that list.

const protocolHTTPDoc = "protocol-http.md"

// docMethodToken matches a backticked method with its trailing space, e.g. `GET `.
var docMethodToken = regexp.MustCompile("`([A-Z]+ )`")

// protocolHTTPDetectionSection returns the lines of the "## How detection
// works" section of protocol-http.md.
func protocolHTTPDetectionSection(t *testing.T) []string {
	t.Helper()
	raw, err := help.FS.ReadFile(protocolHTTPDoc)
	if err != nil {
		t.Fatalf("read %s: %v", protocolHTTPDoc, err)
	}
	var section []string
	in := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "## ") {
			if in {
				break
			}
			in = strings.TrimSpace(strings.TrimPrefix(line, "## ")) == "How detection works"
			continue
		}
		if in {
			section = append(section, line)
		}
	}
	if len(section) == 0 {
		t.Fatalf("%s: no \"## How detection works\" section", protocolHTTPDoc)
	}
	return section
}

func TestProtocolHTTPDoc_DetectedMethodsMatchDetector(t *testing.T) {
	section := protocolHTTPDetectionSection(t)

	methodLine := -1
	for i, line := range section {
		if strings.HasPrefix(line, "- `") {
			methodLine = i
			break
		}
	}
	if methodLine < 0 {
		t.Fatalf("%s: detection section has no bullet listing the HTTP/1.x methods", protocolHTTPDoc)
	}

	var documented []string
	for _, m := range docMethodToken.FindAllStringSubmatch(section[methodLine], -1) {
		documented = append(documented, m[1])
	}
	var detected []string
	for _, m := range httpMethodsWithSpace {
		detected = append(detected, string(m))
	}
	if strings.Join(documented, "|") != strings.Join(detected, "|") {
		t.Errorf("%s: method bullet lists %q; the detector matches %q", protocolHTTPDoc, documented, detected)
	}

	connectNamed := false
	for i, line := range section {
		if i != methodLine && strings.Contains(line, "`CONNECT `") {
			connectNamed = true
		}
	}
	if !connectNamed {
		t.Errorf("%s: detection section does not name `CONNECT ` apart from the method bullet (the detector classifies it separately)", protocolHTTPDoc)
	}
	// Guard the detector side of the oracle: CONNECT is a tunnel, not an
	// HTTP/1.x forward method.
	if DetectKind([]byte("CONNECT example.com:443 HTTP/1.1\r\n")) != ProtocolHTTPConnect {
		t.Errorf("DetectKind(CONNECT ...) is not ProtocolHTTPConnect")
	}
}

// docBacktick matches any backticked span.
var docBacktick = regexp.MustCompile("`([^`]+)`")

// TestProtocolHTTPDoc_TunnelRequestLineRule checks the tunnel paragraph of
// the detection section against the tunnel request-line rule: it names
// ` HTTP/`, and the sentence about the request target lists exactly
// requestTargetStarts (in that order).
func TestProtocolHTTPDoc_TunnelRequestLineRule(t *testing.T) {
	section := protocolHTTPDetectionSection(t)
	para := ""
	for _, line := range section {
		if strings.Contains(line, "` HTTP/`") {
			para = line
			break
		}
	}
	if para == "" {
		t.Fatalf("%s: detection section has no paragraph naming ` HTTP/` (the tunnel request-line rule)", protocolHTTPDoc)
	}
	_, after, ok := strings.Cut(para, "request target")
	if !ok {
		t.Fatalf("%s: tunnel paragraph does not say what the request target decides", protocolHTTPDoc)
	}
	sentence, _, _ := strings.Cut(after, ". ")
	var documented []string
	for _, m := range docBacktick.FindAllStringSubmatch(sentence, -1) {
		documented = append(documented, m[1])
	}
	if strings.Join(documented, "|") != strings.Join(requestTargetStarts, "|") {
		t.Errorf("%s: request-target sentence lists %q; the router matches %q", protocolHTTPDoc, documented, requestTargetStarts)
	}
}
