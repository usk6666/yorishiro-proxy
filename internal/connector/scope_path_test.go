package connector

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1131: a path_prefix rule is judged against every reading of the
// request path an upstream may apply — percent-decoded once (with "%2F"
// both decoded and kept), "\" read as "/" or not, each segment's ";..."
// stripped or kept, dot-segments removed (RFC 3986 §5.2.4) with "//"
// collapsed before, after or not at all. A deny refuses when any reading
// matches; an allow admits only when every reading does and today's
// wire-or-decoded check does too. The wire path is never rewritten.

// denyScope returns a scope whose policy denies each prefix on any host.
func denyScope(prefixes ...string) *TargetScope {
	s := NewTargetScope()
	var rules []TargetRule
	for _, p := range prefixes {
		rules = append(rules, TargetRule{PathPrefix: p})
	}
	s.SetPolicyRules(nil, rules)
	return s
}

// allowScope returns a scope whose policy allows only the given prefixes.
func allowScope(prefixes ...string) *TargetScope {
	s := NewTargetScope()
	var rules []TargetRule
	for _, p := range prefixes {
		rules = append(rules, TargetRule{PathPrefix: p})
	}
	s.SetPolicyRules(rules, nil)
	return s
}

func checkPath(s *TargetScope, path string) bool {
	allowed, _ := s.CheckTarget("https", "h.example", 443, path)
	return allowed
}

// Test Plan 1: every reading an upstream may apply is caught by a deny.
func TestCheckTarget_PathDeny_EveryReading(t *testing.T) {
	tests := []struct {
		prefix string
		path   string
	}{
		{"/admin", "//admin"},
		{"/admin", "/./admin"},
		{"/admin", "/x/../admin"},
		{"/admin", "/%2e%2e/admin"},
		{"/admin", "/x/..%2Fadmin"},
		{"/admin", `/x\..\admin`},
		{"/admin", "/x/..;/admin"},
		{"/a/admin", "/a//../admin"},
	}
	for _, tt := range tests {
		t.Run(tt.prefix+" "+tt.path, func(t *testing.T) {
			if checkPath(denyScope(tt.prefix), tt.path) {
				t.Errorf("path %q allowed; want blocked by deny %q", tt.path, tt.prefix)
			}
		})
	}
}

// Test Plan 2: "%2F" in the path and in the prefix.
func TestCheckTarget_PathDeny_EncodedSlash(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		path   string
	}{
		{"encoded slash in path still hits plain deny", "/api/admin", "/api%2Fadmin"},
		{"encoded slash in prefix hits plain path", "/api%2Fadmin", "/api/admin"},
		{"encoded prefix hits its own wire bytes", "/a%20b", "/a%20b/x"},
		{"encoded prefix hits decoded path", "/a%20b", "/a b/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if checkPath(denyScope(tt.prefix), tt.path) {
				t.Errorf("path %q allowed; want blocked by deny %q", tt.path, tt.prefix)
			}
		})
	}
}

// Test Plan 3: ordinary paths are not stopped by an unrelated deny.
func TestCheckTarget_PathDeny_UnrelatedPathsPass(t *testing.T) {
	s := denyScope("/admin")
	for _, p := range []string{
		"/files/a%2Fb",
		"//static/app.js",
		"/p;v=1/x",
		"/redirect/http://example.com/admin",
		"/public/./x",
		"/public/admin",
		"/x/..admin",
	} {
		if !checkPath(s, p) {
			t.Errorf("path %q blocked; want allowed (the /admin deny is unrelated)", p)
		}
	}
}

// Test Plan 4: a path-scoped allow does not admit a reading outside it.
func TestCheckTarget_PathAllow_EveryReadingInside(t *testing.T) {
	s := allowScope("/public")
	for _, p := range []string{
		"/public/../admin",
		"/public/..;/admin",
		"/public/..%2Fadmin",
		`/public\..\admin`,
		"/public//../admin",
		"/public/%2e%2e/admin",
	} {
		if checkPath(s, p) {
			t.Errorf("path %q allowed; want refused by the /public allow", p)
		}
	}
	for _, p := range []string{
		"/public/x",
		"/%70ublic/x",
		"/public//x",
		"/public;v=1/x",
		"/public/./x",
		"/public",
	} {
		if !checkPath(s, p) {
			t.Errorf("path %q refused; want admitted by the /public allow", p)
		}
	}
}

// Test Plan 5: percent-encoded spellings of a non-ASCII or "~" allow
// still pass.
func TestCheckTarget_PathAllow_EncodedSpellings(t *testing.T) {
	tests := []struct {
		prefix string
		path   string
	}{
		{"/日", "/%E6%97%A5/x"},
		{"/日", "/日/x"},
		{"/~user", "/%7Euser/x"},
		{"/~user", "/~user/x"},
		{"/a%20b", "/a%20b/x"},
	}
	for _, tt := range tests {
		if !checkPath(allowScope(tt.prefix), tt.path) {
			t.Errorf("allow %q refused %q; want admitted", tt.prefix, tt.path)
		}
	}
}

// Test Plan 8 (connector half) / decision 6: CheckTarget's "" keeps
// meaning "path not known yet"; callers map an empty request path to "/".
func TestRequestScopePath(t *testing.T) {
	tests := []struct {
		method, path, want string
	}{
		{"GET", "", "/"},
		{"POST", "", "/"},
		{"GET", "/x", "/x"},
		{"OPTIONS", "*", "*"},
		{"CONNECT", "", ""},
		{"GET", "http://h", "http://h"},
	}
	for _, tt := range tests {
		if got := RequestScopePath(tt.method, tt.path); got != tt.want {
			t.Errorf("RequestScopePath(%q, %q) = %q, want %q", tt.method, tt.path, got, tt.want)
		}
	}
	s := denyScope("/")
	if !checkPath(s, "") {
		t.Errorf(`CheckTarget(path "") blocked by a "/" deny; "" must keep meaning unknown`)
	}
}

func TestURLScopePath(t *testing.T) {
	tests := []struct {
		wire, want string
	}{
		{"", "/"},
		{"/x", "/x"},
		{"/a%2Fb", "/a%2Fb"},
	}
	for _, tt := range tests {
		u := envelope.URLFromWirePath("https", "h", tt.wire, "")
		if got := URLScopePath(u); got != tt.want {
			t.Errorf("URLScopePath(%q) = %q, want %q", tt.wire, got, tt.want)
		}
	}
	// CheckURL judges an empty URL path as "/".
	s := denyScope("/")
	if allowed, _ := s.CheckURL(envelope.URLFromWirePath("https", "h", "", "")); allowed {
		t.Error(`CheckURL(https://h) allowed; want blocked by a "/" deny`)
	}
}

// Decision 11: an absolute-form path is judged by the path it carries.
func TestCheckTarget_PathDeny_AbsoluteForm(t *testing.T) {
	s := denyScope("/admin")
	for _, p := range []string{
		"http://up.example/admin",
		"https://up.example:8443/admin/x?q=1",
		"HTTP://up.example/x/../admin",
	} {
		if checkPath(s, p) {
			t.Errorf("path %q allowed; want blocked by the /admin deny", p)
		}
	}
	if !checkPath(s, "http://up.example/public") {
		t.Error("absolute-form /public blocked by an unrelated deny")
	}
	root := denyScope("/")
	if checkPath(root, "http://up.example") {
		t.Error(`absolute-form without a path allowed; want blocked by a "/" deny`)
	}
	// An allow still refuses absolute-form, as it did before.
	if checkPath(allowScope("/"), "http://up.example/x") {
		t.Error(`absolute-form admitted by a "/" allow; want refused as before`)
	}
}

// An absolute-form target whose authority a reader may end at a "\\"
// is judged, under the readings that take "\\" as "/", by the path that
// follows it. An allow still refuses absolute-form.
func TestCheckTarget_PathDeny_AbsoluteFormBackslashAuthority(t *testing.T) {
	s := denyScope("/admin")
	for _, p := range []string{
		`http://up.example\admin`,
		`http://up.example:8080\x\..\admin?q=1`,
	} {
		if checkPath(s, p) {
			t.Errorf("path %q allowed; want blocked by the /admin deny", p)
		}
	}
	if !checkPath(s, `http://up.example\public`) {
		t.Error("absolute-form public path blocked by an unrelated deny")
	}
	if checkPath(allowScope("/"), `http://up.example\x`) {
		t.Error(`absolute-form admitted by a "/" allow; want refused as before`)
	}
}

// Test Plan 11 (engine half): the exported single-rule predicates agree
// with CheckTarget's deny and allow semantics.
func TestMatchTargetDenyAllowRule(t *testing.T) {
	rule := TargetRule{PathPrefix: "/public"}
	if MatchTargetAllowRule(rule, "https", "h", 443, "/public/../admin") {
		t.Error("MatchTargetAllowRule(/public/../admin) = true, want false")
	}
	if !MatchTargetAllowRule(rule, "https", "h", 443, "/%70ublic/x") {
		t.Error("MatchTargetAllowRule(/%70ublic/x) = false, want true")
	}
	deny := TargetRule{PathPrefix: "/admin"}
	if !MatchTargetDenyRule(deny, "https", "h", 443, "/x/../admin") {
		t.Error("MatchTargetDenyRule(/x/../admin) = false, want true")
	}
	if MatchTargetDenyRule(deny, "https", "h", 443, "") {
		t.Error(`MatchTargetDenyRule(path "") = true, want false ("" is unknown)`)
	}
}

// Test Plan 12: an agent allow whose readings leave the policy allow is
// outside the boundary.
func TestValidateAgentAllows_PathReadings(t *testing.T) {
	s := NewTargetScope()
	s.SetPolicyRules([]TargetRule{{Hostname: "h.example", PathPrefix: "/api"}}, nil)
	tests := []struct {
		prefix string
		wantOK bool
	}{
		{"/api/../admin", false},
		{"/api/..%2Fadmin", false},
		{"/api/v1", true},
		{"/api", true},
		{"/%61pi/v1", false},
	}
	for _, tt := range tests {
		err := s.ValidateAgentAllows([]TargetRule{{Hostname: "h.example", PathPrefix: tt.prefix}})
		if (err == nil) != tt.wantOK {
			t.Errorf("ValidateAgentAllows(%q) err = %v, want ok=%v", tt.prefix, err, tt.wantOK)
		}
	}
}

// Test Plan 15: malformed or huge inputs neither panic nor blow up.
func TestCheckTarget_PathReadings_MalformedInputs(t *testing.T) {
	deny := denyScope("/admin", "/a;b", "/a%2")
	allow := allowScope("/public", "/x\\", "/..")
	huge := strings.Repeat("/./", 1<<20/3) + "admin"
	for _, p := range []string{
		"%", "%z", "/%", "/%z", "/%2", ";;;", `\\\\`, "/../../..", "..", ".", "/.", "/..",
		"http://", "http:///", "x://h", "://h/admin", huge,
		strings.Repeat("/..", 1<<18), strings.Repeat("a/../", 1<<17),
	} {
		_ = checkPath(deny, p)
		_ = checkPath(allow, p)
	}
	if checkPath(deny, huge) {
		t.Error("1 MiB of /./ then admin allowed; want blocked by /admin deny")
	}
}

// oldPathPrefixMatches is the path_prefix predicate before USK-1131
// (wire form or single-pass percent-decoded form), kept here as the
// invariant oracle so a later edit to the engine cannot move it.
func oldPathPrefixMatches(path, prefix string) bool {
	return strings.HasPrefix(path, prefix) || strings.HasPrefix(envelope.LenientDecodePath(path), prefix)
}

// Test Plan 6: over a generated corpus, everything denied before stays
// denied and nothing refused by an allow before becomes admitted.
func TestCheckTarget_PathReadings_Invariants(t *testing.T) {
	segments := []string{"a", "admin", "public", ".", "..", "", "%2F", "%2e%2e", ";x", `\`, "%5C", "%3B"}
	prefixes := []string{"/admin", "/public", "/a%20b", "/api/", "/a;b", "/"}

	var paths []string
	var gen func(prefix string, depth int)
	gen = func(prefix string, depth int) {
		paths = append(paths, prefix)
		if depth == 4 {
			return
		}
		for _, s := range segments {
			gen(prefix+"/"+s, depth+1)
		}
	}
	gen("", 0)
	paths = append(paths[1:], "/") // drop "", the unknown path

	for _, prefix := range prefixes {
		d := denyScope(prefix)
		a := allowScope(prefix)
		for _, p := range paths {
			old := oldPathPrefixMatches(p, prefix)
			if old && checkPath(d, p) {
				t.Fatalf("deny %q: path %q was denied before and is now allowed", prefix, p)
			}
			if !old && checkPath(a, p) {
				t.Fatalf("allow %q: path %q was refused before and is now admitted", prefix, p)
			}
		}
	}
}

// Test Plan 14: the transparent listener's pre-dial name gate judges an
// absolute-form request-target without a path as "/", the path the
// upstream receives.
func TestTransparentCheckHTTPNames_EmptyPathJudgedAsRoot(t *testing.T) {
	h := NewTransparentHandler(TransparentHandlerConfig{BuildCfg: &BuildConfig{}, Scope: denyScope("/")})
	dst := netip.MustParseAddrPort("127.0.0.1:80")
	for _, wire := range []string{
		"GET http://example.com?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
	} {
		cli, srv := net.Pipe()
		go func() { _, _ = cli.Write([]byte(wire)) }()
		head := readTransparentRequestHead(NewPeekConn(srv), time.Second)
		_ = cli.Close()
		_ = srv.Close()
		if !head.complete {
			t.Fatalf("%q: head not read whole", wire)
		}
		if ok, _ := h.checkHTTPNames(dst, head); ok {
			t.Errorf(`%q: pre-dial name gate admitted it; want refused by the "/" deny`, wire)
		}
	}
}
