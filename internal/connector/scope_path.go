package connector

import (
	"net/url"
	"strings"
	"sync"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// Path judgement (USK-1131).
//
// A path_prefix rule is judged against every reading of the request path
// an upstream may apply (pathReadings): the rule's prefix is read the
// same way, and reading i of the path is compared with reading i of the
// prefix. The two rule kinds use the readings in opposite directions, so
// each only ever refuses more than the wire-or-decoded check
// (PathPrefixMatches) it is built on:
//
//   - deny matches when the wire-or-decoded check matches or any reading
//     of the path starts with the same reading of the prefix;
//   - allow matches only when the wire-or-decoded check matches and every
//     reading of the path starts with the same reading of the prefix.
//
// An absolute-form path ("http://host/admin", which a resend may write as
// the request-target) seeds its readings with the path it carries — for
// the readings that take "\" as "/", with the authority also ended at a
// "\" (absoluteFormPath); the wire-or-decoded check still sees the whole
// string, so an allow refuses it as before while a deny now catches it.
// Case is never folded.
//
// The path "" means "not known yet" (CheckHost, a CONNECT) and matches no
// path-scoped rule of either kind. A caller that is about to send a
// request with an empty path judges "/" instead (RequestScopePath,
// URLScopePath). Nothing here rewrites the path that is sent or recorded.

// ScopePath is a request path prepared for scope checks: its readings are
// computed at most once, on the first check that needs them, and reused
// by every later check given the same ScopePath. A caller that judges one
// request on several legs (the authority, each Host value, the dial
// target, the absolute-form authority) builds one ScopePath per request
// and passes it to the Check*Prepared methods, so the readings of a long
// path are not recomputed per leg. It is safe for concurrent use and does
// not depend on the rules, so a policy change between checks does not
// invalidate it.
type ScopePath struct {
	raw  string
	once sync.Once
	// simple reports that every reading of raw is raw itself.
	simple   bool
	readings [numPathReadings]string
}

// NewScopePath prepares path (the request path in wire form, without the
// query, as passed to CheckTarget) for scope checks. Nothing is computed
// until a path-scoped rule needs it.
func NewScopePath(path string) *ScopePath {
	return &ScopePath{raw: path}
}

// Path returns the path sp was prepared from.
func (sp *ScopePath) Path() string {
	return sp.raw
}

// noPath is the path of a check that has none.
var noPath = NewScopePath("")

// pathNeedsReadings reports whether some transform may change s. A string
// without "%", "\", ";", "//" or "/." reads the same every way (a path
// without a leading "/" cannot match a prefix in any reading).
func pathNeedsReadings(s string) bool {
	return strings.ContainsAny(s, `%\;`) || strings.Contains(s, "//") || strings.Contains(s, "/.")
}

func (sp *ScopePath) compute() {
	sp.once.Do(sp.computeReadings)
}

func (sp *ScopePath) computeReadings() {
	seed := absoluteFormPath(sp.raw, false)
	seedBS := absoluteFormPath(sp.raw, true)
	if seed == sp.raw && seedBS == sp.raw && !pathNeedsReadings(seed) {
		sp.simple = true
		return
	}
	pathReadings(seed, false, &sp.readings)
	if seedBS != seed {
		// The readings that take "\" as "/" also end an absolute-form
		// authority at a "\" (pathReadingBackslash).
		var bs [numPathReadings]string
		pathReadings(seedBS, false, &bs)
		for i := range bs {
			if pathReadingBackslash(i) {
				sp.readings[i] = bs[i]
			}
		}
	}
}

// reading returns reading i of the path.
func (sp *ScopePath) reading(i int) string {
	if sp.simple {
		return sp.raw
	}
	return sp.readings[i]
}

// denyPathMatches is the path condition of a deny rule.
func denyPathMatches(sp *ScopePath, prefix string) bool {
	if sp.raw == "" {
		return false
	}
	if PathPrefixMatches(sp.raw, prefix) {
		return true
	}
	sp.compute()
	if sp.simple && !pathNeedsReadings(prefix) {
		return false
	}
	var pre [numPathReadings]string
	pathReadings(prefix, true, &pre)
	for i := range pre {
		if strings.HasPrefix(sp.reading(i), pre[i]) {
			return true
		}
	}
	return false
}

// allowPathMatches is the path condition of an allow rule.
func allowPathMatches(sp *ScopePath, prefix string) bool {
	if sp.raw == "" || !PathPrefixMatches(sp.raw, prefix) {
		return false
	}
	sp.compute()
	if sp.simple && !pathNeedsReadings(prefix) {
		return true
	}
	var pre [numPathReadings]string
	pathReadings(prefix, true, &pre)
	for i := range pre {
		if !strings.HasPrefix(sp.reading(i), pre[i]) {
			return false
		}
	}
	return true
}

// prefixCoveredBy reports whether every path the prefix covered matches
// is also matched by the prefix covering, for the agent-allow boundary
// check: covered starts with covering literally and in every reading.
func prefixCoveredBy(covering, covered string) bool {
	if !strings.HasPrefix(covered, covering) {
		return false
	}
	if !pathNeedsReadings(covered) && !pathNeedsReadings(covering) {
		return true
	}
	var a, b [numPathReadings]string
	pathReadings(covering, true, &a)
	pathReadings(covered, true, &b)
	for i := range a {
		if !strings.HasPrefix(b[i], a[i]) {
			return false
		}
	}
	return true
}

// absoluteFormPath returns the path an absolute-form request-target
// (`scheme "://" authority [path]`, RFC 3986 §3) carries, up to its query,
// or "/" when it carries none. Any other path is returned unchanged. With
// backslash, a "\" also ends the authority, as a reader that takes "\"
// as "/" (WHATWG URL) sees it.
func absoluteFormPath(p string, backslash bool) string {
	if p == "" || p[0] == '/' {
		return p
	}
	i := strings.Index(p, "://")
	if i <= 0 || !isURIScheme(p[:i]) {
		return p
	}
	rest := p[i+3:]
	ends := "/?#"
	if backslash {
		ends = `/\?#`
	}
	j := strings.IndexAny(rest, ends)
	if j < 0 || (rest[j] != '/' && rest[j] != '\\') {
		return "/"
	}
	rest = rest[j:]
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		rest = rest[:q]
	}
	return rest
}

// isURIScheme reports whether s is an RFC 3986 §3.1 scheme:
// ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
func isURIScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return s != ""
}

// RequestScopePath returns the path a scope check judges for a request
// about to be sent with method and wire path: an empty path goes out as
// "/", so it is judged as "/" — except for CONNECT, whose empty path
// keeps meaning "no request path" (CheckTarget's ""). Every other path is
// returned unchanged. The request itself is never rewritten.
func RequestScopePath(method, path string) string {
	if path == "" && !strings.EqualFold(method, "CONNECT") {
		return "/"
	}
	return path
}

// URLScopePath is the path CheckURL judges for u: its wire-form path
// (envelope.WirePath), or "/" when that is empty. A nil u has no path.
func URLScopePath(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := envelope.WirePath(u); p != "" {
		return p
	}
	return "/"
}

// MatchTargetDenyRule reports whether a deny rule matches the target — the
// exact predicate CheckTarget applies to its deny layers. It is exported
// so the MCP security tool can name the rule that decided a test_target
// verdict without keeping a copy that drifts from the engine (USK-1129).
func MatchTargetDenyRule(rule TargetRule, scheme, hostname string, port int, path string) bool {
	return matchDenyRule(rule, scheme, hostname, port, NewScopePath(path))
}

// MatchTargetAllowRule is MatchTargetDenyRule for an allow rule.
func MatchTargetAllowRule(rule TargetRule, scheme, hostname string, port int, path string) bool {
	return matchAllowRule(rule, scheme, hostname, port, NewScopePath(path))
}

// matchDenyRule reports whether a deny rule matches: host, port and
// scheme as matchTargetRule, then the path with deny semantics.
func matchDenyRule(rule TargetRule, scheme, hostname string, port int, sp *ScopePath) bool {
	if !matchTargetRule(rule, scheme, hostname, port) {
		return false
	}
	return rule.PathPrefix == "" || denyPathMatches(sp, rule.PathPrefix)
}

// matchAllowRule reports whether an allow rule matches: host, port and
// scheme as matchTargetRule, then the path with allow semantics.
func matchAllowRule(rule TargetRule, scheme, hostname string, port int, sp *ScopePath) bool {
	if !matchTargetRule(rule, scheme, hostname, port) {
		return false
	}
	return rule.PathPrefix == "" || allowPathMatches(sp, rule.PathPrefix)
}
