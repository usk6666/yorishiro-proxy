package connector

import (
	"net/url"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// RequestScopePath returns the path a scope check should judge for a
// request about to be sent with method and wire path.
//
// Scaffolding for USK-1131: not implemented yet.
func RequestScopePath(method, path string) string {
	_ = method
	return path
}

// URLScopePath returns the path a scope check should judge for u.
//
// Scaffolding for USK-1131: not implemented yet.
func URLScopePath(u *url.URL) string {
	return envelope.WirePath(u)
}

// MatchTargetDenyRule reports whether a deny rule matches the target.
//
// Scaffolding for USK-1131: not implemented yet.
func MatchTargetDenyRule(rule TargetRule, scheme, hostname string, port int, path string) bool {
	return matchTargetRule(rule, scheme, hostname, port, path)
}

// MatchTargetAllowRule reports whether an allow rule matches the target.
//
// Scaffolding for USK-1131: not implemented yet.
func MatchTargetAllowRule(rule TargetRule, scheme, hostname string, port int, path string) bool {
	return matchTargetRule(rule, scheme, hostname, port, path)
}
