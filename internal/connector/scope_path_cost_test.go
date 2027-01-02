package connector

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"
)

// USK-1131: the readings of one request's path are computed once per
// request on every leg that judges it, so the work of a request stays
// within a small factor whatever the number of names it carries.

// longReadingsPath is a long request path that every reading axis
// changes, so a check that needs the readings pays for all of them.
func longReadingsPath(n int) string {
	return "/" + strings.Repeat(`a%2F.\;b//./`, n/12+1)
}

// allocatedBytes returns the bytes allocated while f runs.
func allocatedBytes(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// hostPathDenyScope denies prefix on host only, so every name leg for
// host reaches the path condition.
func hostPathDenyScope(host, prefix string) *TargetScope {
	s := NewTargetScope()
	s.SetPolicyRules(nil, []TargetRule{{Hostname: host, PathPrefix: prefix}})
	return s
}

func repeatString(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestTransparentCheckH2CNames_PathReadingsNotPerName(t *testing.T) {
	h := NewTransparentHandler(TransparentHandlerConfig{BuildCfg: &BuildConfig{}, Scope: hostPathDenyScope("example.com", "/admin")})
	dst := netip.MustParseAddrPort("192.0.2.1:80")
	path := longReadingsPath(64 << 10)
	req := func(hosts int) transparentH2CRequest {
		return transparentH2CRequest{ok: true, authority: "example.com", path: path, hostValues: repeatString("example.com", hosts)}
	}
	one, many := req(1), req(16)
	var ok1, ok2 bool
	b1 := allocatedBytes(func() { ok1, _ = h.checkH2CNames(dst, one) })
	b2 := allocatedBytes(func() { ok2, _ = h.checkH2CNames(dst, many) })
	if !ok1 || !ok2 {
		t.Fatalf("fixture: checkH2CNames = %v / %v, want admitted for a path no reading denies", ok1, ok2)
	}
	if b2 > 2*b1 {
		t.Errorf("16 host values allocated %d bytes, 1 host value %d: the path readings are recomputed per name", b2, b1)
	}
}

func TestTransparentCheckHTTPNames_PathReadingsNotPerName(t *testing.T) {
	h := NewTransparentHandler(TransparentHandlerConfig{BuildCfg: &BuildConfig{}, Scope: hostPathDenyScope("example.com", "/admin")})
	dst := netip.MustParseAddrPort("192.0.2.1:80")
	path := longReadingsPath(64 << 10)
	head := func(hosts int) transparentRequestHead {
		return transparentRequestHead{hostValues: repeatString("example.com", hosts), absoluteAuthority: "example.com", path: path, complete: true}
	}
	one, many := head(1), head(16)
	var ok1, ok2 bool
	b1 := allocatedBytes(func() { ok1, _ = h.checkHTTPNames(dst, one) })
	b2 := allocatedBytes(func() { ok2, _ = h.checkHTTPNames(dst, many) })
	if !ok1 || !ok2 {
		t.Fatalf("fixture: checkHTTPNames = %v / %v, want admitted for a path no reading denies", ok1, ok2)
	}
	if b2 > 2*b1 {
		t.Errorf("16 Host values allocated %d bytes, 1 Host value %d: the path readings are recomputed per name", b2, b1)
	}
}

// An absolute-form path whose authority a reader may end at a "\" costs
// about as much to prepare as the path it carries: the readings that take
// "\" as "/" are computed from that seed only, not all of them twice.
func TestScopePath_AbsoluteFormBackslashSeed_NotComputedTwice(t *testing.T) {
	p := longReadingsPath(256 << 10)
	abs := "http://example.com\\" + p
	if absoluteFormPath(abs, true) == absoluteFormPath(abs, false) {
		t.Fatal("fixture: the two seeds must differ")
	}
	base := allocatedBytes(func() { NewScopePath(p).compute() })
	got := allocatedBytes(func() { NewScopePath(abs).compute() })
	if got > base*3/2 {
		t.Errorf("absolute-form path allocated %d bytes, the path it carries %d: the readings are computed twice", got, base)
	}
}
