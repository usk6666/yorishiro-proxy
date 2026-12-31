//go:build e2e && !e2e_smoke

// USK-1539 exhaustive tier: a transparent listener's h2c route (the
// client's first bytes are the HTTP/2 prior-knowledge preface) is relayed
// L7 to the original destination, its streams recorded as HTTP/2, with
// :authority judged as a name the way Host is on the HTTP/1 route.
// Helpers live in transparent_smoke_integration_test.go,
// transparent_integration_test.go, transparent_ratelimit_integration_test.go,
// listener_h2c_integration_test.go and h2c_tunnel_redial_integration_test.go.
package proxybuild_test

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// h2cOriginalDst is the original destination naming up.
func h2cOriginalDst(t *testing.T, up *countingH2CUpstream) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(up.addr)
	if err != nil {
		t.Fatalf("upstream address %q: %v", up.addr, err)
	}
	return ap
}

// dialTransparentH2C opens a prior-knowledge h2c client to the
// transparent listener.
func dialTransparentH2C(t *testing.T, p *transparentProxy) *rawH2Client {
	t.Helper()
	return newRawH2CClient(t, p.dial(t))
}

// transparentH2CGET sends one :scheme http GET on stream id and returns
// what the client observed on it.
func transparentH2CGET(t *testing.T, c *rawH2Client, id uint32, authority string) *rawStreamResult {
	t.Helper()
	sendH2CGET(t, c, id, "http", authority)
	return c.collect(t, 5*time.Second, id)[id]
}

// finalStatus is the last :status the client saw on a stream, or "".
func finalStatus(r *rawStreamResult) string {
	if r == nil || len(r.statuses) == 0 {
		return ""
	}
	return r.statuses[len(r.statuses)-1]
}

// foldedTransparentStreams returns copies of p's Streams with every
// StreamUpdate applied in order.
func foldedTransparentStreams(p *transparentProxy) []*flow.Stream {
	var out []*flow.Stream
	for _, st := range p.store.allStreams() {
		cp := *st
		cp.Tags = map[string]string{}
		for k, v := range st.Tags {
			cp.Tags[k] = v
		}
		for _, upd := range p.store.streamUpdates(st.ID) {
			if upd.Protocol != "" {
				cp.Protocol = upd.Protocol
			}
			if upd.State != "" {
				cp.State = upd.State
			}
			if upd.FailureReason != "" {
				cp.FailureReason = upd.FailureReason
			}
			if upd.BlockedBy != "" {
				cp.BlockedBy = upd.BlockedBy
			}
			for k, v := range upd.AppendTags {
				cp.Tags[k] = v
			}
		}
		out = append(out, &cp)
	}
	return out
}

// waitFoldedStreams polls until count(match) == want, or 5s pass.
func waitFoldedStreams(t *testing.T, p *transparentProxy, what string, want int, match func(*flow.Stream) bool) []*flow.Stream {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got []*flow.Stream
		for _, st := range foldedTransparentStreams(p) {
			if match(st) {
				got = append(got, st)
			}
		}
		if len(got) == want {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d Streams %s, want %d; streams=%s", len(got), what, want, describeStreams(p.store))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// expectNoH2CUpstreamContact waits a moment for stray dials and asserts
// the h2c upstream saw none.
func expectNoH2CUpstreamContact(t *testing.T, up *countingH2CUpstream) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	if n := up.accepts.Load(); n != 0 {
		t.Errorf("upstream accepted %d connections, want 0", n)
	}
}

// TestTransparentH2C_NameAdmitsUnlistedOriginalDst: with an allow list
// that does not name the original destination's IP, an allowed
// :authority bound to it by DNS admits the connection, and every other
// name is refused on the first stream before any upstream contact — with
// the same outcome the HTTP/1 route gives the same name as Host.
func TestTransparentH2C_NameAdmitsUnlistedOriginalDst(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	elsewhere := netip.MustParseAddr("192.0.2.77")
	mutate := func(d *proxybuild.Deps) {
		d.Scope = policyScope([]connector.TargetRule{
			{Hostname: "allowed.example"}, {Hostname: "unbound.example"},
		}, nil)
		d.NameResolver = newFakeNameResolver(map[string][]netip.Addr{
			"allowed.example": {loop},
			"unbound.example": {elsewhere},
			"other.example":   {loop},
		})
	}
	for _, tc := range []struct {
		name, authority string
		wantStatus      string
		wantFailure     string // "" when admitted
	}{
		{"allowed and bound", "allowed.example", "200", ""},
		{"allowed but bound elsewhere", "unbound.example", "403", connector.ReasonNameNotBound},
		{"not in the allow list", "other.example", "403", "target_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := transparentCtx(t)
			up := startCountingH2CUpstream(t, nil)
			p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), mutate)
			c := dialTransparentH2C(t, p)
			r := transparentH2CGET(t, c, 1, tc.authority)
			if got := finalStatus(r); got != tc.wantStatus {
				t.Errorf("stream 1 (:authority %s): status %q rst=%v, want %s", tc.authority, got, r.rst, tc.wantStatus)
			}

			// The HTTP/1 route with the same name as Host.
			h1up := newRawHTTPUpstream(t)
			h1 := startTransparentProxy(t, ctx, h1up.addr(), mutate)
			resp, _, _ := transparentExchange(t, h1.addr, "GET / HTTP/1.1\r\nHost: "+tc.authority+"\r\nConnection: close\r\n\r\n")
			if got := resp.Status[:3]; got != tc.wantStatus {
				t.Fatalf("HTTP/1 route with Host %s: status %s, want %s (the fixture no longer matches the HTTP/1 outcome)", tc.authority, got, tc.wantStatus)
			}

			if tc.wantFailure == "" {
				reqs := up.requests()
				if len(reqs) != 1 || reqs[0].authority != tc.authority || reqs[0].path != "/req-1" {
					t.Errorf("upstream requests %+v, want /req-1 with :authority %s", reqs, tc.authority)
				}
				waitFoldedStreams(t, p, "complete http", 1, func(st *flow.Stream) bool {
					return st.Protocol == "http" && st.Scheme == "http" && st.State == "complete" && st.BlockedBy == ""
				})
				return
			}
			expectNoH2CUpstreamContact(t, up)
			st := blockedStream(t, p)
			h1st := blockedStream(t, h1)
			if st.FailureReason != tc.wantFailure || st.FailureReason != h1st.FailureReason {
				t.Errorf("h2c audit FailureReason %q, HTTP/1 %q, want both %q", st.FailureReason, h1st.FailureReason, tc.wantFailure)
			}
			if st.Protocol != "http" || st.Tags["route"] != "h2c" || st.Tags["name"] != tc.authority {
				t.Errorf("h2c audit Stream protocol %q tags %v, want http, route h2c, name %s", st.Protocol, st.Tags, tc.authority)
			}
		})
	}
}

// TestTransparentH2C_FirstStreamNameDenied: on an IP-allowed original
// destination, a first stream whose :authority is denied is answered 403
// and recorded as a target_scope refusal; the target is never contacted,
// not even by a TCP connect.
func TestTransparentH2C_FirstStreamNameDenied(t *testing.T) {
	ctx := transparentCtx(t)
	up := startCountingH2CUpstream(t, nil)
	scope := policyScope([]connector.TargetRule{{Hostname: "127.0.0.1"}}, []connector.TargetRule{{Hostname: "denied.example"}})
	p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), withScope(scope))
	c := dialTransparentH2C(t, p)

	if r := transparentH2CGET(t, c, 1, "denied.example"); finalStatus(r) != "403" {
		t.Errorf("stream 1: statuses=%v rst=%v, want 403", r.statuses, r.rst)
	}
	expectNoH2CUpstreamContact(t, up)
	st := blockedStream(t, p)
	if st.Protocol != "http" || st.FailureReason != "target_scope" {
		t.Errorf("audit Stream protocol %q FailureReason %q, want http / target_scope", st.Protocol, st.FailureReason)
	}
	if st.Tags["route"] != "h2c" || st.Tags["name"] != "denied.example" || st.Tags[connector.TagOriginalDst] != up.addr {
		t.Errorf("audit Stream tags %v, want route h2c, name denied.example, original_dst %s", st.Tags, up.addr)
	}
}

// TestTransparentH2C_LaterStreamsPinnedToOriginalDst: every stream of one
// connection goes to the original destination over one upstream
// connection whatever its :authority, and each stream's name is checked:
// a denied one is answered 403 and recorded blocked, the others relayed.
func TestTransparentH2C_LaterStreamsPinnedToOriginalDst(t *testing.T) {
	ctx := transparentCtx(t)
	up := startCountingH2CUpstream(t, nil)
	scope := policyScope([]connector.TargetRule{{Hostname: "127.0.0.1"}}, []connector.TargetRule{{Hostname: "denied.example"}})
	p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), withScope(scope))
	c := dialTransparentH2C(t, p)

	for _, s := range []struct {
		id        uint32
		authority string
		want      string
	}{
		{1, "a.example", "200"},
		{3, "denied.example", "403"},
		{5, "b.example", "200"},
	} {
		if r := transparentH2CGET(t, c, s.id, s.authority); finalStatus(r) != s.want {
			t.Errorf("stream %d (:authority %s): statuses=%v rst=%v, want %s", s.id, s.authority, r.statuses, r.rst, s.want)
		}
	}
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
	reqs := up.requests()
	if len(reqs) != 2 || reqs[0].path != "/req-1" || reqs[0].authority != "a.example" ||
		reqs[1].path != "/req-5" || reqs[1].authority != "b.example" {
		t.Errorf("upstream requests %+v, want /req-1 (a.example) and /req-5 (b.example)", reqs)
	}
	complete := waitFoldedStreams(t, p, "complete http", 2, func(st *flow.Stream) bool {
		return st.Protocol == "http" && st.State == "complete" && st.BlockedBy == ""
	})
	for _, st := range complete {
		if st.Scheme != "http" || st.Tags[connector.TagOriginalDst] != up.addr {
			t.Errorf("Stream %s scheme %q tags %v, want http and original_dst %s", st.ID, st.Scheme, st.Tags, up.addr)
		}
		if f := p.store.flowsOf(st.ID); len(f) < 2 {
			t.Errorf("Stream %s has %d flows, want send and receive", st.ID, len(f))
		}
	}
	waitFoldedStreams(t, p, "blocked by target_scope", 1, func(st *flow.Stream) bool {
		return st.BlockedBy == "target_scope" && st.State == "error"
	})
}

// sendH2CGETNoName writes one :scheme http GET HEADERS (END_STREAM) that
// carries neither :authority nor host.
func sendH2CGETNoName(t *testing.T, c *rawH2Client, id uint32) {
	t.Helper()
	c.buf.Reset()
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: fmt.Sprintf("/req-%d", id)},
	} {
		if err := c.enc.WriteField(f); err != nil {
			t.Fatalf("hpack: %v", err)
		}
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: c.buf.Bytes(),
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		t.Fatalf("write HEADERS on stream %d: %v", id, err)
	}
}

// TestTransparentH2C_NameAdmittedLaterStreamsBound: on a connection
// admitted only by a DNS-bound :authority (the original destination's IP
// is not allow-listed), every later stream's names must still be bound to
// the original destination: an allowed name bound elsewhere and a stream
// with no name at all are both refused and recorded blocked, and only the
// first stream reaches the upstream.
func TestTransparentH2C_NameAdmittedLaterStreamsBound(t *testing.T) {
	ctx := transparentCtx(t)
	up := startCountingH2CUpstream(t, nil)
	p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), func(d *proxybuild.Deps) {
		d.Scope = policyScope([]connector.TargetRule{
			{Hostname: "allowed.example"}, {Hostname: "unbound.example"},
		}, nil)
		d.NameResolver = newFakeNameResolver(map[string][]netip.Addr{
			"allowed.example": {netip.MustParseAddr("127.0.0.1")},
			"unbound.example": {netip.MustParseAddr("192.0.2.77")},
		})
	})
	c := dialTransparentH2C(t, p)

	if r := transparentH2CGET(t, c, 1, "allowed.example"); finalStatus(r) != "200" {
		t.Fatalf("stream 1 (:authority allowed.example): statuses=%v rst=%v, want 200", r.statuses, r.rst)
	}
	if r := transparentH2CGET(t, c, 3, "unbound.example"); finalStatus(r) != "403" {
		t.Errorf("stream 3 (:authority unbound.example): statuses=%v rst=%v, want 403", r.statuses, r.rst)
	}
	sendH2CGETNoName(t, c, 5)
	if r := c.collect(t, 5*time.Second, 5)[5]; finalStatus(r) != "403" {
		t.Errorf("stream 5 (no :authority, no host): statuses=%v rst=%v, want 403", r.statuses, r.rst)
	}

	time.Sleep(100 * time.Millisecond)
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
	reqs := up.requests()
	if len(reqs) != 1 || reqs[0].path != "/req-1" || reqs[0].authority != "allowed.example" {
		t.Errorf("upstream requests %+v, want only /req-1 (allowed.example)", reqs)
	}
	waitFoldedStreams(t, p, "complete http", 1, func(st *flow.Stream) bool {
		return st.Protocol == "http" && st.State == "complete" && st.BlockedBy == ""
	})
	waitFoldedStreams(t, p, "blocked by target_scope", 2, func(st *flow.Stream) bool {
		return st.BlockedBy == "target_scope" && st.State == "error"
	})
}

// TestTransparentH2C_HTTPSSchemeRefused: a :scheme https stream is never
// relayed: RST_STREAM(REFUSED_STREAM), no request at the upstream, and
// the Stream is recorded as h2c_scheme_not_relayable.
func TestTransparentH2C_HTTPSSchemeRefused(t *testing.T) {
	ctx := transparentCtx(t)
	up := startCountingH2CUpstream(t, nil)
	p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), nil)
	c := dialTransparentH2C(t, p)

	sendH2CGET(t, c, 1, "https", up.addr)
	if r := c.collect(t, 5*time.Second, 1)[1]; !r.rst || r.rstCode != http2.ErrCodeRefusedStream {
		t.Errorf("stream 1: rst=%v code=%v statuses=%v, want RST_STREAM(REFUSED_STREAM)", r.rst, r.rstCode, r.statuses)
	}
	if r := transparentH2CGET(t, c, 3, up.addr); finalStatus(r) != "200" {
		t.Errorf("stream 3 after the refusal: statuses=%v rst=%v, want 200", r.statuses, r.rst)
	}
	if up.sawPath("/req-1") {
		t.Error("the upstream received the https stream's request")
	}
	waitFoldedStreams(t, p, "error / "+h2cSchemeRefusedReason, 1, func(st *flow.Stream) bool {
		return st.Protocol == "http" && st.State == "error" && st.FailureReason == h2cSchemeRefusedReason
	})
}

// TestTransparentH2C_RateLimited: once over the limit, a transparent h2c
// connection's first stream is answered 429 before any dial and a
// rate_limit audit Stream is recorded for route h2c.
func TestTransparentH2C_RateLimited(t *testing.T) {
	ctx := transparentCtx(t)
	up := startCountingH2CUpstream(t, nil)
	p := startTransparentProxy(t, ctx, h2cOriginalDst(t, up), withRateLimiter(burstOneLimiter(false)))

	if r := transparentH2CGET(t, dialTransparentH2C(t, p), 1, "a.example"); finalStatus(r) != "200" {
		t.Fatalf("first connection: statuses=%v rst=%v, want 200", r.statuses, r.rst)
	}
	if r := transparentH2CGET(t, dialTransparentH2C(t, p), 1, "a.example"); finalStatus(r) != "429" {
		t.Errorf("second connection: statuses=%v rst=%v, want 429", r.statuses, r.rst)
	}
	time.Sleep(100 * time.Millisecond)
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}
	st := rateLimitedStream(t, p)
	if st.Protocol != "http" || st.FailureReason != "rate_limit" || st.Tags["route"] != "h2c" {
		t.Errorf("audit Stream protocol %q FailureReason %q tags %v, want http / rate_limit / route h2c", st.Protocol, st.FailureReason, st.Tags)
	}
}

// TestTransparentH2C_DialFailure: an unreachable original destination
// resets the client without an HTTP response and is recorded as
// transparent_dial_failed with protocol http.
func TestTransparentH2C_DialFailure(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := netip.MustParseAddrPort(ln.Addr().String())
	_ = ln.Close()
	ctx := transparentCtx(t)
	p := startTransparentProxy(t, ctx, dead, nil)
	c := dialTransparentH2C(t, p)

	sendH2CGET(t, c, 1, "http", "a.example")
	if r := c.collect(t, 5*time.Second, 1)[1]; len(r.statuses) != 0 {
		t.Errorf("stream 1 answered %v, want no response", r.statuses)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, c.conn)

	st, _ := waitStream(t, p.store, 0, func(st *flow.Stream) bool { return st.State == "error" })
	if st.FailureReason != "transparent_dial_failed" || st.Protocol != "http" || st.Tags["route"] != "h2c" || st.Tags["target"] != dead.String() {
		t.Errorf("Stream = %+v, want transparent_dial_failed / http / route h2c / target %s", st, dead)
	}
}
