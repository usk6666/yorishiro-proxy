//go:build e2e && !e2e_smoke

// USK-1536 exhaustive tier: the listener's direct h2c (prior knowledge)
// path. A client sends the HTTP/2 preface straight to the proxy listener;
// the first stream's :authority (else host) pins the upstream, every
// stream of the connection is relayed to it over cleartext h2c, and each
// is recorded as its own Stream with protocol and scheme "http".
package proxybuild_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	gohttp "net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

const h2cSchemeRefusedReason = "h2c_scheme_not_relayable"

// listenerH2CProxy is a BuildLiveStack listener recording into store.
type listenerH2CProxy struct {
	addr      string
	store     *flowStoreCapture
	scope     *connector.TargetScope
	liveConns *connector.LiveConns
}

func startListenerH2CProxy(t *testing.T, engine *pluginv2.Engine) *listenerH2CProxy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p := &listenerH2CProxy{
		store:     &flowStoreCapture{},
		scope:     connector.NewTargetScope(),
		liveConns: connector.NewLiveConns(testutil.DiscardLogger()),
	}
	stack, err := proxybuild.BuildLiveStack(ctx, proxybuild.Deps{
		Logger:         testutil.DiscardLogger(),
		ListenerName:   proxybuild.DefaultListenerName,
		ListenAddr:     "127.0.0.1:0",
		FlowStore:      p.store,
		BuildConfig:    rawWinsBuildConfig(t),
		Scope:          p.scope,
		LiveConns:      p.liveConns,
		PluginV2Engine: engine,
	})
	if err != nil {
		t.Fatalf("BuildLiveStack: %v", err)
	}
	go func() { _ = stack.Listener.Start(ctx) }()
	select {
	case <-stack.Listener.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready in 5s")
	}
	p.addr = stack.Listener.Addr()
	return p
}

// dialListenerH2C opens a prior-knowledge h2c client straight to the
// proxy listener (curl --http2-prior-knowledge).
func dialListenerH2C(t *testing.T, proxyAddr string) *rawH2Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	return newRawH2CClient(t, conn)
}

// h2cRequestSeen is one request the counting upstream served.
type h2cRequestSeen struct {
	authority string
	path      string
	header    gohttp.Header
}

// countingH2CUpstream is a cleartext h2c (prior knowledge) upstream that
// counts accepted connections and records every request.
type countingH2CUpstream struct {
	addr    string
	accepts atomic.Int64
	mu      sync.Mutex
	seen    []h2cRequestSeen
	// gate, when non-nil, holds every response until it is closed.
	gate chan struct{}
}

func startCountingH2CUpstream(t *testing.T, gate chan struct{}) *countingH2CUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	u := &countingH2CUpstream{addr: ln.Addr().String(), gate: gate}
	h2s := &http2.Server{}
	handler := gohttp.HandlerFunc(func(w gohttp.ResponseWriter, r *gohttp.Request) {
		u.mu.Lock()
		u.seen = append(u.seen, h2cRequestSeen{authority: r.Host, path: r.URL.Path, header: r.Header.Clone()})
		u.mu.Unlock()
		if u.gate != nil {
			select {
			case <-u.gate:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("X-Upstream", "h2c")
		_, _ = fmt.Fprintf(w, "upstream:%s", r.URL.Path)
	})
	var wg sync.WaitGroup
	var connsMu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.accepts.Add(1)
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				h2s.ServeConn(c, &http2.ServeConnOpts{Handler: handler})
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})
	return u
}

func (u *countingH2CUpstream) requests() []h2cRequestSeen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]h2cRequestSeen(nil), u.seen...)
}

func (u *countingH2CUpstream) sawPath(path string) bool {
	for _, r := range u.requests() {
		if r.path == path {
			return true
		}
	}
	return false
}

// waitH2CStreams polls until want (State/FailureReason → count) matches
// the recorded Streams, or 5s pass.
func waitH2CStreams(t *testing.T, store *flowStoreCapture, want map[string]int) []*flow.Stream {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		streams := h2cFoldedStreams(store)
		got := streamOutcomes(streams)
		if fmt.Sprint(got) == fmt.Sprint(want) {
			return streams
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded stream outcomes = %v, want %v", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// h2cFoldedStreams returns copies of the recorded Streams with every
// StreamUpdate applied in order (flowStoreCapture keeps updates apart).
func h2cFoldedStreams(store *flowStoreCapture) []*flow.Stream {
	var out []*flow.Stream
	for _, st := range store.Streams() {
		cp := *st
		for _, upd := range store.StreamUpdates(st.ID) {
			if upd.Protocol != "" {
				cp.Protocol = upd.Protocol
			}
			if upd.Scheme != "" {
				cp.Scheme = upd.Scheme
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
		}
		out = append(out, &cp)
	}
	return out
}

// h2cFlowsOf returns the Flows recorded for stream id, by direction.
func h2cFlowsOf(store *flowStoreCapture, id string) map[string]int {
	out := map[string]int{}
	for _, f := range store.Flows() {
		if f.StreamID == id {
			out[f.Direction]++
		}
	}
	return out
}

// sendH2CGET writes one GET HEADERS (END_STREAM) with the given scheme.
func sendH2CGET(t *testing.T, c *rawH2Client, id uint32, scheme, authority string) {
	t.Helper()
	prev := c.scheme
	c.scheme = scheme
	c.sendGETs(t, authority, id)
	c.scheme = prev
}

// TestListenerH2C_ConcurrentStreamsShareOneUpstreamConn: four streams
// opened at once on one client connection are all relayed over one
// upstream connection and recorded as four complete Streams, each with
// its own send and receive Flow.
func TestListenerH2C_ConcurrentStreamsShareOneUpstreamConn(t *testing.T) {
	gate := make(chan struct{})
	up := startCountingH2CUpstream(t, gate)
	p := startListenerH2CProxy(t, nil)
	c := dialListenerH2C(t, p.addr)

	ids := []uint32{1, 3, 5, 7}
	c.sendGETs(t, up.addr, ids...)
	// Hold every response until all four requests reached the upstream,
	// so the streams are in flight together.
	deadline := time.Now().Add(5 * time.Second)
	for len(up.requests()) < len(ids) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	close(gate)
	res := c.collect(t, 10*time.Second, ids...)
	for _, id := range ids {
		r := res[id]
		if !r.ended || r.rst || len(r.statuses) == 0 || r.statuses[len(r.statuses)-1] != "200" {
			t.Errorf("stream %d: statuses=%v ended=%v rst=%v (%v), want 200 with END_STREAM", id, r.statuses, r.ended, r.rst, r.rstCode)
		}
	}
	if got := len(up.requests()); got != len(ids) {
		t.Errorf("upstream served %d requests, want %d", got, len(ids))
	}
	if n := up.accepts.Load(); n != 1 {
		t.Errorf("upstream accepted %d connections, want 1", n)
	}

	streams := waitH2CStreams(t, p.store, map[string]int{"complete/": len(ids)})
	seenIDs := map[string]bool{}
	for _, st := range streams {
		if st.Protocol != "http" || st.Scheme != "http" {
			t.Errorf("Stream %s Protocol=%q Scheme=%q, want http / http", st.ID, st.Protocol, st.Scheme)
		}
		if seenIDs[st.ID] {
			t.Errorf("Stream id %s recorded twice", st.ID)
		}
		seenIDs[st.ID] = true
		if f := h2cFlowsOf(p.store, st.ID); f["send"] == 0 || f["receive"] == 0 {
			t.Errorf("Stream %s flows = %v, want send and receive", st.ID, f)
		}
		if ups := p.store.StreamUpdates(st.ID); len(ups) == 0 {
			t.Errorf("Stream %s has no update: it never moved from active", st.ID)
		}
	}
}

// TestListenerH2C_HTTPSSchemeRefused: a :scheme https stream is never
// relayed. The client gets RST_STREAM(REFUSED_STREAM), the upstream sees
// no request for it, and it is recorded with its Send Flow as
// error / h2c_scheme_not_relayable — as the first stream (which still
// pins the target) and after an http stream alike.
func TestListenerH2C_HTTPSSchemeRefused(t *testing.T) {
	t.Run("first stream", func(t *testing.T) {
		up := startCountingH2CUpstream(t, nil)
		p := startListenerH2CProxy(t, nil)
		c := dialListenerH2C(t, p.addr)
		sendH2CGET(t, c, 1, "https", up.addr)
		res := c.collect(t, 5*time.Second, 1)
		if r := res[1]; !r.rst || r.rstCode != http2.ErrCodeRefusedStream {
			t.Errorf("stream 1: rst=%v code=%v statuses=%v, want RST_STREAM(REFUSED_STREAM)", r.rst, r.rstCode, r.statuses)
		}
		// The connection stays usable: an http stream after the refusal
		// is relayed to the pinned upstream.
		sendH2CGET(t, c, 3, "http", up.addr)
		if r := c.collect(t, 5*time.Second, 3)[3]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
			t.Errorf("stream 3 after the refusal: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
		}
		if up.sawPath("/req-1") {
			t.Error("the upstream received the https stream's request")
		}
		streams := waitH2CStreams(t, p.store, map[string]int{"error/" + h2cSchemeRefusedReason: 1, "complete/": 1})
		checkRefusedStreamFlows(t, p.store, streams)
	})
	t.Run("after an http stream", func(t *testing.T) {
		up := startCountingH2CUpstream(t, nil)
		p := startListenerH2CProxy(t, nil)
		c := dialListenerH2C(t, p.addr)
		sendH2CGET(t, c, 1, "http", up.addr)
		if r := c.collect(t, 5*time.Second, 1)[1]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
			t.Fatalf("stream 1: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
		}
		sendH2CGET(t, c, 3, "https", up.addr)
		if r := c.collect(t, 5*time.Second, 3)[3]; !r.rst || r.rstCode != http2.ErrCodeRefusedStream {
			t.Errorf("stream 3: rst=%v code=%v statuses=%v, want RST_STREAM(REFUSED_STREAM)", r.rst, r.rstCode, r.statuses)
		}
		if up.sawPath("/req-3") {
			t.Error("the upstream received the https stream's request")
		}
		streams := waitH2CStreams(t, p.store, map[string]int{"error/" + h2cSchemeRefusedReason: 1, "complete/": 1})
		checkRefusedStreamFlows(t, p.store, streams)
	})
}

func checkRefusedStreamFlows(t *testing.T, store *flowStoreCapture, streams []*flow.Stream) {
	t.Helper()
	for _, st := range streams {
		if st.FailureReason != h2cSchemeRefusedReason {
			continue
		}
		if f := h2cFlowsOf(store, st.ID); f["send"] == 0 {
			t.Errorf("refused Stream %s flows = %v, want its Send flow", st.ID, f)
		}
		if st.Protocol != "http" {
			t.Errorf("refused Stream Protocol = %q, want http", st.Protocol)
		}
	}
}

// collectH2CHeaders reads frames until every stream in ids is done and
// returns each stream's response header fields (all blocks) and result.
func collectH2CHeaders(t *testing.T, c *rawH2Client, timeout time.Duration, ids ...uint32) (map[uint32][]hpack.HeaderField, map[uint32]*rawStreamResult) {
	t.Helper()
	fields := map[uint32][]hpack.HeaderField{}
	res := map[uint32]*rawStreamResult{}
	for _, id := range ids {
		res[id] = &rawStreamResult{}
	}
	done := func() bool {
		for _, r := range res {
			if !r.done() {
				return false
			}
		}
		return true
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	for !done() {
		f, err := c.fr.ReadFrame()
		if err != nil {
			break
		}
		switch ff := f.(type) {
		case *http2.SettingsFrame:
			if !ff.IsAck() {
				_ = c.fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !ff.IsAck() {
				_ = c.fr.WritePing(true, ff.Data)
			}
		case *http2.MetaHeadersFrame:
			if r, ok := res[ff.StreamID]; ok {
				fields[ff.StreamID] = append(fields[ff.StreamID], ff.Fields...)
				r.statuses = append(r.statuses, ff.PseudoValue("status"))
				if ff.StreamEnded() {
					r.ended = true
				}
			}
		case *http2.DataFrame:
			if r, ok := res[ff.StreamID]; ok && ff.StreamEnded() {
				r.ended = true
			}
		case *http2.RSTStreamFrame:
			if r, ok := res[ff.StreamID]; ok {
				r.rst, r.rstCode = true, ff.ErrCode
			}
		}
	}
	return fields, res
}

// TestListenerH2C_PluginHooks: the HTTP on_request / on_response hooks
// fire on the direct h2c path, and a plugin that rewrites a request's
// scheme to https gets that stream refused like a client https stream.
func TestListenerH2C_PluginHooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	engine := loadRawWinsPlugin(t, ctx, `
def on_req(msg, ctx):
    if msg["path"] == "/req-3":
        msg["scheme"] = "https"
    else:
        msg["headers"].append("x-plugin-req", "1")

def on_resp(msg, ctx):
    msg["headers"].append("x-plugin-resp", "1")

register_hook("http", "on_request", on_req)
register_hook("http", "on_response", on_resp)
`)
	up := startCountingH2CUpstream(t, nil)
	p := startListenerH2CProxy(t, engine)
	c := dialListenerH2C(t, p.addr)

	sendH2CGET(t, c, 1, "http", up.addr)
	fields, res := collectH2CHeaders(t, c, 5*time.Second, 1)
	if r := res[1]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
		t.Fatalf("stream 1: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
	}
	if v, ok := fieldValue(fields[1], "x-plugin-resp"); !ok || v != "1" {
		t.Errorf("client response headers %v lack x-plugin-resp: 1 (on_response did not fire)", fields[1])
	}
	reqs := up.requests()
	if len(reqs) != 1 || reqs[0].header.Get("X-Plugin-Req") != "1" {
		t.Errorf("upstream requests %+v: want one carrying x-plugin-req: 1 (on_request did not fire)", reqs)
	}

	sendH2CGET(t, c, 3, "http", up.addr)
	if r := c.collect(t, 5*time.Second, 3)[3]; !r.rst || r.rstCode != http2.ErrCodeRefusedStream {
		t.Errorf("stream 3 (scheme rewritten to https): rst=%v code=%v statuses=%v, want RST_STREAM(REFUSED_STREAM)", r.rst, r.rstCode, r.statuses)
	}
	if up.sawPath("/req-3") {
		t.Error("the upstream received the request whose scheme the plugin rewrote to https")
	}
	waitH2CStreams(t, p.store, map[string]int{"error/" + h2cSchemeRefusedReason: 1, "complete/": 1})
}

// TestListenerH2C_UpstreamDialFailure: a first stream whose upstream
// refuses the connection gets :status 502 and leaves one
// upstream_dial_failed Stream with via h2c-forward. Its plain-HTTP forward
// counterpart is TestProxybuild_UpstreamDialFailureRecord_Forward: both
// are checked by checkDialFailureStreams, so the Stream shape is the same
// but for via.
func TestListenerH2C_UpstreamDialFailure(t *testing.T) {
	p := startListenerH2CProxy(t, nil)
	dead := deadTCPAddr(t)
	if dead == p.addr {
		t.Skip("drew the proxy's own port as the dead target")
	}
	c := dialListenerH2C(t, p.addr)
	c.sendGETs(t, dead, 1)
	r := c.collect(t, 10*time.Second, 1)[1]
	if len(r.statuses) == 0 || r.statuses[0] != "502" {
		t.Errorf("stream 1: statuses=%v ended=%v rst=%v, want :status 502", r.statuses, r.ended, r.rst)
	}
	checkDialFailureStreams(t, p.store, dialFailureWant{
		protocol: "http", scheme: "http", via: "h2c-forward", target: dead,
		errContains: "refused", clientAddr: c.conn.LocalAddr().String(),
	})
}

// TestListenerH2C_DeniedPinnedTargetRefusedAtGate: with the upstream
// denied, the first stream is refused at the connection's entry gate —
// :status 403, then GOAWAY — so the denied upstream is never dialed and
// no later stream on the connection is served. The refusal is one
// gate-shaped target_scope Stream (via h2c-forward, no Flow rows), not a
// pipeline-blocked request.
func TestListenerH2C_DeniedPinnedTargetRefusedAtGate(t *testing.T) {
	up := startCountingH2CUpstream(t, nil)
	p := startListenerH2CProxy(t, nil)
	_, portStr, _ := net.SplitHostPort(up.addr)
	port, _ := strconv.Atoi(portStr)
	p.scope.SetPolicyRules(nil, []connector.TargetRule{{Hostname: "127.0.0.1", Ports: []int{port}}})

	c := dialListenerH2C(t, p.addr)
	c.sendGETs(t, up.addr, 1)
	r1 := c.collect(t, 5*time.Second, 1)[1]
	if len(r1.statuses) == 0 || r1.statuses[0] != "403" || !r1.ended {
		t.Errorf("stream 1: statuses=%v ended=%v rst=%v, want :status 403 with END_STREAM", r1.statuses, r1.ended, r1.rst)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("client connection still open 5s after the refusal")
			}
			break
		}
		if _, ok := f.(*http2.GoAwayFrame); ok {
			break
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := up.accepts.Load(); n != 0 {
		t.Errorf("upstream accepted %d connections, want 0 (the denied target must not be dialed)", n)
	}
	if got := up.requests(); len(got) != 0 {
		t.Errorf("upstream received %d requests, want 0: %+v", len(got), got)
	}
	waitH2CBlocked(t, p.store, "target_scope", 1)
	streams := h2cFoldedStreams(p.store)
	if len(streams) != 1 {
		t.Fatalf("%d Streams, want exactly the gate refusal: %v", len(streams), streams)
	}
	st := streams[0]
	if st.Tags["via"] != "h2c-forward" || st.Tags["target"] != up.addr {
		t.Errorf("refusal Stream tags = %v, want via h2c-forward and target %s", st.Tags, up.addr)
	}
	if f := h2cFlowsOf(p.store, st.ID); len(f) != 0 {
		t.Errorf("refusal Stream flows = %v, want none", f)
	}
}

// TestListenerH2C_LaterStreamNameLegs (USK-1537): the target is pinned by
// the first stream, but every later stream's :authority is still checked
// as a name. A later stream naming a denied host is answered 403, never
// reaches the upstream, and is recorded blocked by target_scope — like a
// later keep-alive request naming a denied host on the plain-HTTP forward.
// An allow that admitted the connection by IP does not require the later
// name to be allowed too (vhost / Host injection testing stays possible).
func TestListenerH2C_LaterStreamNameLegs(t *testing.T) {
	t.Run("h2c denied name", func(t *testing.T) {
		up := startCountingH2CUpstream(t, nil)
		p := startListenerH2CProxy(t, nil)
		p.scope.SetPolicyRules(nil, []connector.TargetRule{{Hostname: "denied.example"}})
		c := dialListenerH2C(t, p.addr)

		c.sendGETs(t, up.addr, 1)
		if r := c.collect(t, 5*time.Second, 1)[1]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
			t.Fatalf("stream 1: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
		}
		c.sendGETs(t, "denied.example", 3)
		if r := c.collect(t, 5*time.Second, 3)[3]; len(r.statuses) == 0 || r.statuses[0] != "403" {
			t.Errorf("stream 3 (denied :authority): statuses=%v ended=%v rst=%v, want 403", r.statuses, r.ended, r.rst)
		}
		if up.sawPath("/req-3") {
			t.Error("the upstream received the stream naming a denied host")
		}
		if got := len(up.requests()); got != 1 {
			t.Errorf("upstream served %d requests, want 1", got)
		}
		waitH2CBlocked(t, p.store, "target_scope", 1)
	})
	t.Run("http1-forward denied name", func(t *testing.T) {
		a := startRTUpstream(t, "A", 0)
		scope := connector.NewTargetScope()
		scope.SetPolicyRules(nil, []connector.TargetRule{{Hostname: "denied.example"}})
		store, proxyAddr := startRetargetProxy(t, func(d *proxybuild.Deps) { d.Scope = scope })
		c, br := fwdDial(t, proxyAddr)

		rtWrite(t, c, absGet(a.addr(), "/one"))
		if r := readRTResponse(t, br); r.status != 200 || r.upstream != "A" {
			t.Fatalf("first response = %+v, want 200 from A", r)
		}
		rtWrite(t, c, "GET http://denied.example/two HTTP/1.1\r\nHost: denied.example\r\n\r\n")
		if r := readRTResponse(t, br); r.status != 403 {
			t.Errorf("second response (denied host) = %+v, want 403", r)
		}
		expectLines(t, a, "GET /one HTTP/1.1")
		waitBlocked(t, store, "target_scope")
	})
	t.Run("h2c IP allow does not require the name", func(t *testing.T) {
		up := startCountingH2CUpstream(t, nil)
		p := startListenerH2CProxy(t, nil)
		p.scope.SetPolicyRules([]connector.TargetRule{{Hostname: "127.0.0.1"}}, nil)
		c := dialListenerH2C(t, p.addr)

		c.sendGETs(t, up.addr, 1)
		if r := c.collect(t, 5*time.Second, 1)[1]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
			t.Fatalf("stream 1: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
		}
		c.sendGETs(t, "vhost.example", 3)
		if r := c.collect(t, 5*time.Second, 3)[3]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
			t.Errorf("stream 3 (:authority vhost.example): statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
		}
		var vhost bool
		for _, rq := range up.requests() {
			if rq.path == "/req-3" && rq.authority == "vhost.example" {
				vhost = true
			}
		}
		if !vhost {
			t.Errorf("upstream requests %+v: want /req-3 with :authority vhost.example relayed verbatim", up.requests())
		}
		waitH2CStreams(t, p.store, map[string]int{"complete/": 2})
	})
}

// waitH2CBlocked waits until want Streams are blocked by blockedBy.
func waitH2CBlocked(t *testing.T, store *flowStoreCapture, blockedBy string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := 0
		for _, st := range h2cFoldedStreams(store) {
			if st.BlockedBy == blockedBy && st.State == "error" {
				n++
			}
		}
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d Streams error / blocked by %s, want %d: %v", n, blockedBy, want, h2cFoldedStreams(store))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestListenerH2C_LiveConnsCutOnPolicyDeny (USK-1537): an admitted h2c
// connection is registered under its pinned target, so a policy deny of
// that target followed by LiveConns.Reconcile closes it.
func TestListenerH2C_LiveConnsCutOnPolicyDeny(t *testing.T) {
	up := startCountingH2CUpstream(t, nil)
	p := startListenerH2CProxy(t, nil)
	c := dialListenerH2C(t, p.addr)

	c.sendGETs(t, up.addr, 1)
	if r := c.collect(t, 5*time.Second, 1)[1]; !r.ended || len(r.statuses) == 0 || r.statuses[0] != "200" {
		t.Fatalf("stream 1: statuses=%v ended=%v rst=%v, want 200", r.statuses, r.ended, r.rst)
	}
	if n := p.liveConns.Len(); n != 1 {
		t.Fatalf("LiveConns Len with the h2c connection open = %d, want 1", n)
	}
	_, portStr, _ := net.SplitHostPort(up.addr)
	port, _ := strconv.Atoi(portStr)
	p.scope.SetPolicyRules(nil, []connector.TargetRule{{Hostname: "127.0.0.1", Ports: []int{port}}})
	if n := p.liveConns.Reconcile("test"); n != 1 {
		t.Fatalf("Reconcile closed %d connections, want 1", n)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("client connection still open 5s after the cut")
			}
			break
		}
		if _, ok := f.(*http2.GoAwayFrame); ok {
			break
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.liveConns.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := p.liveConns.Len(); n != 0 {
		t.Errorf("LiveConns Len after the cut = %d, want 0", n)
	}
}
