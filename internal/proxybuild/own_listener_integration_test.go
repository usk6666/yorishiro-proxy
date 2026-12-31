//go:build e2e

// USK-1540 smoke tier: a plain-HTTP forward request or a listener h2c
// connection whose target is the proxy's own accepting listener is
// answered 502 and recorded as one upstream_is_own_listener Stream,
// instead of the proxy connecting to itself until its connection cap is
// exhausted. The exhaustive variants (origin-form, keep-alive switch,
// 0.0.0.0 bind, concurrency, the unguarded entry points) live in
// own_listener_exhaustive_integration_test.go and reuse this harness.
package proxybuild_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	gohttp "net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

const ownListenerBody = "yorishiro-proxy: target is this proxy's own listener"

// ownListenerProxy is a BuildLiveStack listener capped at a few
// connections, so a self-loop exhausts it quickly instead of hanging the
// test.
type ownListenerProxy struct {
	addr     string
	store    *flowStoreForH2Pool
	listener *proxybuild.Listener
	buildCfg *connector.BuildConfig
}

// startOwnListenerProxy starts the production listener on listenAddr
// with MaxConnections 4; mutate may adjust Deps. Teardown is bounded: a
// listener whose connections never unwind fails the test instead of
// hanging it.
func startOwnListenerProxy(t *testing.T, listenAddr string, mutate func(*proxybuild.Deps)) *ownListenerProxy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ca := &cert.CA{}
	if err := ca.Generate(); err != nil {
		cancel()
		t.Fatalf("ca.Generate: %v", err)
	}
	p := &ownListenerProxy{
		store: &flowStoreForH2Pool{},
		buildCfg: &connector.BuildConfig{
			ProxyConfig:        &config.ProxyConfig{},
			Issuer:             cert.NewIssuer(ca),
			InsecureSkipVerify: true,
		},
	}
	deps := proxybuild.Deps{
		Logger:         testutil.DiscardLogger(),
		ListenerName:   proxybuild.DefaultListenerName,
		ListenAddr:     listenAddr,
		FlowStore:      p.store,
		BuildConfig:    p.buildCfg,
		MaxConnections: 4,
	}
	if mutate != nil {
		mutate(&deps)
	}
	stack, err := proxybuild.BuildLiveStack(ctx, deps)
	if err != nil {
		cancel()
		t.Fatalf("BuildLiveStack: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = stack.Listener.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("listener did not stop within 10s (connections never unwound)")
		}
	})
	select {
	case <-stack.Listener.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready in 5s")
	}
	p.listener = stack.Listener
	p.addr = stack.Listener.Addr()
	return p
}

// dialAddr is the address a client dials: the bound address, with an
// unspecified bind reached over IPv4 loopback.
func (p *ownListenerProxy) dialAddr(t *testing.T) string {
	t.Helper()
	host, port, err := net.SplitHostPort(p.addr)
	if err != nil {
		t.Fatalf("split %q: %v", p.addr, err)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return p.addr
}

// waitActiveZero waits until the listener holds no connection.
func (p *ownListenerProxy) waitActiveZero(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for p.listener.ActiveConnections() != 0 {
		if time.Now().After(deadline) {
			t.Errorf("ActiveConnections = %d 5s after the clients left, want 0", p.listener.ActiveConnections())
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ownH1Response is one HTTP/1.x response read by ownH1Exchange.
type ownH1Response struct {
	status int
	body   string
	close  bool
	err    error
}

// ownH1Exchange writes req on a fresh connection to the proxy and reads
// one response with a 5s deadline.
func ownH1Exchange(t *testing.T, proxyAddr, req string) ownH1Response {
	t.Helper()
	return ownH1RoundTrip(proxyAddr, req)
}

// ownH1RoundTrip is ownH1Exchange without a *testing.T, for goroutines.
func ownH1RoundTrip(proxyAddr, req string) ownH1Response {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return ownH1Response{err: err}
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		return ownH1Response{err: err}
	}
	return readOwnH1Response(bufio.NewReader(c))
}

func readOwnH1Response(br *bufio.Reader) ownH1Response {
	resp, err := gohttp.ReadResponse(br, nil)
	if err != nil {
		return ownH1Response{err: err}
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return ownH1Response{status: resp.StatusCode, body: string(body), close: resp.Close}
}

// wantOwnListener502 fails unless r is the proxy's own-listener 502.
func wantOwnListener502(t *testing.T, what string, r ownH1Response) {
	t.Helper()
	if r.err != nil || r.status != 502 || !bytes.Contains([]byte(r.body), []byte(ownListenerBody)) {
		t.Errorf("%s: status=%d body=%q err=%v, want 502 with %q", what, r.status, r.body, r.err, ownListenerBody)
	}
}

// ownListenerStreams returns the Streams recorded with the own-listener
// failure reason.
func ownListenerStreams(store *flowStoreForH2Pool) []*flow.Stream {
	var out []*flow.Stream
	for _, st := range store.Streams() {
		if st.FailureReason == connector.OwnListenerFailureReason {
			out = append(out, st)
		}
	}
	return out
}

// waitOwnListenerStreams waits until want own-listener Streams exist.
func waitOwnListenerStreams(t *testing.T, store *flowStoreForH2Pool, want int) []*flow.Stream {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := ownListenerStreams(store)
		if len(got) >= want {
			return got
		}
		if time.Now().After(deadline) {
			t.Errorf("%d %s Streams within 5s, want %d; all Streams: %s", len(got), connector.OwnListenerFailureReason, want, describeOwnStreams(store.Streams()))
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func describeOwnStreams(streams []*flow.Stream) string {
	var b bytes.Buffer
	for _, st := range streams {
		b.WriteString("[" + st.State + "/" + st.FailureReason + " via=" + st.Tags["via"] + " target=" + st.Tags["target"] + "] ")
	}
	return b.String()
}

// checkOwnListenerRecord waits for exactly one Stream in store, the
// own-listener refusal, and checks its shape.
func checkOwnListenerRecord(t *testing.T, store *flowStoreForH2Pool, via, target string) {
	t.Helper()
	streams := waitOwnListenerStreams(t, store, 1)
	time.Sleep(200 * time.Millisecond)
	if all := store.Streams(); len(all) != 1 {
		t.Errorf("%d Streams recorded, want exactly the own-listener refusal: %s", len(all), describeOwnStreams(all))
	}
	if len(streams) == 0 {
		return
	}
	st := streams[0]
	if st.State != "error" || st.BlockedBy != "" {
		t.Errorf("Stream State=%q BlockedBy=%q, want error / empty", st.State, st.BlockedBy)
	}
	if st.Protocol != "http" || st.Scheme != "http" {
		t.Errorf("Stream Protocol=%q Scheme=%q, want http / http", st.Protocol, st.Scheme)
	}
	if st.Tags["via"] != via || st.Tags["target"] != target {
		t.Errorf("Stream tags = %v, want via %s and target %s", st.Tags, via, target)
	}
}

// dialOwnH2C opens a prior-knowledge h2c client to the proxy listener.
func dialOwnH2C(t *testing.T, proxyAddr string) *rawH2Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	c := &rawH2Client{conn: conn, fr: http2.NewFramer(conn, conn), scheme: "http"}
	c.enc = hpack.NewEncoder(&c.buf)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.fr.MaxHeaderListSize = 1 << 20
	if err := c.fr.WriteSettings(); err != nil {
		t.Fatalf("write SETTINGS: %v", err)
	}
	return c
}

// ownH2CResult is what the client saw on stream 1 and the connection.
type ownH2CResult struct {
	status string
	body   string
	goaway bool
}

// readOwnH2C reads frames for up to 5s, until stream 1 ended and a GOAWAY
// or the connection's close was seen.
func readOwnH2C(c *rawH2Client) ownH2CResult {
	var r ownH2CResult
	ended := false
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	for !(ended && r.goaway) {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return r
		}
		switch ff := f.(type) {
		case *http2.SettingsFrame:
			if !ff.IsAck() {
				_ = c.fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			if ff.StreamID == 1 {
				r.status = ff.PseudoValue("status")
				ended = ended || ff.StreamEnded()
			}
		case *http2.DataFrame:
			if ff.StreamID == 1 {
				r.body += string(ff.Data())
				ended = ended || ff.StreamEnded()
			}
		case *http2.RSTStreamFrame:
			if ff.StreamID == 1 {
				ended = true
			}
		case *http2.GoAwayFrame:
			r.goaway = true
		}
	}
	return r
}

// ownH2CRoundTrip opens a prior-knowledge h2c connection, sends one GET
// on stream 1 naming authority and reads the outcome, without a
// *testing.T (for goroutines).
func ownH2CRoundTrip(proxyAddr, authority string) (ownH2CResult, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return ownH2CResult{}, err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		return ownH2CResult{}, err
	}
	c := &rawH2Client{conn: conn, fr: http2.NewFramer(conn, conn), scheme: "http"}
	c.enc = hpack.NewEncoder(&c.buf)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := c.fr.WriteSettings(); err != nil {
		return ownH2CResult{}, err
	}
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: "/self"},
	} {
		if err := c.enc.WriteField(f); err != nil {
			return ownH2CResult{}, err
		}
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1, BlockFragment: c.buf.Bytes(), EndStream: true, EndHeaders: true,
	}); err != nil {
		return ownH2CResult{}, err
	}
	return readOwnH2C(c), nil
}

// wantOwnListenerH2C fails unless r is the own-listener refusal of the
// first stream.
func wantOwnListenerH2C(t *testing.T, what string, r ownH2CResult) {
	t.Helper()
	if r.status != "502" || !bytes.Contains([]byte(r.body), []byte(ownListenerBody)) || !r.goaway {
		t.Errorf("%s: :status=%q body=%q goaway=%v, want 502 with %q, then GOAWAY", what, r.status, r.body, r.goaway, ownListenerBody)
	}
}

// TestOwnListener_HTTP1AbsoluteForm (test plan 1): an absolute-form
// forward request naming the proxy's own listener is answered 502 and
// leaves exactly one upstream_is_own_listener Stream; the listener is not
// re-entered.
func TestOwnListener_HTTP1AbsoluteForm(t *testing.T) {
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	r := ownH1Exchange(t, p.addr, "GET http://"+p.addr+"/ HTTP/1.1\r\nHost: "+p.addr+"\r\n\r\n")
	wantOwnListener502(t, "absolute-form to own listener", r)
	checkOwnListenerRecord(t, p.store, "http1-forward", p.addr)
	p.waitActiveZero(t)
}

// TestOwnListener_H2CPriorKnowledge (test plan 2): a listener h2c
// connection whose first stream's :authority is the proxy's own listener
// gets :status 502 on that stream, then GOAWAY, and leaves one
// upstream_is_own_listener Stream.
func TestOwnListener_H2CPriorKnowledge(t *testing.T) {
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	c := dialOwnH2C(t, p.addr)
	c.sendGETs(t, p.addr, 1)
	wantOwnListenerH2C(t, "h2c to own listener", readOwnH2C(c))
	_ = c.conn.Close()
	checkOwnListenerRecord(t, p.store, "h2c-forward", p.addr)
	p.waitActiveZero(t)
}
