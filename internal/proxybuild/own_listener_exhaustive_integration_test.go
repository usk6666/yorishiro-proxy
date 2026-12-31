//go:build e2e && !e2e_smoke

// USK-1540 exhaustive tier: the own-listener refusal on the plain-HTTP
// forward (origin-form, keep-alive switch, upstream proxy hop) and on
// listener h2c, an unspecified bind, concurrency, and the entry points
// that stay unguarded (CONNECT, SOCKS5, tcp_forwards).
package proxybuild_test

import (
	"bufio"
	"context"
	"io"
	"net"
	gohttp "net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
)

// TestOwnListener_HTTP1OriginForm (test plan 3): the listener's URL
// opened directly (origin-form, Host = own listener) is refused like the
// absolute-form forward.
func TestOwnListener_HTTP1OriginForm(t *testing.T) {
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	r := ownH1Exchange(t, p.addr, "GET / HTTP/1.1\r\nHost: "+p.addr+"\r\n\r\n")
	wantOwnListener502(t, "origin-form Host = own listener", r)
	checkOwnListenerRecord(t, p.store, "http1-forward", p.addr)
	p.waitActiveZero(t)
}

// TestOwnListener_KeepAliveSwitch (test plan 4): a later keep-alive
// request switching to the own listener is answered 502 with
// Connection: close; its Stream ends State=error with the own-listener
// reason, and the first upstream got only the first request.
func TestOwnListener_KeepAliveSwitch(t *testing.T) {
	for _, form := range []string{"absolute-form", "origin-form"} {
		t.Run(form, func(t *testing.T) {
			u := startRTUpstream(t, "U", 0)
			p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
			c, err := net.DialTimeout("tcp", p.addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(c)

			rtWrite(t, c, absGet(u.addr(), "/one"))
			if r := readOwnH1Response(br); r.status != 200 || r.body != "U" {
				t.Fatalf("first response = %+v, want 200 from U", r)
			}
			second := absGet(p.addr, "/two")
			if form == "origin-form" {
				second = "GET /two HTTP/1.1\r\nHost: " + p.addr + "\r\n\r\n"
			}
			rtWrite(t, c, second)
			r := readOwnH1Response(br)
			wantOwnListener502(t, "switch to own listener", r)
			if !r.close {
				t.Error("switch refusal lacks Connection: close")
			}
			expectLines(t, u, "GET /one HTTP/1.1")
			id := sendStreamOf(t, p.store, "/two")
			waitStreamUpdate(t, p.store, id, "State=error FailureReason="+connector.OwnListenerFailureReason, func(su flow.StreamUpdate) bool {
				return su.State == "error" && su.FailureReason == connector.OwnListenerFailureReason
			})
			_ = c.Close()
			p.waitActiveZero(t)
		})
	}
}

// TestOwnListener_UnspecifiedBind (test plan 5): with a 0.0.0.0 bind,
// 127.0.0.1, localhost and 0.0.0.0 on the listener's port are all the
// listener itself, for the HTTP/1 forward and for h2c. localhost
// resolves to more than one address; the refusal must not depend on
// which one the resolver lists first.
func TestOwnListener_UnspecifiedBind(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0"} {
		t.Run("http1/"+host, func(t *testing.T) {
			p := startOwnListenerProxy(t, "0.0.0.0:0", nil)
			_, port, _ := net.SplitHostPort(p.addr)
			target := net.JoinHostPort(host, port)
			r := ownH1Exchange(t, p.dialAddr(t), "GET http://"+target+"/ HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
			wantOwnListener502(t, "forward to "+target, r)
			checkOwnListenerRecord(t, p.store, "http1-forward", target)
			p.waitActiveZero(t)
		})
		t.Run("h2c/"+host, func(t *testing.T) {
			p := startOwnListenerProxy(t, "0.0.0.0:0", nil)
			_, port, _ := net.SplitHostPort(p.addr)
			target := net.JoinHostPort(host, port)
			c := dialOwnH2C(t, p.dialAddr(t))
			c.sendGETs(t, target, 1)
			wantOwnListenerH2C(t, "h2c to "+target, readOwnH2C(c))
			_ = c.conn.Close()
			checkOwnListenerRecord(t, p.store, "h2c-forward", target)
			p.waitActiveZero(t)
		})
	}
}

// TestOwnListener_OtherPortStillRelays (test plan 6, negative control):
// another port on the same host is not the listener and is relayed, with
// a specific and with an unspecified bind.
func TestOwnListener_OtherPortStillRelays(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", "0.0.0.0:0"} {
		t.Run(bind, func(t *testing.T) {
			u := startRTUpstream(t, "U", 0)
			p := startOwnListenerProxy(t, bind, nil)
			r := ownH1Exchange(t, p.dialAddr(t), absGet(u.addr(), "/other-port"))
			if r.err != nil || r.status != 200 || r.body != "U" {
				t.Errorf("forward to %s = %+v, want 200 from U", u.addr(), r)
			}
			expectLines(t, u, "GET /other-port HTTP/1.1")
			if got := ownListenerStreams(p.store); len(got) != 0 {
				t.Errorf("%d own-listener Streams for another port, want 0", len(got))
			}
		})
	}
}

// TestOwnListener_KeepsAccepting (test plan 7): a burst of self-targeted
// connections, as many as the connection cap, is refused one by one, and
// the proxy then serves a normal request and drains to zero connections.
func TestOwnListener_KeepsAccepting(t *testing.T) {
	const burst = 8
	for _, proto := range []string{"http1", "h2c"} {
		t.Run(proto, func(t *testing.T) {
			u := startRTUpstream(t, "U", 0)
			p := startOwnListenerProxy(t, "127.0.0.1:0", func(d *proxybuild.Deps) { d.MaxConnections = burst })
			var wg sync.WaitGroup
			h1 := make([]ownH1Response, burst)
			h2 := make([]ownH2CResult, burst)
			h2Err := make([]error, burst)
			for i := 0; i < burst; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if proto == "http1" {
						h1[i] = ownH1RoundTrip(p.addr, absGet(p.addr, "/self"))
						return
					}
					h2[i], h2Err[i] = ownH2CRoundTrip(p.addr, p.addr)
				}()
			}
			wg.Wait()
			for i := 0; i < burst; i++ {
				if proto == "http1" {
					wantOwnListener502(t, "burst request "+strconv.Itoa(i), h1[i])
					continue
				}
				if h2Err[i] != nil {
					t.Errorf("burst h2c %d: %v", i, h2Err[i])
				}
				wantOwnListenerH2C(t, "burst h2c "+strconv.Itoa(i), h2[i])
			}
			p.waitActiveZero(t)
			r := ownH1Exchange(t, p.addr, absGet(u.addr(), "/after"))
			if r.err != nil || r.status != 200 || r.body != "U" {
				t.Errorf("normal request after the burst = %+v, want 200 from U", r)
			}
			p.waitActiveZero(t)
			if got := len(ownListenerStreams(p.store)); got != burst {
				t.Errorf("%d own-listener Streams, want %d", got, burst)
			}
		})
	}
}

// TestOwnListener_UpstreamProxyIsOwnListener (test plan 16): with the
// upstream proxy set to the listener itself, the proxy hop is refused,
// so the forward never reaches the listener again.
func TestOwnListener_UpstreamProxyIsOwnListener(t *testing.T) {
	u := startRTUpstream(t, "U", 0)
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	p.buildCfg.SetUpstreamProxy(&url.URL{Scheme: "http", Host: p.addr})
	r := ownH1Exchange(t, p.addr, absGet(u.addr(), "/via-self"))
	wantOwnListener502(t, "forward through own listener as upstream proxy", r)
	checkOwnListenerRecord(t, p.store, "http1-forward", u.addr())
	if got := u.requestLines(); len(got) != 0 {
		t.Errorf("U received %q, want nothing", got)
	}
	p.waitActiveZero(t)
}

// TestOwnListener_CONNECTUnguarded (test plan 13): a CONNECT tunnel to
// the listener is not refused; the request inside it arrives at the
// listener as a new forward connection and is relayed to the upstream it
// names.
func TestOwnListener_CONNECTUnguarded(t *testing.T) {
	u := startRTUpstream(t, "U", 0)
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	c, err := net.DialTimeout("tcp", p.addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	rtWrite(t, c, "CONNECT "+p.addr+" HTTP/1.1\r\nHost: "+p.addr+"\r\n\r\n")
	// A 2xx answer to CONNECT has no body (RFC 9110 §9.3.6).
	resp, err := gohttp.ReadResponse(br, &gohttp.Request{Method: gohttp.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT to own listener = %v (err %v), want 200", resp, err)
	}
	rtWrite(t, c, "GET /inner HTTP/1.1\r\nHost: "+u.addr()+"\r\n\r\n")
	if r := readOwnH1Response(br); r.status != 200 || r.body != "U" {
		t.Errorf("request inside the tunnel = %+v (err %v), want 200 from U", r, r.err)
	}
	if got := ownListenerStreams(p.store); len(got) != 0 {
		t.Errorf("%d own-listener Streams, want 0: %s", len(got), describeOwnStreams(got))
	}
}

// TestOwnListener_SOCKS5Unguarded (test plan 14): a SOCKS5 CONNECT to the
// listener succeeds and the request inside is relayed on.
func TestOwnListener_SOCKS5Unguarded(t *testing.T) {
	u := startRTUpstream(t, "U", 0)
	p := startOwnListenerProxy(t, "127.0.0.1:0", nil)
	host, portStr, _ := net.SplitHostPort(p.addr)
	port, _ := strconv.Atoi(portStr)
	c, rep := socks5Connect(t, p.addr, host, port)
	if rep != 0x00 {
		t.Fatalf("SOCKS5 CONNECT to own listener REP = %#x, want 0x00", rep)
	}
	// socks5Connect read only the reply head; drain the IPv4 BND.ADDR /
	// BND.PORT (6 bytes) before the tunnel bytes.
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
		t.Fatalf("read SOCKS5 bound address: %v", err)
	}
	rtWrite(t, c, "GET /inner HTTP/1.1\r\nHost: "+u.addr()+"\r\n\r\n")
	if r := readOwnH1Response(bufio.NewReader(c)); r.status != 200 || r.body != "U" {
		t.Errorf("request inside the SOCKS5 tunnel = %+v, want 200 from U", r)
	}
	if got := ownListenerStreams(p.store); len(got) != 0 {
		t.Errorf("%d own-listener Streams, want 0: %s", len(got), describeOwnStreams(got))
	}
}

// TestOwnListener_TCPForwardUnguarded (test plan 15): a tcp_forwards
// entry whose target is the main listener relays to it; the main
// listener then forwards the origin-form request to the upstream it
// names, and nothing is refused as the own listener.
func TestOwnListener_TCPForwardUnguarded(t *testing.T) {
	u := startRTUpstream(t, "U", 0)
	store := &flowStoreForH2Pool{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr := newForwardTestManager(t, store)
	if err := mgr.Start(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("manager.Start: %v", err)
	}
	_, mainAddr := mgr.Status()
	if err := mgr.StartTCPForwards(ctx, proxybuild.TCPForwardParams{
		Forwards: map[string]*config.ForwardConfig{"0": {Target: mainAddr, Protocol: "http"}},
	}); err != nil {
		t.Fatalf("StartTCPForwards: %v", err)
	}
	r := ownH1Exchange(t, mgr.TCPForwardAddrs()["0"], "GET /fwd HTTP/1.1\r\nHost: "+u.addr()+"\r\n\r\n")
	if r.err != nil || r.status != 200 || r.body != "U" {
		t.Errorf("tcp_forwards to the main listener = %+v, want 200 from U", r)
	}
	if got := ownListenerStreams(store); len(got) != 0 {
		t.Errorf("%d own-listener Streams, want 0: %s", len(got), describeOwnStreams(got))
	}
}
