//go:build e2e && !e2e_smoke

package mcptest_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// usk1064Hit is one request an h2-only TLS upstream received.
type usk1064Hit struct {
	alpn   string
	scheme string
	path   string
}

// usk1064H2Upstream is a TLS listener offering ALPN h2 only. It answers
// each HTTP/2 request 200 and records the negotiated ALPN and the :scheme /
// :path the request carried. A connection that does not start with the
// HTTP/2 preface (e.g. cleartext h2c) fails its TLS handshake and is never
// recorded — which is how the test tells a TLS dial from a cleartext one.
type usk1064H2Upstream struct {
	ln   net.Listener
	mu   sync.Mutex
	hits []usk1064Hit
	got  chan struct{}
}

func startUSK1064H2Upstream(t *testing.T) *usk1064H2Upstream {
	t.Helper()
	m := mcptest.NewHTTPSMaterial(t)
	cert, err := tls.LoadX509KeyPair(m.CertPath, m.KeyPath)
	if err != nil {
		t.Fatalf("load upstream cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	u := &usk1064H2Upstream{ln: ln, got: make(chan struct{}, 16)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go u.serve(c.(*tls.Conn))
		}
	}()
	return u
}

func (u *usk1064H2Upstream) serve(c *tls.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := c.Handshake(); err != nil {
		return
	}
	alpn := c.ConnectionState().NegotiatedProtocol
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, c)
	if err := fr.WriteSettings(); err != nil {
		return
	}
	var fields []hpack.HeaderField
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) { fields = append(fields, f) })
	respond := func(streamID uint32) {
		hit := usk1064Hit{alpn: alpn}
		for _, f := range fields {
			switch f.Name {
			case ":scheme":
				hit.scheme = f.Value
			case ":path":
				hit.path = f.Value
			}
		}
		fields = nil
		u.mu.Lock()
		u.hits = append(u.hits, hit)
		u.mu.Unlock()
		select {
		case u.got <- struct{}{}:
		default:
		}
		var hb bytes.Buffer
		enc := hpack.NewEncoder(&hb)
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: hb.Bytes(), EndHeaders: true})
		_ = fr.WriteData(streamID, true, []byte("tls-ok"))
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.HeadersFrame:
			if _, err := dec.Write(f.HeaderBlockFragment()); err != nil {
				return
			}
			if f.StreamEnded() {
				respond(f.StreamID)
			}
		case *http2.DataFrame:
			if f.StreamEnded() {
				respond(f.StreamID)
			}
		}
	}
}

func (u *usk1064H2Upstream) waitHit(t *testing.T, n int, timeout time.Duration) usk1064Hit {
	t.Helper()
	deadline := time.After(timeout)
	for {
		u.mu.Lock()
		if len(u.hits) >= n {
			h := u.hits[n-1]
			u.mu.Unlock()
			return h
		}
		u.mu.Unlock()
		select {
		case <-u.got:
		case <-deadline:
			t.Fatalf("TLS h2 upstream saw fewer than %d requests within %v", n, timeout)
		}
	}
}

// TestE2E_ResendHTTP_DeclaredHTTPOverTLSUpstreamStaysTLS is USK-1064 Test
// Plan row 1, through the production server over JSON-RPC. A client behind
// the TLS MITM sends an h2 request declaring `:scheme: http`; the proxy
// relays it over TLS and records it as scheme http / http_version h2c with
// the upstream leg's TLS version in conn_info. resend_http of that flow must
// reach the TLS upstream again (ALPN h2) — before the fix it dialled
// cleartext h2c on the same port — with `:scheme: http` left as recorded.
func TestE2E_ResendHTTP_DeclaredHTTPOverTLSUpstreamStaysTLS(t *testing.T) {
	upstream := startUSK1064H2Upstream(t)
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{TLSFingerprint: "none"})
	startRes := h.MustOK(t, "proxy_start", map[string]any{"listen_addr": "127.0.0.1:0"})
	proxyAddr, _ := startRes.Decoded["listen_addr"].(string)
	if proxyAddr == "" {
		t.Fatalf("proxy_start: missing listen_addr: %s", startRes.Text)
	}
	_, port, _ := net.SplitHostPort(upstream.ln.Addr().String())
	target := net.JoinHostPort("localhost", port)

	if status := h2RawGETScheme(t, proxyAddr, target, "http", "/usk1064?x=1"); status != "200" {
		t.Fatalf("live h2 :status = %q, want 200", status)
	}
	live := upstream.waitHit(t, 1, 5*time.Second)
	if live.alpn != "h2" || live.scheme != "http" {
		t.Fatalf("live relay = ALPN %q :scheme %q, want h2 / http", live.alpn, live.scheme)
	}

	fl := waitForWirePathFlow(t, h, "/usk1064", nil, 5*time.Second)
	if !strings.HasPrefix(fl.URL, "http://") {
		t.Errorf("recorded url = %q, want the declared scheme http", fl.URL)
	}
	detail := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": fl.ID})
	var rec struct {
		HTTPVersion string `json:"http_version"`
		ConnInfo    *struct {
			TLSVersion string `json:"tls_version"`
		} `json:"conn_info"`
	}
	if err := json.Unmarshal([]byte(detail.Text), &rec); err != nil {
		t.Fatalf("decode query(flow): %v (text=%q)", err, detail.Text)
	}
	if rec.HTTPVersion != "h2c" {
		t.Errorf("recorded http_version = %q, want h2c (derived from the declared :scheme)", rec.HTTPVersion)
	}
	if rec.ConnInfo == nil || rec.ConnInfo.TLSVersion == "" {
		t.Fatalf("recorded conn_info.tls_version is empty; the upgrade has no observation to act on (detail=%s)", detail.Text)
	}

	res := h.CallTool(t, "resend_http", map[string]any{"flow_id": fl.ID, "timeout_ms": 5000})
	if res.Err != nil || res.IsError {
		t.Fatalf("resend_http failed: err=%v text=%s", res.Err, res.Text)
	}
	if !strings.Contains(res.Text, "dialling with TLS") {
		t.Errorf("resend_http result does not carry the TLS-upgrade warning: %s", res.Text)
	}
	resent := upstream.waitHit(t, 2, 10*time.Second)
	if resent.alpn != "h2" {
		t.Errorf("resend ALPN = %q, want h2", resent.alpn)
	}
	if resent.scheme != "http" {
		t.Errorf("resend :scheme = %q, want http (the recorded value, not rewritten)", resent.scheme)
	}
	if resent.path != "/usk1064?x=1" {
		t.Errorf("resend :path = %q, want %q", resent.path, "/usk1064?x=1")
	}
}
