//go:build e2e && !e2e_smoke

// USK-1122: upstream_proxy_rules from the config file reach the live dial
// path through the real server boot and proxy_start, are recorded as
// conn_info.upstream_proxy, are shown (password-free) by query status,
// and are cleared by an explicit empty list.
package mcptest_test

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// rulesConnectRecorder is an HTTP CONNECT upstream proxy that records the
// authorities it served and bridges each tunnel to it.
type rulesConnectRecorder struct {
	addr string
	mu   sync.Mutex
	seen []string
}

func newRulesConnectRecorder(t *testing.T) *rulesConnectRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &rulesConnectRecorder{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	return r
}

func (r *rulesConnectRecorder) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	r.mu.Lock()
	r.seen = append(r.seen, req.Host)
	r.mu.Unlock()
	up, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
	_ = up.Close()
	_ = c.Close()
	<-done
}

func (r *rulesConnectRecorder) authorities() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// statusRules returns listeners[name].upstream_proxy_rules of query
// status and the raw status text.
func statusRules(t *testing.T, h *mcptest.Harness, name string) ([]map[string]any, string) {
	t.Helper()
	res := h.MustOK(t, "query", map[string]any{"resource": "status"})
	var st struct {
		Listeners []struct {
			Name               string           `json:"name"`
			UpstreamProxyRules []map[string]any `json:"upstream_proxy_rules"`
		} `json:"listeners"`
	}
	if err := json.Unmarshal([]byte(res.Text), &st); err != nil {
		t.Fatalf("decode status: %v (%s)", err, res.Text)
	}
	for _, l := range st.Listeners {
		if l.Name == name {
			return l.UpstreamProxyRules, res.Text
		}
	}
	t.Fatalf("listener %q missing from status: %s", name, res.Text)
	return nil, ""
}

func TestE2E_UpstreamProxyRules_ConfigToRuntime(t *testing.T) {
	rec := newRulesConnectRecorder(t)
	target, _, _ := byteCountingHTTPUpstream(t)
	_, port, _ := net.SplitHostPort(target)
	viaAuthority := net.JoinHostPort("127.0.0.1", port)
	directAuthority := net.JoinHostPort("localhost", port)

	cfg := `{"upstream_proxy_rules":[
		{"hosts":["127.0.0.1"],"upstream_proxy":{"url":"http://ruser:rules-s3cret@` + rec.addr + `"}},
		{"hosts":["localhost"],"direct":true}
	]}`
	h := mcptest.StartHarness(t, mcptest.HarnessOptions{ConfigJSON: cfg})

	// A proxy_start that omits upstream_proxy_rules inherits the
	// config file's rules.
	proxyAddr := startNamedListener(t, h, "rules", nil)
	for _, req := range []string{
		"GET http://" + viaAuthority + "/via-rule HTTP/1.1\r\nHost: " + viaAuthority + "\r\nConnection: close\r\n\r\n",
		"GET http://" + directAuthority + "/direct-rule HTTP/1.1\r\nHost: " + directAuthority + "\r\nConnection: close\r\n\r\n",
	} {
		if code, _ := rawProxyRequest(t, proxyAddr, req); code != http.StatusOK {
			t.Fatalf("request %q = %d, want 200", req, code)
		}
	}
	if got := rec.authorities(); strings.Join(got, " ") != viaAuthority {
		t.Errorf("rule proxy served CONNECTs %q, want only %q (localhost matches the direct rule)", got, viaAuthority)
	}

	via := waitConnAddrsStream(t, h, map[string]any{"listener_name": "rules"}, urlPathMatch("/via-rule"))
	if want := "http://" + rec.addr; via.ConnInfo.UpstreamProxy != want {
		t.Errorf("/via-rule conn_info.upstream_proxy = %q, want %q", via.ConnInfo.UpstreamProxy, want)
	}
	direct := waitConnAddrsStream(t, h, map[string]any{"listener_name": "rules"}, urlPathMatch("/direct-rule"))
	if direct.ConnInfo.UpstreamProxy != "" {
		t.Errorf("/direct-rule conn_info.upstream_proxy = %q, want empty (direct dial)", direct.ConnInfo.UpstreamProxy)
	}

	rules, text := statusRules(t, h, "rules")
	if len(rules) != 2 {
		t.Fatalf("status upstream_proxy_rules = %+v, want the 2 config rules", rules)
	}
	if got, _ := rules[0]["upstream_proxy"].(string); !strings.Contains(got, rec.addr) {
		t.Errorf("status rule 0 upstream_proxy = %q, want the proxy URL", got)
	}
	if d, _ := rules[1]["direct"].(bool); !d {
		t.Errorf("status rule 1 = %+v, want direct", rules[1])
	}
	if strings.Contains(text, "rules-s3cret") {
		t.Error("query status leaks the rule URL's password")
	}

	// An explicit empty list installs no rules: 127.0.0.1 now dials
	// directly.
	h.MustOK(t, "proxy_stop", map[string]any{"name": "rules"})
	proxyAddr = startNamedListener(t, h, "rules", map[string]any{"upstream_proxy_rules": []any{}})
	if code, _ := rawProxyRequest(t, proxyAddr, "GET http://"+viaAuthority+"/no-rules HTTP/1.1\r\nHost: "+viaAuthority+"\r\nConnection: close\r\n\r\n"); code != http.StatusOK {
		t.Fatalf("/no-rules = %d, want 200", code)
	}
	if n := len(rec.authorities()); n != 1 {
		t.Errorf("rule proxy served %d CONNECTs after rules were cleared, want still 1", n)
	}
	if rules, _ := statusRules(t, h, "rules"); len(rules) != 0 {
		t.Errorf("status upstream_proxy_rules = %+v after [], want none", rules)
	}

	// An invalid rule is refused at proxy_start.
	h.ExpectError(t, "proxy_start", map[string]any{
		"name":                 "bad",
		"listen_addr":          "127.0.0.1:0",
		"upstream_proxy_rules": []any{map[string]any{"hosts": []any{"*.10.0.0.1"}, "direct": true}},
	}, "upstream_proxy_rules")
}
