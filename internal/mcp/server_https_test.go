package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// newHTTPSTestCert returns a self-signed ECDSA P-256 server certificate for
// 127.0.0.1 / localhost and a pool that trusts it.
func newHTTPSTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mcp https test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// startHTTPS runs s.RunHTTPS on addr and returns the resolved listen
// address once onListening has fired. The server stops at test cleanup.
func startHTTPS(t *testing.T, s *Server, addr string, cert tls.Certificate) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.RunHTTPS(ctx, addr, cert, func(a string) { addrCh <- a })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("RunHTTPS returned %v after cancel, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("RunHTTPS did not return within 10s of cancel")
		}
	})
	select {
	case a := <-addrCh:
		return a
	case err := <-errCh:
		errCh <- nil // keep the cleanup from blocking; the failure is reported here
		t.Fatalf("RunHTTPS(%q) exited before listening: %v", addr, err)
	case <-time.After(5 * time.Second):
		t.Fatalf("RunHTTPS(%q) did not start listening", addr)
	}
	return ""
}

// loopbackURL rewrites a listen address (possibly 0.0.0.0 / [::]) into an
// https://127.0.0.1:<port> URL the test certificate's IP SAN matches.
func loopbackURL(t *testing.T, listenAddr, path string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("split %q: %v", listenAddr, err)
	}
	return "https://" + net.JoinHostPort("127.0.0.1", port) + path
}

func httpsClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true},
	}
}

func authServer(token string) *Server {
	return newServer(context.Background(), nil, nil, nil,
		WithMiddleware(func(next http.Handler) http.Handler {
			return BearerAuthMiddleware(next, token)
		}),
	)
}

const testInitializeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`

func postInitialize(t *testing.T, client *http.Client, url, authorization string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(testInitializeBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// TestRunHTTPS_BearerAuth: /mcp over HTTPS refuses a missing or wrong
// token with 401 and serves the right one.
func TestRunHTTPS_BearerAuth(t *testing.T) {
	const token = "https-test-token"
	cert, pool := newHTTPSTestCert(t)
	addr := startHTTPS(t, authServer(token), "127.0.0.1:0", cert)
	client := httpsClient(pool)
	url := loopbackURL(t, addr, "/mcp")

	tests := []struct {
		name          string
		authorization string
		want401       bool
	}{
		{name: "no token", want401: true},
		{name: "wrong token", authorization: "Bearer not-the-token", want401: true},
		{name: "correct token", authorization: "Bearer " + token},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := postInitialize(t, client, url, tt.authorization)
			if got := resp.StatusCode == http.StatusUnauthorized; got != tt.want401 {
				body, _ := io.ReadAll(resp.Body)
				t.Errorf("status = %d, want401 = %v; body = %s", resp.StatusCode, tt.want401, body)
			}
			if !tt.want401 && resp.StatusCode != http.StatusOK {
				t.Errorf("initialize with the correct token: status = %d, want 200", resp.StatusCode)
			}
			if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
				t.Errorf("response TLS state = %+v, want TLS 1.3", resp.TLS)
			}
		})
	}
}

// TestRunHTTPS_BindsAllInterfaces: unlike RunHTTP, RunHTTPS accepts the
// unspecified address and serves on loopback through it.
func TestRunHTTPS_BindsAllInterfaces(t *testing.T) {
	cert, pool := newHTTPSTestCert(t)
	addr := startHTTPS(t, authServer("tok"), "0.0.0.0:0", cert)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsUnspecified() {
		t.Errorf("listen address = %q, want the unspecified address", addr)
	}
	resp, err := httpsClient(pool).Get(loopbackURL(t, addr, "/"))
	if err != nil {
		t.Fatalf("GET / over 127.0.0.1: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d, want 200", resp.StatusCode)
	}
}

// TestRunHTTPS_RefusesTLS12: a client capped at TLS 1.2 cannot complete the
// handshake; the same dial without the cap negotiates TLS 1.3.
func TestRunHTTPS_RefusesTLS12(t *testing.T) {
	cert, pool := newHTTPSTestCert(t)
	addr := startHTTPS(t, authServer("tok"), "127.0.0.1:0", cert)
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MaxVersion: tls.VersionTLS12})
	if err == nil {
		v := conn.ConnectionState().Version
		conn.Close()
		t.Errorf("TLS 1.2-capped dial succeeded (version %#x), want a handshake failure", v)
	}

	conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatalf("uncapped dial (control): %v", err)
	}
	defer conn.Close()
	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Errorf("negotiated version = %#x, want TLS 1.3 (%#x)", v, tls.VersionTLS13)
	}
}

// TestRunHTTPS_WebUISecurityHeaders: the WebUI is served over HTTPS with
// the same hardening headers as over plain HTTP, and neither the WebUI nor
// /mcp sends HSTS (it would lock browsers out of a plain listener on the
// same host name).
func TestRunHTTPS_WebUISecurityHeaders(t *testing.T) {
	cert, pool := newHTTPSTestCert(t)
	addr := startHTTPS(t, authServer("tok"), "127.0.0.1:0", cert)
	client := httpsClient(pool)

	resp, err := client.Get(loopbackURL(t, addr, "/"))
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d, want 200", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("Content-Security-Policy = %q, want it to contain default-src 'self'", csp)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Values("Strict-Transport-Security"); len(got) != 0 {
		t.Errorf("GET / sent Strict-Transport-Security %q, want none", got)
	}

	mcpResp := postInitialize(t, client, loopbackURL(t, addr, "/mcp"), "")
	if mcpResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("POST /mcp without token status = %d, want 401", mcpResp.StatusCode)
	}
	if got := mcpResp.Header.Values("Strict-Transport-Security"); len(got) != 0 {
		t.Errorf("POST /mcp sent Strict-Transport-Security %q, want none", got)
	}
}

// TestRunHTTPS_RequiresAuthMiddleware: without the Bearer middleware
// RunHTTPS refuses to start rather than expose /mcp unauthenticated, and
// never reports itself listening.
func TestRunHTTPS_RequiresAuthMiddleware(t *testing.T) {
	cert, _ := newHTTPSTestCert(t)
	s := newServer(context.Background(), nil, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listened := false
	err := s.RunHTTPS(ctx, "127.0.0.1:0", cert, func(string) { listened = true })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "auth") {
		t.Errorf("RunHTTPS without middleware = %v, want an error about authentication", err)
	}
	if listened {
		t.Errorf("RunHTTPS without middleware reported itself listening")
	}
}

// TestRunHTTPS_InvalidAddress: a bind failure is returned, not swallowed.
func TestRunHTTPS_InvalidAddress(t *testing.T) {
	cert, _ := newHTTPSTestCert(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := authServer("tok").RunHTTPS(ctx, "127.0.0.1:-1", cert)
	if err == nil || !strings.Contains(err.Error(), "MCP HTTPS server") {
		t.Errorf("RunHTTPS(127.0.0.1:-1) = %v, want an MCP HTTPS server bind error", err)
	}
}
