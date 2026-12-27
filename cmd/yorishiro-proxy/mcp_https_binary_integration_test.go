//go:build e2e && !e2e_smoke

// The HTTPS MCP listener configured entirely through YP_* environment
// variables of the production binary (config -> runtime).
package main_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func TestE2E_Binary_MCPHTTPSFromEnv(t *testing.T) {
	binary := buildBinary(t)
	material := mcptest.NewHTTPSMaterial(t)
	port := pickFreeBinaryPort(t)
	token := "binary-https-token-0123456789abcdef"
	dir := t.TempDir()

	cmd := exec.Command(binary, "server",
		"-db", filepath.Join(dir, "https.db"),
		"-ca-ephemeral",
		"-log-level", "error",
	)
	cmd.Env = append(binaryChildEnv(t.TempDir()),
		"YP_NO_HTTP_MCP=true",
		"YP_MCP_HTTP_TOKEN="+token,
		"YP_MCP_HTTPS_ADDR="+net.JoinHostPort("0.0.0.0", strconv.Itoa(port)),
		"YP_MCP_HTTPS_CERT="+material.CertPath,
		"YP_MCP_HTTPS_KEY="+material.KeyPath,
	)
	var stderrBuf bytes.Buffer
	var stderrMu sync.Mutex
	cmd.Stderr = newLockedBuffer(&stderrBuf, &stderrMu)
	stderr := func() string {
		stderrMu.Lock()
		defer stderrMu.Unlock()
		return stderrBuf.String()
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Kill()
		<-exited
	}()

	loopback := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(binaryBootTimeout)
	for !waitForListener(loopback, 200*time.Millisecond) {
		select {
		case err := <-exited:
			exited <- err // let the deferred cleanup's receive return
			t.Fatalf("binary exited before serving HTTPS MCP on %s: %v; stderr:\n%s", loopback, err, stderr())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("binary did not serve HTTPS MCP on %s within %v; stderr:\n%s", loopback, binaryBootTimeout, stderr())
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &bearerTransport{token: token, base: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: material.RootCAs},
			ForceAttemptHTTP2: true,
		}},
	}
	client := gomcp.NewClient(&gomcp.Implementation{Name: "binary-https", Version: "0"}, nil)
	cs, err := client.Connect(ctx, &gomcp.StreamableClientTransport{
		Endpoint:   "https://" + loopback + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("connect over HTTPS: %v\nstderr:\n%s", err, stderr())
	}
	defer cs.Close()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list over HTTPS: %v", err)
	}
	names := make([]string, 0, len(tools.Tools))
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Contains(names, "query") {
		t.Errorf("tools/list over HTTPS = %v, want query among them", names)
	}
	res, err := cs.CallTool(ctx, &gomcp.CallToolParams{Name: "query", Arguments: map[string]any{"resource": "status"}})
	if err != nil || res.IsError {
		t.Errorf("tools/call query over HTTPS: err = %v isError = %v text = %q", err, res != nil && res.IsError, stdioText(res))
	}
}
