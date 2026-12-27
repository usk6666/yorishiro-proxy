//go:build e2e && !e2e_smoke

package main

// client_https_integration_test.go — USK-1491.
//
// Drives the real CLI entry (runClientTool) against the HTTPS MCP
// listener of a production-wired harness (mcptest.StartHarness with
// MCPHTTPS). The plain HTTP listener is off (HTTPSOnly), so a call that
// succeeds can only have gone over TLS.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

// startHTTPSOnlyHarness boots a harness whose only MCP transport is the
// HTTPS listener and returns it with the https://127.0.0.1:<port> address
// the client is pointed at.
func startHTTPSOnlyHarness(t *testing.T) (*mcptest.Harness, string) {
	t.Helper()
	// Keep the developer's YP_CLIENT_* out of these tests.
	t.Setenv("YP_CLIENT_ADDR", "")
	t.Setenv("YP_CLIENT_TOKEN", "")
	t.Setenv("YP_CLIENT_CA", "")

	h := mcptest.StartHarness(t, mcptest.HarnessOptions{
		MCPHTTPS: &mcptest.HTTPSHarnessOptions{HTTPSOnly: true},
	})
	u, err := url.Parse(h.HTTPSBaseURL)
	if err != nil {
		t.Fatalf("parse harness HTTPSBaseURL %q: %v", h.HTTPSBaseURL, err)
	}
	if h.HTTPSCACertPath == "" {
		t.Fatal("harness HTTPSCACertPath is empty")
	}
	return h, "https://" + u.Host
}

// captureStderr runs fn with os.Stderr redirected and returns what fn
// wrote to it.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	defer func() {
		os.Stderr = orig
	}()
	fn()
	os.Stderr = orig
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

func clientTestCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestE2E_ClientTool_HTTPSWithCAFlag(t *testing.T) {
	h, addr := startHTTPSOnlyHarness(t)

	args := []string{
		"--server-addr=" + addr,
		"--server-ca=" + h.HTTPSCACertPath,
		"--token=" + h.Token,
		"--quiet",
		"resource=status",
	}
	if err := runClientTool(clientTestCtx(t), "query", args); err != nil {
		t.Fatalf("client query over %s with -server-ca: %v", addr, err)
	}
}

func TestE2E_ClientTool_HTTPSWithCAEnv(t *testing.T) {
	h, addr := startHTTPSOnlyHarness(t)
	t.Setenv("YP_CLIENT_ADDR", addr)
	t.Setenv("YP_CLIENT_TOKEN", h.Token)
	t.Setenv("YP_CLIENT_CA", h.HTTPSCACertPath)

	if err := runClientTool(clientTestCtx(t), "query", []string{"--quiet", "resource=status"}); err != nil {
		t.Fatalf("client query over %s with YP_CLIENT_CA: %v", addr, err)
	}
}

// assertTLSVerificationError checks that err is the identifiable TLS
// verification failure, names trusted, and that the "start the server"
// hint was not printed.
func assertTLSVerificationError(t *testing.T, err error, stderr, trusted string) {
	t.Helper()
	if err == nil {
		t.Fatal("runClientTool succeeded, want a TLS verification error")
	}
	var cve *tls.CertificateVerificationError
	if !errors.As(err, &cve) {
		t.Errorf("errors.As(err, *tls.CertificateVerificationError) = false; err = %v", err)
	}
	if !strings.Contains(err.Error(), trusted) {
		t.Errorf("error %q does not name the trusted CA %q", err, trusted)
	}
	if strings.Contains(stderr, "run 'yorishiro-proxy server'") {
		t.Errorf("stderr carries the start-the-server hint on a TLS failure:\n%s", stderr)
	}
}

func TestE2E_ClientTool_HTTPSWrongCA(t *testing.T) {
	h, addr := startHTTPSOnlyHarness(t)
	other := mcptest.NewHTTPSMaterial(t)

	args := []string{
		"--server-addr=" + addr,
		"--server-ca=" + other.CACertPath,
		"--token=" + h.Token,
		"--quiet",
		"resource=status",
	}
	var err error
	stderr := captureStderr(t, func() {
		err = runClientTool(clientTestCtx(t), "query", args)
	})
	assertTLSVerificationError(t, err, stderr, other.CACertPath)
}

func TestE2E_ClientTool_HTTPSSystemPoolRejectsTestCert(t *testing.T) {
	h, addr := startHTTPSOnlyHarness(t)

	args := []string{
		"--server-addr=" + addr,
		"--token=" + h.Token,
		"--quiet",
		"resource=status",
	}
	var err error
	stderr := captureStderr(t, func() {
		err = runClientTool(clientTestCtx(t), "query", args)
	})
	assertTLSVerificationError(t, err, stderr, "system CA pool")
}
