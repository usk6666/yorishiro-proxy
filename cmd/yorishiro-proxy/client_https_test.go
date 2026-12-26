package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcpserver"
)

// isolateClientEnv clears every YP_CLIENT_* connection variable and points
// server.json at a file that does not exist.
func isolateClientEnv(t *testing.T) {
	t.Helper()
	t.Setenv("YP_CLIENT_ADDR", "")
	t.Setenv("YP_CLIENT_TOKEN", "")
	t.Setenv("YP_CLIENT_CA", "")
	dir := t.TempDir()
	restore := mcpserver.SetServerJSONPathForTest(func() (string, error) { return filepath.Join(dir, "server.json"), nil })
	t.Cleanup(restore)
}

func TestParseServerAddr(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		wantScheme   string
		wantHostPort string
		wantErr      string
	}{
		{name: "bare host:port", raw: "127.0.0.1:8080", wantScheme: "http", wantHostPort: "127.0.0.1:8080"},
		{name: "bare ipv6", raw: "[::1]:8080", wantScheme: "http", wantHostPort: "[::1]:8080"},
		{name: "explicit http", raw: "http://h:1", wantScheme: "http", wantHostPort: "h:1"},
		{name: "explicit http trailing slash", raw: "http://h:1/", wantScheme: "http", wantHostPort: "h:1"},
		{name: "https", raw: "https://h:8443", wantScheme: "https", wantHostPort: "h:8443"},
		{name: "https ipv6", raw: "https://[::1]:8443", wantScheme: "https", wantHostPort: "[::1]:8443"},
		{name: "bare without port", raw: "localhost", wantErr: "invalid server address"},
		{name: "unsupported scheme", raw: "ftp://h:1", wantErr: `"ftp"`},
		{name: "https without port", raw: "https://h", wantErr: "port"},
		{name: "https empty port", raw: "https://h:", wantErr: "port"},
		{name: "https with path", raw: "https://h:1/x", wantErr: "path"},
		{name: "https with mcp path", raw: "https://h:1/mcp", wantErr: "path"},
		{name: "https with query", raw: "https://h:1?a=b", wantErr: "query"},
		{name: "https with fragment", raw: "https://h:1#f", wantErr: "fragment"},
		{name: "https with userinfo", raw: "https://u:p@h:1", wantErr: "user"},
		{name: "https without host", raw: "https://:1", wantErr: "host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme, hostport, err := parseServerAddr(tt.raw)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("parseServerAddr(%q) = (%q, %q, nil), want error containing %q", tt.raw, scheme, hostport, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("parseServerAddr(%q) error = %q, want it to contain %q", tt.raw, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseServerAddr(%q): %v", tt.raw, err)
			}
			if scheme != tt.wantScheme || hostport != tt.wantHostPort {
				t.Errorf("parseServerAddr(%q) = (%q, %q), want (%q, %q)", tt.raw, scheme, hostport, tt.wantScheme, tt.wantHostPort)
			}
		})
	}
}

func TestParseServerAddr_UserinfoNotEchoed(t *testing.T) {
	_, _, err := parseServerAddr("https://user:s3cret@h:1")
	if err == nil {
		t.Fatal("parseServerAddr with userinfo succeeded, want error")
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error echoes the password: %q", err)
	}
}

func TestRunClientTool_ServerCA_MissingFile(t *testing.T) {
	isolateClientEnv(t)
	missing := filepath.Join(t.TempDir(), "nope.pem")

	err := runClientTool(context.Background(), "query", []string{
		"--server-addr=https://127.0.0.1:1", "--server-ca=" + missing, "resource=status",
	})
	if err == nil {
		t.Fatal("runClientTool with a missing -server-ca file succeeded, want error")
	}
	for _, want := range []string{"-server-ca", missing, "read"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "connect to MCP server") {
		t.Errorf("error %q came from a dial; the CA file must be checked before any dial", err)
	}
}

func TestRunClientTool_ServerCA_NoCertificates(t *testing.T) {
	keyOnly := filepath.Join(t.TempDir(), "key.pem")
	keyPEM := "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
	if err := os.WriteFile(keyOnly, []byte(keyPEM), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	tests := []struct {
		name     string
		args     []string
		env      string
		wantName string
	}{
		{name: "flag", args: []string{"--server-ca=" + keyOnly}, wantName: "-server-ca"},
		{name: "env", env: keyOnly, wantName: "YP_CLIENT_CA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateClientEnv(t)
			t.Setenv("YP_CLIENT_CA", tt.env)
			args := append([]string{"--server-addr=https://127.0.0.1:1"}, tt.args...)
			args = append(args, "resource=status")
			err := runClientTool(context.Background(), "query", args)
			if err == nil {
				t.Fatal("runClientTool with a certificate-less CA file succeeded, want error")
			}
			for _, want := range []string{tt.wantName, keyOnly, "no valid PEM certificates"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func TestRunClientTool_ServerCA_PlainTarget(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, []byte("unused"), 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	tests := []struct {
		name string
		addr string
		flag bool
	}{
		{name: "bare via flag", addr: "127.0.0.1:1", flag: true},
		{name: "http via flag", addr: "http://127.0.0.1:1", flag: true},
		{name: "bare via env", addr: "127.0.0.1:1"},
		{name: "http via env", addr: "http://127.0.0.1:1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateClientEnv(t)
			args := []string{"--server-addr=" + tt.addr, "resource=status"}
			if tt.flag {
				args = append(args, "--server-ca="+caFile)
			} else {
				t.Setenv("YP_CLIENT_CA", caFile)
			}
			err := runClientTool(context.Background(), "query", args)
			if err == nil {
				t.Fatal("runClientTool with a CA and a plain target succeeded, want error")
			}
			if !strings.Contains(err.Error(), "-server-ca applies only to https:// server addresses") {
				t.Errorf("error = %q, want the https-only CA error", err)
			}
		})
	}
}

func TestRunClientTool_InvalidURLAddr_Error(t *testing.T) {
	isolateClientEnv(t)
	err := runClientTool(context.Background(), "query", []string{"--server-addr=ftp://127.0.0.1:1", "resource=status"})
	if err == nil {
		t.Fatal("runClientTool with ftp:// succeeded, want error")
	}
	if !strings.Contains(err.Error(), `"ftp"`) {
		t.Errorf("error %q does not name the scheme", err)
	}
}

func TestSplitClientToolArgs_ServerCA(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		wantConn     []string
		wantToolArgs []string
	}{
		{
			name:         "space separated",
			args:         []string{"--server-ca", "ca.pem", "resource=status"},
			wantConn:     []string{"--server-ca", "ca.pem"},
			wantToolArgs: []string{"resource=status"},
		},
		{
			name:         "equals",
			args:         []string{"resource=status", "--server-ca=ca.pem"},
			wantConn:     []string{"--server-ca=ca.pem"},
			wantToolArgs: []string{"resource=status"},
		},
		{
			name:         "single dash",
			args:         []string{"-server-ca", "ca.pem"},
			wantConn:     []string{"-server-ca", "ca.pem"},
			wantToolArgs: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotConn, gotTool := splitClientToolArgs(tt.args)
			if !sliceEqual(gotConn, tt.wantConn) {
				t.Errorf("connFlagArgs = %v, want %v", gotConn, tt.wantConn)
			}
			if !sliceEqual(gotTool, tt.wantToolArgs) {
				t.Errorf("toolParamArgs = %v, want %v", gotTool, tt.wantToolArgs)
			}
		})
	}
}

func TestResolveClientConn_ExplicitHTTPScheme_TokenFromServerJSON(t *testing.T) {
	withTempServerJSON(t, []mcpserver.ServerJSON{
		{Addr: "127.0.0.1:8080", Token: "json-token", PID: os.Getpid(), StartedAt: time.Now()},
	})
	t.Setenv("YP_CLIENT_ADDR", "")
	t.Setenv("YP_CLIENT_TOKEN", "")

	for _, addr := range []string{"http://127.0.0.1:8080", "http://127.0.0.1:8080/"} {
		_, token, err := resolveClientConn(addr, "")
		if err != nil {
			t.Fatalf("resolveClientConn(%q): %v", addr, err)
		}
		if token != "json-token" {
			t.Errorf("resolveClientConn(%q) token = %q, want json-token from the matching server.json entry", addr, token)
		}
	}
}

func TestResolveClientConn_HTTPSScheme_NoTokenFromServerJSON(t *testing.T) {
	withTempServerJSON(t, []mcpserver.ServerJSON{
		{Addr: "127.0.0.1:8080", Token: "json-token", PID: os.Getpid(), StartedAt: time.Now()},
	})
	t.Setenv("YP_CLIENT_ADDR", "")
	t.Setenv("YP_CLIENT_TOKEN", "")

	addr, token, err := resolveClientConn("https://127.0.0.1:8080", "")
	if err != nil {
		t.Fatalf("resolveClientConn: %v", err)
	}
	if addr != "https://127.0.0.1:8080" {
		t.Errorf("addr = %q, want https://127.0.0.1:8080", addr)
	}
	if token != "" {
		t.Errorf("token = %q, want empty: server.json describes only the plain listener", token)
	}
}

func TestPrintClientUsage_DescribesHTTPS(t *testing.T) {
	var buf bytes.Buffer
	printClientUsage(&buf)
	out := buf.String()
	for _, want := range []string{"-server-ca", "YP_CLIENT_CA", "https://", "server.json", "HTTPS_PROXY"} {
		if !strings.Contains(out, want) {
			t.Errorf("client usage does not mention %q:\n%s", want, out)
		}
	}
}
