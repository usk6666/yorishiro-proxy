package mcpserver

import (
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/config"
)

// httpsPair writes a certificate / private key pair LoadX509KeyPair accepts
// into dir and returns their paths.
func httpsPair(t *testing.T, dir, name string) (certPath, keyPath string) {
	t.Helper()
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	saveTestCA(t, certPath, keyPath)
	return certPath, keyPath
}

// TestRun_MCPHTTPS_BootRefusals: every invalid HTTPS listener setting is a
// boot error raised before any infrastructure exists — OnBootComplete is
// never reached and neither the DB nor ~/.yorishiro-proxy is created.
func TestRun_MCPHTTPS_BootRefusals(t *testing.T) {
	cases := []struct {
		name string
		// args returns the HTTPS-related Run args; dir is a scratch
		// directory outside the export directory, exportDir is the
		// export directory passed to Run.
		args    func(t *testing.T, dir, exportDir string) []string
		wantSub []string
	}{
		{
			name: "cert without key",
			args: func(t *testing.T, dir, _ string) []string {
				c, _ := httpsPair(t, dir, "a")
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", c}
			},
			wantSub: []string{"must be specified together", "-mcp-https-cert", "-mcp-https-key"},
		},
		{
			name: "key without cert",
			args: func(t *testing.T, dir, _ string) []string {
				_, k := httpsPair(t, dir, "a")
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-key", k}
			},
			wantSub: []string{"must be specified together", "-mcp-https-cert", "-mcp-https-key"},
		},
		{
			name: "addr without cert and key",
			args: func(t *testing.T, _, _ string) []string {
				return []string{"-mcp-https-addr", "0.0.0.0:0"}
			},
			wantSub: []string{"-mcp-https-addr requires -mcp-https-cert and -mcp-https-key"},
		},
		{
			name: "cert and key without addr",
			args: func(t *testing.T, dir, _ string) []string {
				c, k := httpsPair(t, dir, "a")
				return []string{"-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"set without -mcp-https-addr"},
		},
		{
			name: "addr without host",
			args: func(t *testing.T, dir, _ string) []string {
				c, k := httpsPair(t, dir, "a")
				return []string{"-mcp-https-addr", ":8443", "-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"must name a host"},
		},
		{
			name: "nonexistent cert file",
			args: func(t *testing.T, dir, _ string) []string {
				_, k := httpsPair(t, dir, "a")
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", filepath.Join(dir, "missing.crt"), "-mcp-https-key", k}
			},
			wantSub: []string{"load -mcp-https-cert", "missing.crt"},
		},
		{
			name: "cert and key do not match",
			args: func(t *testing.T, dir, _ string) []string {
				c, _ := httpsPair(t, dir, "a")
				_, k := httpsPair(t, dir, "b")
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"load -mcp-https-cert", "does not match"},
		},
		{
			name: "HTTPS only without an explicit token",
			args: func(t *testing.T, dir, _ string) []string {
				c, k := httpsPair(t, dir, "a")
				return []string{"-no-http-mcp", "-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"-mcp-http-token", "server.json"},
		},
		{
			name: "export directory contains the HTTPS key",
			args: func(t *testing.T, dir, exportDir string) []string {
				c, _ := httpsPair(t, dir, "a")
				// Overwrite a key slot inside the export directory with a
				// key matching c, so only the isolation check can refuse.
				k := filepath.Join(exportDir, "a.key")
				data, err := os.ReadFile(filepath.Join(dir, "a.key"))
				if err != nil {
					t.Fatalf("read key: %v", err)
				}
				writeFile(t, k, string(data))
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"export directory", "-mcp-https-key", "a.key"},
		},
		{
			name: "export directory contains the HTTPS cert",
			args: func(t *testing.T, dir, exportDir string) []string {
				c, k := httpsPair(t, exportDir, "a")
				return []string{"-mcp-https-addr", "127.0.0.1:0", "-mcp-https-cert", c, "-mcp-https-key", k}
			},
			wantSub: []string{"export directory", "-mcp-https-cert"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := sandboxBootEnv(t)
			work := t.TempDir()
			dbPath := filepath.Join(work, "flows.db")
			exportDir := mkdir(t, filepath.Join(t.TempDir(), "exports"))

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			fs := flag.NewFlagSet("mcp-https-refusal", flag.ContinueOnError)
			fs.SetOutput(discardWriter{})

			errBooted := errors.New("boot completed")
			var hookCalls atomic.Int32
			args := append([]string{
				"-db", dbPath,
				"-ca-ephemeral",
				"-export-dir", exportDir,
				"-mcp-http-addr", "127.0.0.1:0",
				"-log-level", "error",
			}, tc.args(t, work, exportDir)...)
			err := Run(ctx, fs, args, RunOptions{
				Version: "test",
				OnBootComplete: func() error {
					hookCalls.Add(1)
					return errBooted
				},
				OnHTTPListening:  func(string) { cancel() },
				OnHTTPSListening: func(string) { cancel() },
			})
			if err == nil || errors.Is(err, errBooted) {
				t.Fatalf("Run error = %v, want a boot refusal", err)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("Run error %q does not contain %q", err, sub)
				}
			}
			if got := hookCalls.Load(); got != 0 {
				t.Errorf("OnBootComplete reached %d times despite the refusal", got)
			}
			for _, p := range []string{dbPath, filepath.Join(home, ".yorishiro-proxy")} {
				if _, statErr := os.Lstat(p); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("refused boot left %s on disk (stat err = %v)", p, statErr)
				}
			}
		})
	}
}

// TestRun_MCPHTTPS_ValidConfigBoots is the positive control for the
// refusals above: the same flags with a valid pair (and, for HTTPS only,
// an explicit token) pass every boot check.
func TestRun_MCPHTTPS_ValidConfigBoots(t *testing.T) {
	cases := []struct {
		name  string
		extra []string
	}{
		{name: "alongside plain HTTP", extra: []string{"-mcp-https-addr", "0.0.0.0:0"}},
		{name: "HTTPS only with token", extra: []string{"-no-http-mcp", "-mcp-http-token", "tok", "-mcp-https-addr", "127.0.0.1:0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sandboxBootEnv(t)
			work := t.TempDir()
			c, k := httpsPair(t, work, "a")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			fs := flag.NewFlagSet("mcp-https-valid", flag.ContinueOnError)
			fs.SetOutput(discardWriter{})
			errBooted := errors.New("boot completed")
			args := append([]string{
				"-db", filepath.Join(work, "flows.db"),
				"-ca-ephemeral",
				"-export-dir", mkdir(t, filepath.Join(work, "exports")),
				"-log-level", "error",
				"-mcp-https-cert", c, "-mcp-https-key", k,
			}, tc.extra...)
			err := Run(ctx, fs, args, RunOptions{
				Version:          "test",
				OnBootComplete:   func() error { return errBooted },
				OnHTTPListening:  func(string) { cancel() },
				OnHTTPSListening: func(string) { cancel() },
			})
			if !errors.Is(err, errBooted) {
				t.Errorf("Run error = %v, want boot to complete", err)
			}
		})
	}
}

// TestRun_PlainHTTPStaysLoopbackWithHTTPS: configuring the HTTPS listener
// does not relax the plain listener — a non-loopback -mcp-http-addr still
// stops the server.
func TestRun_PlainHTTPStaysLoopbackWithHTTPS(t *testing.T) {
	sandboxBootEnv(t)
	work := t.TempDir()
	c, k := httpsPair(t, work, "a")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fs := flag.NewFlagSet("mcp-https-plain-loopback", flag.ContinueOnError)
	fs.SetOutput(discardWriter{})
	err := Run(ctx, fs, []string{
		"-db", filepath.Join(work, "flows.db"),
		"-ca-ephemeral",
		"-export-dir", mkdir(t, filepath.Join(work, "exports")),
		"-log-level", "error",
		"-mcp-http-addr", "0.0.0.0:0",
		"-mcp-http-token", "tok",
		"-mcp-https-addr", "127.0.0.1:0",
		"-mcp-https-cert", c, "-mcp-https-key", k,
	}, RunOptions{
		Version:         "test",
		OnHTTPListening: func(string) { cancel() },
	})
	if ctx.Err() != nil {
		t.Fatalf("Run did not return on its own (ctx err = %v, Run err = %v)", ctx.Err(), err)
	}
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("Run error = %v, want the plain listener's loopback refusal", err)
	}
}

// TestMCPHTTPSFlags_ParseAndEnvFallback covers the flag -> Config path for
// the three HTTPS listener settings: YP_MCP_HTTPS_* apply when the flag is
// absent, and a flag wins over its env var.
func TestMCPHTTPSFlags_ParseAndEnvFallback(t *testing.T) {
	type triple struct{ addr, cert, key string }
	tests := []struct {
		name string
		env  triple
		args []string
		want triple
	}{
		{name: "unset"},
		{name: "flags", args: []string{"-mcp-https-addr", "0.0.0.0:8443", "-mcp-https-cert", "/c.pem", "-mcp-https-key", "/k.pem"},
			want: triple{"0.0.0.0:8443", "/c.pem", "/k.pem"}},
		{name: "env fallback", env: triple{"192.0.2.1:8443", "/env.crt", "/env.key"},
			want: triple{"192.0.2.1:8443", "/env.crt", "/env.key"}},
		{name: "flag wins over env", env: triple{"192.0.2.1:8443", "/env.crt", "/env.key"},
			args: []string{"-mcp-https-addr", "0.0.0.0:9443", "-mcp-https-key", "/flag.key"},
			want: triple{"0.0.0.0:9443", "/env.crt", "/flag.key"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("YP_MCP_HTTPS_ADDR", tt.env.addr)
			t.Setenv("YP_MCP_HTTPS_CERT", tt.env.cert)
			t.Setenv("YP_MCP_HTTPS_KEY", tt.env.key)
			fs := flag.NewFlagSet("mcp-https", flag.ContinueOnError)
			fs.SetOutput(discardWriter{})
			cfg := config.Default()
			registerFlags(fs, cfg)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			ApplyEnvFallback(fs)
			got := triple{cfg.MCPHTTPSAddr, cfg.MCPHTTPSCertPath, cfg.MCPHTTPSKeyPath}
			if got != tt.want {
				t.Errorf("(addr, cert, key) = %+v, want %+v", got, tt.want)
			}
		})
	}
	for flagName, env := range map[string]string{
		"mcp-https-addr": "YP_MCP_HTTPS_ADDR",
		"mcp-https-cert": "YP_MCP_HTTPS_CERT",
		"mcp-https-key":  "YP_MCP_HTTPS_KEY",
	} {
		if got := EnvVarMap[flagName]; got != env {
			t.Errorf("EnvVarMap[%q] = %q, want %s", flagName, got, env)
		}
	}
}
