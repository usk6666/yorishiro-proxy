package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// proxyModuleScript references the removed "proxy" module inside a hook
// body. Starlark resolves names when the file is compiled, so the load
// fails even though the hook never runs.
const proxyModuleScript = `def h(env):
    proxy.shutdown("x")
    return None

register_hook("http", "on_request", h)
`

// lockedBuffer is an io.Writer safe for concurrent slog writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// initProxyModulePlugin writes proxyModuleScript to a temp dir and runs it
// through InitPluginV2Engine with the given on_error value.
func initProxyModulePlugin(t *testing.T, onError string, logger *slog.Logger) (*pluginv2.Engine, error) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	store, err := flow.NewSQLiteStore(ctx, filepath.Join(dir, "plugin.db"), logger)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	scriptPath := filepath.Join(dir, "uses_proxy.star")
	if err := os.WriteFile(scriptPath, []byte(proxyModuleScript), 0o600); err != nil {
		t.Fatalf("write plugin: %v", err)
	}

	proxyCfg := &config.ProxyConfig{
		Plugins: []pluginv2.PluginConfig{{
			Name:    "uses_proxy",
			Path:    scriptPath,
			OnError: onError,
		}},
	}
	eng, err := InitPluginV2Engine(ctx, store, proxyCfg, logger)
	if eng != nil {
		t.Cleanup(func() { eng.Close() })
	}
	return eng, err
}

func TestInitPluginV2Engine_ProxyModuleRemoved_AbortFailsBoot(t *testing.T) {
	eng, err := initProxyModulePlugin(t, string(pluginv2.OnErrorAbort), testLogger(t))
	if err == nil {
		t.Fatalf("InitPluginV2Engine: want error containing %q, got nil (engine has %d hooks)",
			"undefined: proxy", eng.Registry().Count())
	}
	if !strings.Contains(err.Error(), "undefined: proxy") {
		t.Fatalf("InitPluginV2Engine error = %q, want it to contain %q", err, "undefined: proxy")
	}
	if eng != nil {
		t.Fatalf("InitPluginV2Engine returned a non-nil engine alongside error %v", err)
	}
}

func TestInitPluginV2Engine_ProxyModuleRemoved_SkipWarnsAndBoots(t *testing.T) {
	var buf lockedBuffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Empty OnError is the default, which is "skip".
	eng, err := initProxyModulePlugin(t, "", logger)
	if err != nil {
		t.Fatalf("InitPluginV2Engine: %v", err)
	}
	if eng == nil {
		t.Fatal("InitPluginV2Engine returned nil engine with nil error")
	}
	if n := eng.Registry().Count(); n != 0 {
		t.Errorf("registered hooks = %d, want 0 (plugin should be skipped)", n)
	}
	if n := eng.PluginCount(); n != 0 {
		t.Errorf("loaded plugins = %d, want 0", n)
	}

	found := false
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if rec["level"] != "WARN" || rec["msg"] != "pluginv2: skipping plugin due to load error" {
			continue
		}
		errAttr, _ := rec["error"].(string)
		if strings.Contains(errAttr, "undefined: proxy") {
			found = true
		}
	}
	if !found {
		t.Errorf("no Warn %q with error containing %q; log:\n%s",
			"pluginv2: skipping plugin due to load error", "undefined: proxy", buf.String())
	}
}
