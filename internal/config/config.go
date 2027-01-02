package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// validLogLevels lists the accepted log level strings.
var validLogLevels = map[string]bool{
	"debug": true,
	"info":  true,
	"warn":  true,
	"error": true,
}

// Validate checks the Config fields for invalid values and returns an error
// describing the first problem found. It should be called after flag parsing
// and environment variable resolution, before initializing dependent components.
func (c *Config) Validate() error {
	if c.MaxConnections < 1 {
		return fmt.Errorf("max_connections must be >= 1, got %d", c.MaxConnections)
	}
	if c.PeekTimeout <= 0 {
		return fmt.Errorf("peek_timeout must be > 0, got %s", c.PeekTimeout)
	}
	if err := c.validateLogging(); err != nil {
		return err
	}
	if err := validateTLSFingerprintField(c.TLSFingerprint); err != nil {
		return err
	}
	if c.RetentionMaxFlows < 0 {
		return fmt.Errorf("retention_max_flows must be >= 0, got %d", c.RetentionMaxFlows)
	}
	if c.RetentionMaxAge < 0 {
		return fmt.Errorf("retention_max_age must be >= 0, got %s", c.RetentionMaxAge)
	}
	if c.CleanupInterval < 0 {
		return fmt.Errorf("cleanup_interval must be >= 0, got %s", c.CleanupInterval)
	}
	if err := c.validateBodySpill(); err != nil {
		return err
	}
	if err := c.validateMaxRawCaptureSize(); err != nil {
		return err
	}
	if err := c.validateExportDir(); err != nil {
		return err
	}
	if err := c.validateMCPTools(); err != nil {
		return err
	}
	return c.validateMCPHTTPS()
}

// validateExportDir checks an operator-supplied ExportDir: it must exist
// and be a directory (sibling of the body_spill_dir check). An empty value
// selects DefaultExportDir(), which the server creates on demand, so it
// skips the filesystem checks.
func (c *Config) validateExportDir() error {
	if c.ExportDir == "" {
		return nil
	}
	fi, err := os.Stat(c.ExportDir)
	if err != nil {
		return fmt.Errorf("export_dir %q does not exist (create it, or omit -export-dir / YP_EXPORT_DIR to use the default): %w", c.ExportDir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("export_dir %q is not a directory", c.ExportDir)
	}
	return nil
}

// validateLogging checks the log level / log format enums. Both accept the
// empty string (meaning "use the default") and compare case-insensitively.
// Extracted from Validate to keep that function under the gocyclo threshold.
func (c *Config) validateLogging() error {
	if c.LogLevel != "" && !validLogLevels[strings.ToLower(c.LogLevel)] {
		return fmt.Errorf("invalid log level: %q (must be debug, info, warn, or error)", c.LogLevel)
	}
	if lf := strings.ToLower(c.LogFormat); lf != "" && lf != "text" && lf != "json" {
		return fmt.Errorf("invalid log format: %q (must be text or json)", c.LogFormat)
	}
	return nil
}

// validateMaxRawCaptureSize enforces the same shape as validateBodySpill's
// numeric bound: zero means "use default", negative is rejected, and the
// value must not exceed MaxBodySize (the absolute body cap).
func (c *Config) validateMaxRawCaptureSize() error {
	if c.MaxRawCaptureSize < 0 {
		return fmt.Errorf("max_raw_capture_size must be >= 0, got %d", c.MaxRawCaptureSize)
	}
	if c.MaxRawCaptureSize > MaxBodySize {
		return fmt.Errorf("max_raw_capture_size (%d) must be <= MaxBodySize (%d)", c.MaxRawCaptureSize, MaxBodySize)
	}
	return nil
}

// validateBodySpill checks BodySpillDir (existence, is-dir, writable) and
// BodySpillThreshold (non-negative, <= MaxBodySize). An empty BodySpillDir
// is treated as "use os.TempDir()" and skips filesystem checks.
func (c *Config) validateBodySpill() error {
	if c.BodySpillDir != "" {
		fi, err := os.Stat(c.BodySpillDir)
		if err != nil {
			return fmt.Errorf("body_spill_dir %q does not exist: %w", c.BodySpillDir, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("body_spill_dir %q is not a directory", c.BodySpillDir)
		}
		tmp, err := os.CreateTemp(c.BodySpillDir, BodySpillPrefix+"validate-*")
		if err != nil {
			return fmt.Errorf("body_spill_dir %q is not writable: %w", c.BodySpillDir, err)
		}
		// Close before Remove so the unlink succeeds on Windows, where
		// os.Remove fails on files with open handles. Matches the pattern in
		// internal/selfupdate/updater.go (checkWritePermission).
		name := tmp.Name()
		tmp.Close()
		os.Remove(name)
	}
	if c.BodySpillThreshold < 0 {
		return fmt.Errorf("body_spill_threshold must be >= 0, got %d", c.BodySpillThreshold)
	}
	if c.BodySpillThreshold > MaxBodySize {
		return fmt.Errorf("body_spill_threshold (%d) must be <= MaxBodySize (%d)", c.BodySpillThreshold, MaxBodySize)
	}
	return nil
}

// Config holds the application configuration.
type Config struct {
	// ListenAddr is the TCP address the proxy listens on.
	ListenAddr string `json:"listen_addr"`

	// MCPAddr is the address the MCP server listens on.
	MCPAddr string `json:"mcp_addr"`

	// MCPHTTPAddr is the address the MCP Streamable HTTP server listens on.
	// When set, an HTTP transport is started in addition to stdio.
	// Can also be set via YP_MCP_HTTP_ADDR environment variable.
	MCPHTTPAddr string `json:"mcp_http_addr"`

	// MCPHTTPToken is the Bearer token for authenticating MCP Streamable HTTP
	// requests. When empty, a random token is generated at startup and logged
	// to stderr. Can also be set via YP_MCP_HTTP_TOKEN environment variable.
	// CLI flag: -mcp-http-token
	MCPHTTPToken string `json:"-"`

	// MCPHTTPSAddr is the listen address of the HTTPS MCP listener. Empty
	// (the default) leaves it off. Unlike MCPHTTPAddr it may be a
	// non-loopback address (e.g. "0.0.0.0:8443"), because the connection is
	// TLS 1.3 and /mcp still requires the Bearer token (MCPHTTPToken).
	// Startup-only: no MCP tool changes it.
	// CLI flag: -mcp-https-addr, env: YP_MCP_HTTPS_ADDR.
	MCPHTTPSAddr string `json:"-"`

	// MCPHTTPSCertPath is the PEM certificate (chain) file the HTTPS MCP
	// listener serves. Required together with MCPHTTPSKeyPath when
	// MCPHTTPSAddr is set.
	// CLI flag: -mcp-https-cert, env: YP_MCP_HTTPS_CERT.
	MCPHTTPSCertPath string `json:"-"`

	// MCPHTTPSKeyPath is the PEM private key file matching
	// MCPHTTPSCertPath.
	// CLI flag: -mcp-https-key, env: YP_MCP_HTTPS_KEY.
	MCPHTTPSKeyPath string `json:"-"`

	// CAKeyPath is the path to the CA private key file.
	CAKeyPath string `json:"ca_key_path"`

	// CACertPath is the path to the CA certificate file.
	CACertPath string `json:"ca_cert_path"`

	// DBPath is the path to the SQLite database file.
	DBPath string `json:"db_path"`

	// LogLevel is the minimum log level: debug, info, warn, error.
	LogLevel string `json:"log_level"`

	// LogFormat is the log output format: text, json.
	LogFormat string `json:"log_format"`

	// LogFile is the log output file path. Empty means stderr.
	LogFile string `json:"log_file"`

	// PeekTimeout is the timeout for protocol detection on new connections.
	PeekTimeout time.Duration `json:"peek_timeout"`

	// MaxConnections is the maximum number of concurrent proxy connections.
	MaxConnections int `json:"max_connections"`

	// MaxConcurrentStreams caps the per-connection HTTP/2 stream
	// concurrency advertised to clients via SETTINGS_MAX_CONCURRENT_STREAMS
	// (USK-862). Zero means "use the H2 layer's compile-time default"
	// (currently 500; see internal/layer/http2/connstate.go
	// defaultMaxConcurrentStreams) — defining the default in a single
	// place avoids drift between the config layer and the Layer. Positive
	// values are threaded to connector.BuildConfig.MaxConcurrentStreams
	// and applied via http2.WithMaxConcurrentStreams on the client-facing
	// (ServerRole) Layer; the outbound (upstream / ClientRole) Layer
	// continues to honour the peer's advertised limit. Validation rejects
	// negatives; there is no explicit upper bound at the config layer
	// (mirrors MaxConnections).
	MaxConcurrentStreams uint32 `json:"max_concurrent_streams,omitempty"`

	// InsecureSkipVerify disables TLS certificate verification for upstream
	// connections. This is useful when the target uses self-signed or expired
	// certificates, such as during vulnerability assessments.
	// WARNING: Enabling this option disables security checks on upstream TLS.
	InsecureSkipVerify bool `json:"insecure_skip_verify"`

	// RetentionMaxFlows is the maximum number of flows to retain.
	// 0 means unlimited (default).
	RetentionMaxFlows int `json:"retention_max_flows"`

	// RetentionMaxAge is the maximum age of flows to retain.
	// 0 means unlimited (default).
	RetentionMaxAge time.Duration `json:"retention_max_age"`

	// CleanupInterval is the interval between automatic cleanup runs.
	// 0 disables automatic cleanup. Default: 1h.
	CleanupInterval time.Duration `json:"cleanup_interval"`

	// TLSPassthrough is a list of domain patterns that should bypass TLS
	// interception (MITM). Supported formats:
	//   - Exact match: "example.com"
	//   - Wildcard: "*.example.com" (matches any subdomain)
	TLSPassthrough []string `json:"tls_passthrough"`

	// TLSFingerprint selects the TLS ClientHello fingerprint profile for
	// upstream HTTPS connections. A browser name makes the proxy mimic that
	// browser's TLS fingerprint with uTLS, evading JA3/JA4-based bot
	// detection. Valid values: "none" (default: standard crypto/tls, and
	// HTTP/2 pseudo-headers in the order the client sent them), "firefox",
	// "chrome", "safari", "edge", "random".
	// Empty or unset resolves to "none" (see config.ResolveTLSFingerprint,
	// USK-1013 / USK-1438); name a browser to opt in to spoofing.
	TLSFingerprint string `json:"tls_fingerprint"`

	// ClientCertPath is the path to the PEM-encoded client certificate file
	// for mTLS authentication with upstream servers (global default).
	ClientCertPath string `json:"client_cert"`

	// ClientKeyPath is the path to the PEM-encoded client private key file
	// for mTLS authentication with upstream servers (global default).
	ClientKeyPath string `json:"client_key"`

	// CAEphemeral forces in-memory-only CA generation with no file persistence.
	// When true, a new CA is generated on each startup.
	CAEphemeral bool `json:"ca_ephemeral"`

	// CADataDir overrides the default CA data directory (~/.yorishiro-proxy/ca/).
	// Used for testing; excluded from JSON serialization.
	CADataDir string `json:"-"`

	// UIDir is an optional filesystem path for WebUI static files.
	// When set, static files are served from this directory instead of
	// the embedded defaults. Excluded from JSON serialization.
	// CLI flag: -ui-dir, env: YP_UI_DIR.
	UIDir string `json:"-"`

	// ExportDir is the directory that confines every server-side file read
	// and write performed by the MCP manage tool's export_flows /
	// import_flows actions (USK-1127). Relative output_path / input_path
	// values resolve against it; paths outside it are rejected. Empty means
	// DefaultExportDir() (~/.yorishiro-proxy/exports/). Operator-only: it is
	// not reachable from any MCP tool. Excluded from JSON serialization.
	// CLI flag: -export-dir, env: YP_EXPORT_DIR.
	ExportDir string `json:"-"`

	// MCPTools is the allowlist of MCP tools the server exposes (USK-1120).
	// nil (the default) exposes every tool. When set, only the named tools
	// are registered: the rest are absent from tools/list and a tools/call
	// to one fails as an unknown tool, on stdio and HTTP alike. Validate
	// checks the shape (no empty element); the MCP server checks at boot
	// that every name is a real tool. Startup-only: no MCP tool changes it.
	// Excluded from JSON serialization.
	// CLI flag: -mcp-tools (comma-separated), env: YP_MCP_TOOLS.
	MCPTools []string `json:"-"`

	// SafetyFilterEnabled controls whether the SafetyFilter engine is active.
	// This can be set via CLI flag (-safety-filter) or environment variable
	// (YP_SAFETY_FILTER_ENABLED). When explicitly set, it overrides the config
	// file's safety_filter.enabled value.
	// CLI flag: -safety-filter, env: YP_SAFETY_FILTER_ENABLED.
	SafetyFilterEnabled *bool `json:"-"`

	// BodySpillDir is the directory used for temp files storing bodies that
	// exceed BodySpillThreshold. Empty means os.TempDir().
	BodySpillDir string `json:"body_spill_dir,omitempty"`

	// BodySpillThreshold is the size threshold above which bodies spill to disk.
	// Zero means 10<<20 (10 MiB). Must be <= MaxBodySize.
	BodySpillThreshold int64 `json:"body_spill_threshold,omitempty"`

	// MaxRawCaptureSize caps the per-message HTTP/1.x raw-bytes capture in
	// memory mode (header section + body capture when body spill is not
	// active). Zero means DefaultMaxRawCaptureSize (2 MiB). Must be
	// <= MaxBodySize.
	//
	// Spill-mode interaction (USK-769 / USK-772): when body spill promotes
	// the capture sink to a disk-backed BodyBuffer, the cap moves to the
	// spill MaxSize (= MaxBodySize) and this knob no longer bounds body
	// bytes. Header capture remains bounded by this knob in both modes.
	MaxRawCaptureSize int64 `json:"max_raw_capture_size,omitempty"`
}

// Default returns a Config with sensible defaults.
func Default() *Config {
	return &Config{
		ListenAddr:      "127.0.0.1:8080",
		MCPAddr:         ":3000",
		DBPath:          DefaultDBPath(),
		LogLevel:        "info",
		LogFormat:       "text",
		PeekTimeout:     30 * time.Second,
		MaxConnections:  DefaultMaxConnections,
		CleanupInterval: time.Hour,
	}
}

// DefaultDBPath returns the default SQLite database path: ~/.yorishiro-proxy/yorishiro.db.
// If the user's home directory cannot be resolved, it falls back to ./yorishiro.db.
func DefaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "yorishiro.db"
	}
	return filepath.Join(home, ".yorishiro-proxy", "yorishiro.db")
}

// DefaultExportDir returns the default export directory confining manage
// export_flows / import_flows file paths (USK-1127):
// ~/.yorishiro-proxy/exports, beside the default DB and the persisted CA.
// If the user's home directory cannot be resolved, it falls back to
// ./.yorishiro-proxy/exports (mirroring cert.DefaultCADir).
func DefaultExportDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".yorishiro-proxy", "exports")
	}
	return filepath.Join(home, ".yorishiro-proxy", "exports")
}

// EnsureDBDir creates the parent directory of the given database path if it does
// not already exist, using permission mode 0700. This is a no-op when the
// directory already exists.
func EnsureDBDir(dbPath string) error {
	dir := filepath.Dir(dbPath)
	return os.MkdirAll(dir, 0700)
}

// ResolveDBPath applies smart resolution to the given -db flag value:
//
//   - Absolute path (/path/to/db.db): used as-is.
//   - Project name (my-project): resolved to ~/.yorishiro-proxy/my-project.db.
//     A project name has no extension and no path separator.
//   - Relative path with extension (./data.db, subdir/data.db): used as CWD-relative
//     for backward compatibility.
//
// An empty value returns DefaultDBPath(). An error is returned if the value
// looks like a project name but contains invalid characters.
func ResolveDBPath(value string) (string, error) {
	if value == "" {
		return DefaultDBPath(), nil
	}

	// Absolute path: use as-is.
	if filepath.IsAbs(value) {
		return value, nil
	}

	// Check whether the value looks like a bare project name:
	// no file extension AND no path separator.
	ext := filepath.Ext(value)
	hasPathSep := strings.ContainsAny(value, `/\`)

	if ext == "" && !hasPathSep {
		// Validate project name characters.
		if err := validateProjectName(value); err != nil {
			return "", err
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve project DB path: %w", err)
		}
		return filepath.Join(home, ".yorishiro-proxy", value+".db"), nil
	}

	// Otherwise treat as a CWD-relative path (backward compatible).
	return value, nil
}

// DefaultTLSFingerprint is the upstream TLS ClientHello fingerprint profile
// used when neither the proxy config nor the top-level config selects one.
// "none" is the default (USK-1438): the upstream TLS is the standard
// crypto/tls stack and the HTTP/2 request pseudo-headers keep the order the
// client sent them, so the proxy adds no fingerprint of its own. A browser
// identity ("firefox", "chrome", ...) is an explicit opt-in; "firefox" keeps
// the camoufox pairing (M47/M48) coherent, pseudo-header order included.
const DefaultTLSFingerprint = "none"

// ResolveTLSFingerprint returns the fingerprint *identity* the proxy claims
// for upstream connections, applying the precedence:
//
//  1. proxyCfg.TLSFingerprint (per-listener config / `-tls-fingerprint` flag)
//  2. cfg.TLSFingerprint (top-level config; pass a nil cfg to skip this tier
//     and preserve the live-dial path's proxyCfg-only contract)
//  3. DefaultTLSFingerprint ("none")
//
// The returned value is identity-preserving: the opt-out sentinel "none" is
// returned verbatim rather than flattened to "", so the reporting surfaces
// (query config / configure results) can distinguish "operator explicitly
// opted out" from "nothing configured". The HTTP/2 send-shape selection is
// only sentinel-tolerant — it accepts the raw identity and maps both "none"
// and "" to the same shape (default SETTINGS, the client's pseudo-header
// order). Mapping the sentinel to the uTLS parrot name
// is the separate job of UTLSProfileFor, which must be applied at the dial
// seam.
//
// This is the single source of truth for the default (USK-1013, USK-1438);
// call it from every boot-time fingerprint resolution site.
func ResolveTLSFingerprint(cfg *Config, proxyCfg *ProxyConfig) string {
	fingerprint := ""
	if proxyCfg != nil && proxyCfg.TLSFingerprint != "" {
		fingerprint = proxyCfg.TLSFingerprint
	} else if cfg != nil && cfg.TLSFingerprint != "" {
		fingerprint = cfg.TLSFingerprint
	}
	if fingerprint == "" {
		fingerprint = DefaultTLSFingerprint
	}
	return fingerprint
}

// UTLSProfileFor maps a fingerprint identity to the uTLS parrot profile name
// the dial path should instantiate. The opt-out sentinel "none"
// (case-insensitive, surrounding whitespace trimmed) maps to "", which every
// dial seam reads as "use the standard crypto/tls stack, no uTLS spoofing".
// Every other value — including "" itself — passes through unchanged so the
// downstream profile lookup keeps its fail-hard-on-typo property: a
// misspelled "firefx" must error loudly rather than silently degrade to a
// Go-native ClientHello (USK-1021).
//
// This is the single source of truth for the "none" escape hatch. Apply it at
// the uTLS-profile consumption seam only; the identity carried through config,
// runtime overrides, and reporting stays unresolved.
func UTLSProfileFor(fingerprint string) string {
	if strings.EqualFold(strings.TrimSpace(fingerprint), "none") {
		return ""
	}
	return fingerprint
}

// tlsFingerprintNames lists the accepted tls_fingerprint identity values in
// documentation order. Five name a uTLS parrot profile; "none" is the opt-out
// sentinel that UTLSProfileFor resolves to "" at the dial seam.
var tlsFingerprintNames = []string{"chrome", "firefox", "safari", "edge", "random", "none"}

// validTLSFingerprints is the lookup set derived from tlsFingerprintNames.
var validTLSFingerprints = func() map[string]bool {
	m := make(map[string]bool, len(tlsFingerprintNames))
	for _, name := range tlsFingerprintNames {
		m[name] = true
	}
	return m
}()

// ValidTLSFingerprint reports whether fingerprint names one of the six
// accepted TLS fingerprint identities. The comparison is case-insensitive
// with surrounding whitespace trimmed — the same normalization every
// consumption seam already applies (UTLSProfileFor, tlslayer.clientUTLS,
// transport.ParseBrowserProfile, http2.resolveH2Fingerprint) — so a spelling
// this predicate accepts is a spelling that works coherently end to end.
//
// The empty string reports false. Whether "unset" is acceptable is a
// per-entry-point policy rather than a property of the vocabulary: the
// file-config validators treat "" as "unset → DefaultTLSFingerprint" and skip
// the check, while the `-tls-fingerprint` CLI flag and the MCP proxy_start /
// configure tools only reach this predicate for an explicit override.
//
// This is the single source of truth for the fingerprint vocabulary
// (USK-1032); it validates only. File-config validation must not write the
// normalized spelling back into ProxyConfig.TLSFingerprint: the stored
// identity stays verbatim so ResolveTLSFingerprint / UTLSProfileFor observe
// the operator's exact bytes (USK-1021).
func ValidTLSFingerprint(fingerprint string) bool {
	return validTLSFingerprints[strings.ToLower(strings.TrimSpace(fingerprint))]
}

// TLSFingerprintNamesList returns the accepted tls_fingerprint values joined
// with ", " for use in error messages. Stable documentation order so the
// config-file, CLI-flag, and MCP-tool surfaces all enumerate the same list.
func TLSFingerprintNamesList() string {
	return strings.Join(tlsFingerprintNames, ", ")
}

// validateTLSFingerprintField checks a tls_fingerprint config-file field.
// An empty value is accepted: it is the documented "unset" spelling that
// ResolveTLSFingerprint maps to DefaultTLSFingerprint. The value is never
// rewritten — see ValidTLSFingerprint.
func validateTLSFingerprintField(fingerprint string) error {
	if fingerprint == "" {
		return nil
	}
	if !ValidTLSFingerprint(fingerprint) {
		return fmt.Errorf("tls_fingerprint %q is not valid (expected %s)", fingerprint, TLSFingerprintNamesList())
	}
	return nil
}

// validateProjectName checks that a project name contains only safe characters.
// Allowed characters: alphanumeric, hyphen, underscore, and dot (but not leading dot
// or "." / ".." which are path traversals).
func validateProjectName(name string) error {
	if name == "" {
		return fmt.Errorf("project name must not be empty")
	}

	// Reject path traversal patterns.
	if name == "." || name == ".." {
		return fmt.Errorf("invalid project name %q: path traversal not allowed", name)
	}

	// Reject names starting with a dot (hidden files).
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid project name %q: must not start with a dot", name)
	}

	// Reject names containing ".." anywhere (traversal sequences like "foo..bar").
	if strings.Contains(name, "..") {
		return fmt.Errorf("invalid project name %q: must not contain \"..\"", name)
	}

	for _, r := range name {
		if !isValidProjectNameRune(r) {
			return fmt.Errorf("invalid project name %q: character %q is not allowed", name, string(r))
		}
	}

	return nil
}

// isValidProjectNameRune returns true if the rune is allowed in a project name.
// Allowed: ASCII letters, digits, hyphen, underscore, dot.
func isValidProjectNameRune(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '-' || r == '_' || r == '.'
}

// ForwardConfig holds the configuration for a single TCP forward entry.
// It specifies the upstream target address and optional protocol/TLS hints
// for L7 parsing on forwarded connections.
//
// # TLS vs UpstreamTLS semantics
//
// TLS and UpstreamTLS are independent boolean fields that control two
// separate concerns and are never inferred from Target's scheme or port:
//
//   - TLS: client-side TLS MITM termination on the forwarded listen port.
//     When true, the proxy presents a dynamically-issued certificate to the
//     local client and terminates TLS before applying L7 parsing.
//   - UpstreamTLS: upstream-dial TLS encryption to Target.
//     When true, the proxy wraps the upstream-direction connection in TLS
//     (with TLS fingerprint / SNI / verify settings from the global config)
//     before forwarding bytes / L7 messages.
//
// The four combinations and their typical scenarios:
//
//	| TLS   | UpstreamTLS | Client wire | Upstream wire | Typical use case                              |
//	|-------|-------------|-------------|---------------|-----------------------------------------------|
//	| false | false       | plaintext   | plaintext     | Raw L4/L7 forwarding (default; USK-711)       |
//	| true  | false       | TLS         | plaintext     | TLS termination only (downstream offload)     |
//	| false | true        | plaintext   | TLS           | Plaintext client → TLS-only upstream          |
//	| true  | true        | TLS         | TLS           | Full MITM: terminate then re-encrypt upstream |
//
// Both fields default to false, which preserves the existing raw-forward
// behavior. Target's scheme/port are advisory only; they do not change the
// effective TLS / UpstreamTLS values.
//
// Upstream TLS certificate verification defaults to the global
// Config.InsecureSkipVerify setting; a per-entry
// UpstreamInsecureSkipVerify (*bool, nil/true/false) overrides that global
// when set (USK-918). The override is scoped to the tcp_forwards entry and
// is independent of the CONNECT-MITM tls_passthrough path.
type ForwardConfig struct {
	// Target is the upstream address (e.g. "api.example.com:50051").
	Target string `json:"target"`

	// Protocol specifies the expected protocol for L7 parsing.
	// Valid values: "auto" (default, peek-based detection), "raw" (no L7, current behavior),
	// "http", "http2", "grpc", "websocket".
	// Empty is treated as "auto".
	Protocol string `json:"protocol,omitempty"`

	// TLS enables TLS MITM termination on the forwarded port (client-side).
	// When true, the proxy terminates TLS using the target hostname
	// for certificate generation, then applies L7 parsing.
	//
	// This field controls ONLY the client-direction (listen-port) TLS state.
	// For upstream-dial TLS encryption, see UpstreamTLS.
	TLS bool `json:"tls,omitempty"`

	// UpstreamTLS enables TLS encryption on the upstream-dial connection.
	// When true, the proxy connects to Target over TLS (using the global
	// TLS fingerprint, SNI derived from Target, and the configured
	// verification / client-cert settings).
	//
	// This field controls ONLY the upstream-direction TLS state. It is
	// independent of TLS and is not inferred from Target's scheme/port.
	// See the type-level godoc for the full TLS × UpstreamTLS matrix.
	UpstreamTLS bool `json:"upstream_tls,omitempty"`

	// UpstreamInsecureSkipVerify is a per-entry override for upstream TLS
	// certificate verification when UpstreamTLS=true. Tri-state semantics:
	//   - nil   = inherit the global Config.InsecureSkipVerify (default)
	//   - true  = skip verification on this entry (insecure; equivalent of
	//             grpcurl -insecure / curl -k, but scoped per tcp_forwards
	//             entry)
	//   - false = enforce verification on this entry even when the global
	//             flag is true
	//
	// Used for MITM-debugging local upstreams whose self-signed certs lack
	// SAN entries for the dialled host/IP (e.g. moul/grpcbin). USK-918.
	UpstreamInsecureSkipVerify *bool `json:"upstream_insecure_skip_verify,omitempty"`
}

// validForwardProtocols is the set of valid protocol values for ForwardConfig.
// USK-913 adds "sse" — the proxybuild.handleTCPForwardConn dispatch path
// accepts "sse" as the operator-declared expectation that the upstream returns
// a streaming text/event-stream response, mirroring "websocket" as the
// declared expectation that the request initiates an RFC 6455 Upgrade.
var validForwardProtocols = map[string]bool{
	"":          true, // empty means "auto"
	"auto":      true,
	"raw":       true,
	"http":      true,
	"http2":     true,
	"grpc":      true,
	"websocket": true,
	"sse":       true,
}

// ValidateForwardConfig validates a ForwardConfig for a given port key.
// It checks that target is non-empty, protocol is valid, and emits a
// warning log if tls is true with protocol "raw".
func ValidateForwardConfig(port string, fc *ForwardConfig) error {
	if fc == nil {
		return fmt.Errorf("forward config for port %q is nil", port)
	}
	if fc.Target == "" {
		return fmt.Errorf("forward config for port %q: target cannot be empty", port)
	}
	if !validForwardProtocols[fc.Protocol] {
		return fmt.Errorf("forward config for port %q: invalid protocol %q (valid: auto, raw, http, http2, grpc, websocket, sse)", port, fc.Protocol)
	}
	// Note: tls=true with protocol=raw is valid but unusual (TLS termination
	// without L7 parsing). The caller is responsible for logging a warning.
	return nil
}

// HostTLSEntry defines per-host TLS configuration in the config file.
type HostTLSEntry struct {
	// ClientCertPath is the path to the PEM-encoded client certificate file.
	ClientCertPath string `json:"client_cert,omitempty"`

	// ClientKeyPath is the path to the PEM-encoded client private key file.
	ClientKeyPath string `json:"client_key,omitempty"`

	// TLSVerify controls TLS certificate verification for this host.
	// nil = use global setting, false = skip verification, true = enforce verification.
	TLSVerify *bool `json:"tls_verify,omitempty"`

	// CABundlePath is the path to a PEM-encoded CA bundle file.
	CABundlePath string `json:"ca_bundle,omitempty"`
}

// TargetRuleConfig defines a single target scope rule in configuration files.
// All non-empty/non-nil fields must match for the rule to apply (AND logic).
type TargetRuleConfig struct {
	// Hostname matches the target hostname (case-insensitive).
	// Supports wildcard prefix "*.example.com" to match all subdomains.
	// IPv6 literals may be bare ("::1") or bracketed ("[::1]"). Hosts are
	// compared in a canonical form, so a rule matches every spelling that
	// dials the same host: IPv6 text forms with or without a zone,
	// IPv4-mapped IPv6 and its IPv4 address, one trailing dot, and legacy
	// IPv4 spellings ("127.1") (USK-1250). A legacy IPv4 spelling (and a
	// trailing-dot IPv4) is matched only in a Host / :authority value: as a
	// dial target it is refused whenever any rule is set (USK-1273). When
	// empty, the rule matches any host.
	// See ValidateTargetRule for the accepted forms (bare "*", "host:port",
	// URLs and wildcards over IP literals are rejected).
	Hostname string `json:"hostname"`

	// Ports restricts the rule to specific port numbers.
	// When nil or empty, all ports are matched.
	Ports []int `json:"ports,omitempty"`

	// PathPrefix matches the beginning of the request URL path with a
	// literal, case-sensitive prefix comparison — not a glob. It must start
	// with "/" and contain no "*", "?" or "#"; ValidateTargetRule rejects
	// anything else at load. When empty, all paths are matched.
	PathPrefix string `json:"path_prefix,omitempty"`

	// Schemes restricts the rule by transport confidentiality: "http"
	// (plaintext) or "https" (TLS), compared case-insensitively. The
	// vocabulary is closed (RFC-001 §3.8) — WebSocket and raw TCP traffic is
	// scoped as http / https too — and any other token, including "", is
	// rejected at load by TargetScopePolicyConfig.Validate. When nil or
	// empty, all schemes are matched.
	Schemes []string `json:"schemes,omitempty"`
}

// TargetScopePolicyConfig defines the target scope policy rules loaded from
// a config file or a dedicated policy file. They cannot be changed via MCP
// tools; at runtime only the operator can replace them, by re-reading the
// same source on SIGHUP (internal/mcpserver policy reload, USK-1115).
type TargetScopePolicyConfig struct {
	// Allows lists the rules that permit network access.
	// When non-empty, only targets matching at least one allow rule are permitted.
	Allows []TargetRuleConfig `json:"allows,omitempty"`

	// Denies lists the rules that block network access.
	// Deny rules take precedence over allow rules.
	Denies []TargetRuleConfig `json:"denies,omitempty"`

	// RateLimits configures rate limiting for AI agent request throttling.
	// Policy Layer: not changeable by the agent; replaced only by the
	// operator's SIGHUP reload.
	RateLimits *RateLimitPolicyConfig `json:"rate_limits,omitempty"`

	// Budget configures diagnostic session budgets (max total requests, max duration).
	// Policy Layer: not changeable by the agent; replaced only by the
	// operator's SIGHUP reload.
	Budget *BudgetPolicyConfig `json:"budget,omitempty"`
}

// RateLimitPolicyConfig holds rate limit settings in configuration files.
// These define the upper boundary that the Agent Layer cannot exceed.
type RateLimitPolicyConfig struct {
	// MaxRequestsPerSecond is the global rate limit (requests per second).
	// 0 means no global rate limit.
	MaxRequestsPerSecond float64 `json:"max_requests_per_second,omitempty"`

	// MaxRequestsPerHostPerSecond is the per-host rate limit (requests per second).
	// 0 means no per-host rate limit.
	MaxRequestsPerHostPerSecond float64 `json:"max_requests_per_host_per_second,omitempty"`
}

// BudgetPolicyConfig holds diagnostic session budget settings in configuration files.
// These define the upper boundary that the Agent Layer cannot exceed.
type BudgetPolicyConfig struct {
	// MaxTotalRequests is the maximum number of requests allowed in the session.
	// 0 means no request count limit.
	MaxTotalRequests int64 `json:"max_total_requests,omitempty"`

	// MaxDuration is the maximum duration of the diagnostic session as a string
	// (e.g. "30m", "1h"). 0 means no duration limit.
	MaxDuration Duration `json:"max_duration,omitempty"`
}

// Duration wraps time.Duration for JSON marshal/unmarshal as a string (e.g. "30m").
type Duration time.Duration

// MarshalJSON implements json.Marshaler for Duration.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler for Duration.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		// Try as a number (nanoseconds) for backward compatibility.
		var ns int64
		if err2 := json.Unmarshal(data, &ns); err2 != nil {
			return fmt.Errorf("duration must be a string (e.g. \"30m\") or number: %w", err)
		}
		*d = Duration(time.Duration(ns))
		return nil
	}
	if s == "" || s == "0" || s == "0s" {
		*d = 0
		return nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(dur)
	return nil
}

// ProxyConfig holds the proxy configuration loaded from a JSON config file.
// The JSON format is identical to the proxy_start tool's input format,
// so users can reuse the same JSON structure for both file-based configuration
// and runtime proxy_start invocations.
//
// Complex nested fields (intercept_rules, auto_transform) are stored as
// json.RawMessage to defer parsing to the MCP layer, avoiding circular
// dependencies between the config and mcp packages.
type ProxyConfig struct {
	// ListenAddr is the TCP address the proxy listens on (e.g. "127.0.0.1:8080").
	ListenAddr string `json:"listen_addr,omitempty"`

	// TLSPassthrough is a list of domain patterns that bypass TLS interception.
	TLSPassthrough []string `json:"tls_passthrough,omitempty"`

	// InterceptRules configures request/response intercept rules.
	InterceptRules json.RawMessage `json:"intercept_rules,omitempty"`

	// AutoTransform configures auto-transform rules for automatic modification.
	AutoTransform json.RawMessage `json:"auto_transform,omitempty"`

	// TCPForwards maps local listen ports to forwarding configurations.
	// Supports both legacy string format ("host:port") and structured ForwardConfig.
	// Use UnmarshalJSON for backward-compatible parsing.
	TCPForwards map[string]*ForwardConfig `json:"tcp_forwards,omitempty"`

	// UpstreamProxy is the upstream proxy URL for proxy chaining (legacy
	// USK-826 string form). When the config file uses the structured
	// object form (USK-959), this field holds the URL extracted from the
	// object's "url" key — or remains empty when "url_template" is set
	// instead. Use UpstreamProxyStruct for the full structured form
	// (URL, URLTemplate, Rotation).
	//
	// Wire schema: the JSON key "upstream_proxy" is polymorphic — string
	// (legacy) or object (USK-959). ProxyConfig.UnmarshalJSON dispatches.
	UpstreamProxy string `json:"-"`

	// UpstreamProxyStruct carries the structured per-listener upstream
	// proxy config (USK-959). Set by ProxyConfig.UnmarshalJSON when the
	// "upstream_proxy" JSON value is an object; nil when the legacy
	// string form is used (UpstreamProxy holds the literal URL then).
	UpstreamProxyStruct *UpstreamProxyConfig `json:"-"`

	// UpstreamProxyRules picks the upstream proxy per dial target host
	// (USK-1122). The first rule whose hosts match decides; a target no
	// rule matches follows upstream_proxy. It is the default a proxy_start
	// that omits upstream_proxy_rules inherits, like upstream_proxy.
	UpstreamProxyRules []UpstreamProxyRule `json:"upstream_proxy_rules,omitempty"`

	// TLSFingerprint selects the TLS ClientHello fingerprint profile for upstream connections.
	// Valid values: "none" (default: standard crypto/tls, client's HTTP/2 pseudo-header order),
	// "firefox", "chrome", "safari", "edge", "random".
	// Empty or unset resolves to "none" (config.ResolveTLSFingerprint, USK-1013 / USK-1438).
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`

	// ClientCertPath is the path to a PEM-encoded client certificate for mTLS (global).
	ClientCertPath string `json:"client_cert,omitempty"`

	// ClientKeyPath is the path to a PEM-encoded client private key for mTLS (global).
	ClientKeyPath string `json:"client_key,omitempty"`

	// HostTLS maps hostnames to per-host TLS configurations for mTLS,
	// custom CA bundles, and per-host TLS verification control. A key is a
	// hostname, an IP literal, or a one-level "*.domain" wildcard.
	//
	// Keys and the upstream TLS host are compared in the dial-equivalent
	// host form (hostcanon.DialEquivalentPatternKey, USK-1384): case, one
	// trailing dot, "[...]" brackets, IPv6 RFC 5952 text, IPv4-mapped IPv6
	// and the IPv6 zone are folded, so "localhost." gets the "localhost"
	// entry. Legacy inet_aton IPv4 spellings ("127.1", "0x7f.0.0.1") are
	// compared as written. Validate rejects two keys with the same folded
	// form, and an entry whose value is null (USK-1389); write {} for an
	// entry that inherits the global settings. The fold is comparison-only: the dial target, the TLS
	// ServerName and the recorded data stay as written.
	HostTLS map[string]*HostTLSEntry `json:"host_tls,omitempty"`

	// Plugins configures Starlark plugins for the proxy pipeline (RFC-001
	// pluginv2 shape — see RFC §9.3). Each entry is a script path plus
	// per-plugin runtime options (Vars, OnError, MaxSteps, RedactKeys);
	// hook registration is script-driven via register_hook() so the legacy
	// `protocol`/`hooks` config keys are gone. Configs that still carry
	// those legacy keys are rejected at load time by Validate() with a
	// pluginv2.LoadErrLegacyField pointing at docs/rfc/plugin-migration.md.
	Plugins []pluginv2.PluginConfig `json:"plugins,omitempty"`

	// SOCKS5Auth specifies the SOCKS5 authentication method.
	// Valid values: "none" (default), "password".
	SOCKS5Auth string `json:"socks5_auth,omitempty"`

	// TransparentMode is the proxy_start transparent_mode default
	// (USK-1316): "" (inherit / off), "none" (explicitly off) or
	// "redirect" (accept REDIRECTed connections and route every TCP
	// connection by its first bytes to its original destination; Linux
	// only). See ValidateTransparentMode.
	TransparentMode string `json:"transparent_mode,omitempty"`

	// TransparentPeekTimeoutMs is the proxy_start
	// transparent_peek_timeout_ms default: how long a transparent listener
	// waits for the client's first bytes before treating the connection
	// as server-first (passthrough). Zero = DefaultTransparentPeekTimeoutMs.
	TransparentPeekTimeoutMs int `json:"transparent_peek_timeout_ms,omitempty"`

	// ForwardAsReceived is the proxy_start forward_as_received default
	// (USK-1117). false (omitted) makes the plain-HTTP forward proxy send
	// the upstream an origin-form request without Proxy-Connection /
	// Proxy-Authorization; true relays the request exactly as received
	// (absolute-form, Proxy-* included). The recording is the received
	// bytes either way. Applies per listener; a no-op on transparent
	// listeners and on plaintext inside CONNECT / SOCKS5 tunnels.
	ForwardAsReceived bool `json:"forward_as_received,omitempty"`

	// RequestTimeoutMs is the boot value of request_timeout_ms (USK-1186):
	// the client-side request-head receive deadline. Nil keeps the default
	// (60s); 0 disables it; otherwise MinClientTimeoutMs..MaxClientTimeoutMs.
	RequestTimeoutMs *int `json:"request_timeout_ms,omitempty"`

	// ClientIdleTimeoutMs is the boot value of client_idle_timeout_ms
	// (USK-1186): the client idle bound — the HTTP/1.x keep-alive wait for
	// the next request and the HTTP/2 time with no open stream before
	// GOAWAY. Nil keeps the default (120s); 0 disables it; otherwise
	// MinClientTimeoutMs..MaxClientTimeoutMs.
	//
	// Both are pointers so an omitted key stays distinct from 0. They seed
	// the proxybuild.Manager once at boot (mcpserver.NewLiveManager); MCP
	// configure / proxy_start replace that value, and a SIGHUP reload
	// validates but does not re-apply them.
	ClientIdleTimeoutMs *int `json:"client_idle_timeout_ms,omitempty"`

	// SOCKS5Username is the username for SOCKS5 password authentication.
	SOCKS5Username string `json:"socks5_username,omitempty"`

	// SOCKS5Password is the password for SOCKS5 password authentication.
	SOCKS5Password string `json:"socks5_password,omitempty"`

	// TargetScopePolicy defines the immutable target scope policy rules.
	// These rules control which network targets the proxy is allowed to access.
	// When loaded from a config file, this section is ignored if a dedicated
	// policy file is specified via -target-policy-file / YP_TARGET_POLICY_FILE.
	TargetScopePolicy *TargetScopePolicyConfig `json:"target_scope_policy,omitempty"`

	// SafetyFilter configures the SafetyFilter engine for blocking or logging
	// destructive payloads. This is a Policy Layer setting: once loaded from a
	// config file, it cannot be modified at runtime via MCP tools.
	SafetyFilter *SafetyFilterConfig `json:"safety_filter,omitempty"`

	// WebSocket configures the WebSocket Layer runtime limits (max frame
	// size, deflate). All fields are optional with sensible defaults; an
	// omitted "web_socket" key behaves identically to one with all fields
	// unset (project convention: nil/zero = use default).
	WebSocket *WebSocketLimits `json:"web_socket,omitempty"`

	// GRPC configures the gRPC + gRPC-Web Layer runtime limits (max
	// Length-Prefixed-Message size). Shared between both protocols since
	// they enforce identical wire-LPM caps.
	GRPC *GRPCLimits `json:"grpc,omitempty"`

	// SSE configures the SSE Layer runtime limits (max event size).
	SSE *SSELimits `json:"sse,omitempty"`

	// GRPCSchema configures the grpc_schema MCP tool's runtime knobs
	// (USK-926). Currently only the protoc binary path is exposed; see
	// GRPCSchemaConfig for details. Nil/omitted = defaults (protoc on
	// PATH).
	GRPCSchema *GRPCSchemaConfig `json:"grpc_schema,omitempty"`

	// MaxBodySize is the per-message body wire cap enforced at parse time
	// by the HTTP/1, HTTP/2 and gRPC channels — same category as
	// WebSocket.MaxFrameSize / GRPC.MaxMessageSize / SSE.MaxEventSize.
	// Zero (or omitted) selects MaxBodySize (254 MiB), the disk-persistence
	// cap on a single SQLite row. Validation rejects values above
	// MaxBodySizeUpperBound (1 GiB, SQLite BLOB cap). This is NOT a RAM
	// cap; the in-memory footprint is bounded by BodySpillThreshold via
	// the bodybuf memory-then-spill BodyBuffer.
	MaxBodySize int64 `json:"max_body_size,omitempty"`

	// MaxRecordBodySize caps the body bytes the live RecordStep persists
	// on a single flow (and the projected Flow.RawBytes BLOB). It is a
	// record-only limit: traffic within MaxBodySize is still forwarded in
	// full; only the recorded copy is cut, keeping its leading bytes and
	// marking the flow (Flow.BodyTruncated for the L7 body, metadata
	// http_anomaly_raw_body_truncated for the raw bytes). Zero (or
	// omitted) selects MaxBodySize (254 MiB). Validation rejects negative
	// values and values above MaxBodySizeUpperBound (1 GiB). USK-1408.
	MaxRecordBodySize int64 `json:"max_record_body_size,omitempty"`

	// PluginMaxBodySize caps the HTTP body size a pluginv2 hook may
	// observe through msg["body"]. A message whose body is larger is not
	// handed to the plugin at all (the hook is skipped and the message
	// continues unchanged) — the plugin never sees a truncated body.
	// Applies to every loaded plugin. Zero (or omitted) selects
	// DefaultPluginMaxBodySize (1 MiB). Validation rejects negative values
	// and values above MaxBodySizeUpperBound (1 GiB). USK-1408.
	PluginMaxBodySize int64 `json:"plugin_max_body_size,omitempty"`

	// RawPassthroughHosts is a list of "host:port" targets that bypass L7
	// parsing. Traffic to these hosts is relayed as raw bytes through the
	// ByteChunk layer, enabling HTTP request-smuggling diagnosis.
	// There are no wildcards. Entries and targets are compared after folding
	// spellings verified to dial the same destination — case, one trailing
	// dot, IPv6 text form, IPv4-mapped IPv6, zone, leading-zero port — but
	// not legacy IPv4 spellings such as "127.1" (IsRawPassthrough, USK-1385).
	// Stored entries are kept as written.
	RawPassthroughHosts []string `json:"raw_passthrough_hosts,omitempty"`

	// InterceptQueue configures the intercept-queue hold timeout, timeout-
	// expiry behavior, and per-protocol overrides. A nil pointer (or an
	// omitted "intercept_queue" key in JSON) leaves the built-in defaults
	// in place (HoldQueue's NewHoldQueue seed values: global 5min /
	// auto_release; WS=8s, SSE=8s, gRPC=60s per-protocol). USK-855
	// (USK-851 follow-up B).
	InterceptQueue *InterceptQueueConfig `json:"intercept_queue,omitempty"`

	// FlowSink streams every committed Stream / Flow record to rotating
	// JSONL files for an off-host consumer (USK-1119). See flow_sink.go.
	FlowSink *FlowSinkConfig `json:"flow_sink,omitempty"`
}

// SafetyFilterConfig holds the SafetyFilter engine configuration.
// This is part of the Policy Layer and is immutable at runtime.
type SafetyFilterConfig struct {
	// Enabled controls whether the SafetyFilter engine is active.
	// Defaults to false if not specified.
	Enabled bool `json:"enabled"`

	// Input configures input (request) filtering rules.
	Input *SafetyFilterInputConfig `json:"input,omitempty"`

	// Output configures output (response) filtering rules.
	Output *SafetyFilterOutputConfig `json:"output,omitempty"`
}

// SafetyFilterInputConfig holds input filter rules configuration.
type SafetyFilterInputConfig struct {
	// Action is the default action for rules: "block" (default) or "log_only".
	Action string `json:"action,omitempty"`

	// Rules lists the filter rules to apply. Each rule is either a preset
	// reference or a custom rule with a regex pattern.
	Rules []SafetyFilterRuleConfig `json:"rules,omitempty"`
}

// SafetyFilterOutputConfig holds output filter rules configuration.
type SafetyFilterOutputConfig struct {
	// Action is the default action for rules: "mask" (default) or "log_only".
	Action string `json:"action,omitempty"`

	// Rules lists the filter rules to apply. Each rule is either a preset
	// reference or a custom rule with a regex pattern.
	Rules []SafetyFilterRuleConfig `json:"rules,omitempty"`
}

// SafetyFilterRuleConfig defines a single SafetyFilter rule in configuration files.
// Either Preset or Pattern must be set, but not both.
// Action is configured at the section level (SafetyFilterInputConfig.Action),
// not per-rule. All rules within a section share the same action.
type SafetyFilterRuleConfig struct {
	// Preset references a built-in preset by name (e.g. "destructive-sql").
	// Mutually exclusive with Pattern.
	Preset string `json:"preset,omitempty"`

	// ID is a unique identifier for custom rules. Required when Pattern is set.
	ID string `json:"id,omitempty"`

	// Name is a human-readable label. Optional.
	Name string `json:"name,omitempty"`

	// Pattern is a regular expression string. Mutually exclusive with Preset.
	Pattern string `json:"pattern,omitempty"`

	// Targets lists which parts of the request/response to inspect.
	// For input rules: "body", "url", "query", "header", "headers".
	// For output rules: "body", "header:<name>" (specific header), "headers" (all headers).
	// Required for custom rules; ignored for presets.
	Targets []string `json:"targets,omitempty"`

	// Replacement overrides the default replacement string for output filter
	// preset rules. Ignored for input rules and custom rules (which use the
	// section-level action). Only applicable when referencing an output preset.
	Replacement string `json:"replacement,omitempty"`
}

// Validate runs per-section validation that must fail at config load time.
// Currently it validates each Plugins entry via pluginv2.PluginConfig.Validate
// — this surfaces the legacy `protocol:` / `hooks:` tripwire as a
// LoadErrLegacyField at load time per RFC §9.3 P-8 (no shims), pointing the
// user at docs/rfc/plugin-migration.md before the engine constructs.
//
// Other ProxyConfig sections (WebSocket / GRPC / SSE limits, SafetyFilter)
// continue to use their dedicated standalone validators called from main.
//
// USK-1032: tls_fingerprint is checked here so a config-file typo fails at
// load time instead of silently falling back to a Go-native ClientHello on
// the resend / fuzz dial path while `query config` still reports the typo
// back to the agent. Validation rejects; it never rewrites the field.
//
// USK-1084: target_scope_policy is checked via
// TargetScopePolicyConfig.Validate even when -target-policy-file shadows it,
// like every other section — a Policy-layer rule that can never match would
// otherwise turn an operator deny into a silent no-op.
//
// USK-1125: listen_addr (when set) is checked via ValidateListenAddr so a
// config-file value proxy_start would refuse fails at load time instead.
func (c *ProxyConfig) Validate() error {
	if c.ListenAddr != "" {
		if err := ValidateListenAddr(c.ListenAddr); err != nil {
			return err
		}
	}
	if err := validateTLSFingerprintField(c.TLSFingerprint); err != nil {
		return err
	}
	for i := range c.Plugins {
		if err := c.Plugins[i].Validate(); err != nil {
			return fmt.Errorf("plugins[%d]: %w", i, err)
		}
	}
	if err := c.validateInterceptQueue(); err != nil {
		return err
	}
	if err := c.GRPCSchema.Validate(); err != nil {
		return err
	}
	if err := c.validateUpstreamProxy(); err != nil {
		return err
	}
	if err := c.TargetScopePolicy.Validate(); err != nil {
		return fmt.Errorf("target_scope_policy: %w", err)
	}
	if err := ValidateTransparentMode(c.TransparentMode, len(c.TCPForwards), c.SOCKS5Auth); err != nil {
		return err
	}
	if err := ValidateTransparentPeekTimeoutMs(c.TransparentPeekTimeoutMs); err != nil {
		return err
	}
	if err := c.validateClientTimeouts(); err != nil {
		return err
	}
	if err := validateHostTLS(c.HostTLS); err != nil {
		return err
	}
	return c.FlowSink.Validate()
}

// validateUpstreamProxy checks the structured upstream_proxy object and
// the per-destination upstream_proxy_rules (USK-1122).
func (c *ProxyConfig) validateUpstreamProxy() error {
	if c.UpstreamProxyStruct != nil {
		if err := c.UpstreamProxyStruct.Validate(); err != nil {
			return err
		}
	}
	return ValidateUpstreamProxyRules(c.UpstreamProxyRules)
}

// UnmarshalJSON implements json.Unmarshaler for ProxyConfig.
// It handles backward-compatible deserialization of:
//   - TCPForwards, which can be either a string value (legacy: "host:port")
//     or a structured ForwardConfig object.
//   - UpstreamProxy, which can be either a string (legacy USK-826
//     literal URL) or an object (USK-959 structured: url|url_template +
//     rotation).
func (c *ProxyConfig) UnmarshalJSON(data []byte) error {
	// Use an alias type to avoid infinite recursion.
	type proxyConfigAlias ProxyConfig
	// Temporarily override polymorphic fields to capture raw JSON.
	type proxyConfigWithRaw struct {
		proxyConfigAlias
		TCPForwards   json.RawMessage `json:"tcp_forwards,omitempty"`
		UpstreamProxy json.RawMessage `json:"upstream_proxy,omitempty"`
	}

	var raw proxyConfigWithRaw
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	// Copy all fields except the polymorphic ones.
	*c = ProxyConfig(raw.proxyConfigAlias)

	// Parse TCPForwards with backward compatibility.
	if len(raw.TCPForwards) > 0 {
		parsed, err := unmarshalTCPForwards(raw.TCPForwards)
		if err != nil {
			return fmt.Errorf("tcp_forwards: %w", err)
		}
		c.TCPForwards = parsed
	}

	// Parse UpstreamProxy: string (legacy) or object (USK-959).
	if len(raw.UpstreamProxy) > 0 {
		s, obj, err := unmarshalUpstreamProxy(raw.UpstreamProxy)
		if err != nil {
			return fmt.Errorf("upstream_proxy: %w", err)
		}
		c.UpstreamProxy = s
		c.UpstreamProxyStruct = obj
	}

	return nil
}

// unmarshalUpstreamProxy parses a JSON value that can be either a
// string (legacy USK-826 literal URL) or an object (USK-959 structured
// form with url|url_template + rotation). Returns the legacy string
// form (populated for both legacy and object-with-url shapes) plus the
// structured form (nil when the input was a plain string).
func unmarshalUpstreamProxy(data json.RawMessage) (string, *UpstreamProxyConfig, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return "", nil, nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return "", nil, fmt.Errorf("must be a string or object: %w", err)
		}
		return s, nil, nil
	}
	var obj UpstreamProxyConfig
	if err := json.Unmarshal(data, &obj); err != nil {
		return "", nil, err
	}
	// Mirror the URL form into the legacy string field so existing
	// callers (proxy_start_tool defaults merge) keep working without
	// branching on the polymorphic shape.
	legacy := ""
	if obj.URL != "" {
		legacy = obj.URL
	}
	return legacy, &obj, nil
}

// unmarshalTCPForwards parses a JSON value that can be either:
//   - {"port": "host:port"}              (legacy string format)
//   - {"port": {"target": "host:port"}}  (structured ForwardConfig)
//   - a mix of both
//
// Legacy string values are converted to ForwardConfig{Target: value, Protocol: "raw"}.
func unmarshalTCPForwards(data json.RawMessage) (map[string]*ForwardConfig, error) {
	// First, unmarshal as map[string]json.RawMessage to inspect each value.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("must be an object: %w", err)
	}

	result := make(map[string]*ForwardConfig, len(raw))
	for port, val := range raw {
		// Try string first (legacy format).
		var s string
		if err := json.Unmarshal(val, &s); err == nil {
			result[port] = &ForwardConfig{
				Target:   s,
				Protocol: "raw",
			}
			continue
		}

		// Try structured ForwardConfig.
		var fc ForwardConfig
		if err := json.Unmarshal(val, &fc); err != nil {
			return nil, fmt.Errorf("port %q: must be a string or ForwardConfig object: %w", port, err)
		}
		result[port] = &fc
	}

	return result, nil
}

// LoadFile reads and parses a JSON config file from the given path.
// It returns an error if the file does not exist or contains invalid JSON.
func LoadFile(path string) (*ProxyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	return ParseFile(path, data)
}

// ParseFile parses config file contents the caller has already read from
// path (used only in error messages). It is LoadFile without the read, so a
// caller that also fingerprints the file (the Policy Layer reload, USK-1115)
// parses exactly the bytes it hashed.
func ParseFile(path string, data []byte) (*ProxyConfig, error) {
	// Validate that the file contains valid JSON before unmarshalling.
	if !json.Valid(data) {
		return nil, fmt.Errorf("parse config file %s: invalid JSON", path)
	}

	var cfg ProxyConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config file %s: %w", path, err)
	}

	return &cfg, nil
}

// LoadPolicyFile reads and parses a dedicated target scope policy JSON file.
// The file format is the same as the target_scope_policy section in a config file:
//
//	{
//	  "allows": [{"hostname": "*.target.com"}],
//	  "denies": [{"hostname": "*.internal.corp"}]
//	}
//
// It returns an error if the file does not exist, is not a single JSON
// object, carries a field this struct does not define, or fails
// TargetScopePolicyConfig.Validate. Decoding is strict (USK-1084) so that a
// file overwritten with an unrelated JSON document — e.g. a HAR export
// ({"log": ...}) — or a misspelled key ("denys") is refused instead of
// loading as an empty, allow-all policy. Unlike LoadFile, which stays
// lenient, this is the only input of the operator's ceiling.
func LoadPolicyFile(path string) (*TargetScopePolicyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	return ParsePolicyFile(path, data)
}

// ParsePolicyFile applies LoadPolicyFile's strict decoding and validation to
// policy file contents the caller has already read from path (used only in
// error messages), so the Policy Layer reload (USK-1115) validates exactly
// the bytes it fingerprints.
func ParsePolicyFile(path string, data []byte) (*TargetScopePolicyConfig, error) {
	// json.Valid also rejects trailing data after the first value.
	if !json.Valid(data) {
		return nil, fmt.Errorf("parse policy file %s: invalid JSON", path)
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("parse policy file %s: must contain a JSON object", path)
	}

	var policy TargetScopePolicyConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policy); err != nil {
		return nil, fmt.Errorf("parse policy file %s: %w", path, err)
	}

	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy file %s: %w", path, err)
	}

	return &policy, nil
}
