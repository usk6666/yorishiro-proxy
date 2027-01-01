// Package mcptest provides a JSON-RPC over HTTP end-to-end harness for
// the yorishiro-proxy MCP server. It drives the production server
// assembly via mcpserver.Run so e2e tests catch the same class of
// integration bugs that USK-717/718/719 hit (transport-level wiring,
// CLI-flag parsing, boot-order ordering).
//
// Design contract: this package MUST NOT re-implement server assembly.
// All server bring-up flows through mcpserver.Run with a fresh
// flag.FlagSet and a RunOptions.OnHTTPListening hook that captures the
// resolved listen address. The wire format is the same MCP Streamable
// HTTP transport the production CLI client (cmd/yorishiro-proxy/client.go)
// uses — gomcp.NewClient + gomcp.StreamableClientTransport — so request
// shapes match what real clients send.
//
// Coexistence with internal/mcp/*_integration_test.go (in-memory, Class
// B) is intentional: the in-memory harness stays the fast path for
// per-tool detail tests; this harness is the wiring path.
//
// The harness passes -insecure to mcpserver.Run by default. The reason:
// httptest.Server.StartTLS (used by buildUpstream) issues a self-signed
// leaf certificate, and any test driving traffic through the proxy
// would otherwise be rejected at upstream-TLS verification. Tests that
// want verification on (e.g. to assert verification failure surfaces a
// specific error) will need a future HarnessOptions knob to suppress
// -insecure — left as future work; not implemented today.
package mcptest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/mcpserver"
)

// HarnessOptions configures StartHarness. The zero value is valid and
// starts a self-contained MCP server with HTTP MCP enabled, an
// ephemeral CA, an isolated SQLite database, and no upstream test
// server. Tests populate only the fields they need.
type HarnessOptions struct {
	// TLSFingerprint, when non-empty, is passed as the -tls-fingerprint
	// flag to mcpserver.Run. Valid values: "chrome", "firefox",
	// "safari", "edge", "random", "none". Empty leaves the default
	// ("none": standard crypto/tls, client's pseudo-header order; USK-1438).
	TLSFingerprint string

	// UpstreamProto selects the test upstream server's wire protocol.
	// Empty disables upstream construction entirely (h.UpstreamTLS is
	// nil). "http/1.1" starts an httptest.NewTLSServer with a fixed
	// echo handler. "grpc" stands up a *grpc.Server bound to a TLS
	// net.Listener (NextProtos=h2) hosting a registered Echo service
	// (GRPCSafetyEchoMethod) with ForceServerCodec(grpcRawCodec{}); the
	// service records per-method invocations via a hit counter exposed
	// on Harness.GRPCObservedHits. "grpc-web" stands up a hand-rolled
	// http2.Server hosting a binary-wire (application/grpc-web+proto)
	// echo handler that decodes inbound LPM frames and writes back a
	// data frame plus a trailer frame; the handler records per-method
	// invocations on Harness.GRPCWebObservedHits. "ws" stands up a TLS
	// (NextProtos=http/1.1) HTTP/1.1 server that performs the RFC 6455
	// WebSocket handshake on /ws and counts every data frame received;
	// the counter is exposed on Harness.WSObservedHits. Remaining values
	// ("h2", "h2c", "raw") are reserved for downstream Issues — passing
	// them today t.Fatals with a TODO referencing the consuming Issue
	// rather than silently no-op'ing.
	UpstreamProto string

	// EnableMTLS, when true, configures the upstream test server to
	// require client certificates and provisions a fresh test CA +
	// client cert + key for the test. The CA cert is loaded into the
	// upstream server's ClientCAs pool; the client cert/key paths land
	// on Harness.MTLS so the test can pass them as proxy_start's
	// client_cert / client_key arguments.
	//
	// Requires UpstreamProto != "" (currently only "http/1.1") so the
	// upstream test server actually exists. Passing EnableMTLS=true
	// without an upstream is rejected by validateOptions.
	EnableMTLS bool

	// LogLevel overrides the server's log level. Empty defaults to
	// "error" so test output stays quiet; set "debug" while iterating
	// on a flaky test.
	LogLevel string

	// ConfigJSON, when non-empty, is written to a temp file and passed
	// as the `-config <path>` flag to mcpserver.Run. Use this to load
	// proxy configuration that has no dedicated CLI flag (Plugins,
	// SafetyFilter rules, body-spill limits, etc.). The string MUST
	// parse as a yorishiro-proxy config JSON document; mcpserver.Run
	// rejects malformed input at boot, so misconfigured tests fail loudly
	// in waitForListening rather than at first tool call.
	ConfigJSON string

	// WSUpstreamMaxFrameSize is the per-frame payload cap the "ws"
	// upstream's frame reader enforces (ws.ReadFrameRawLimit). Zero keeps
	// the 16 MiB default. Raise it together with web_socket.max_frame_size
	// in ConfigJSON to exercise frames above the default.
	WSUpstreamMaxFrameSize int64

	// ExtraArgs is appended verbatim to the mcpserver.Run argument list
	// after the harness defaults, so a flag given here overrides the
	// default of the same name (flag.FlagSet keeps the last value). Use it
	// for CLI flags that have no dedicated HarnessOptions field, e.g.
	// "-target-policy-file", "-export-dir", or "-ca-cert"/"-ca-key".
	//
	// Two defaults are adjusted rather than overridden: when ExtraArgs
	// sets -ca-cert or -ca-key the harness drops its default -ca-ephemeral
	// (the two modes are mutually exclusive at boot), and when ExtraArgs
	// sets -export-dir, Harness.ExportDir reports that value instead of
	// the harness-provided temp directory.
	ExtraArgs []string

	// OriginalDstResolver, when non-nil, is passed as
	// mcpserver.RunOptions.OriginalDstResolver so a transparent listener
	// (proxy_start transparent_mode="redirect") resolves each accepted
	// connection's original destination through it instead of
	// getsockopt(SO_ORIGINAL_DST) (USK-1316).
	OriginalDstResolver connector.OriginalDstResolver

	// NameResolver, when non-nil, is passed as mcpserver.RunOptions.NameResolver.
	NameResolver connector.NameResolver

	// ToolCallTimeout, when positive, replaces the client's 30 s per-call
	// deadline (and its HTTP client timeout). Only tests whose tool
	// results carry tens of MiB (e.g. query(flow) of bodies past
	// body_spill_threshold, which takes about 30 s under -race) need it.
	ToolCallTimeout time.Duration

	// MCPHTTPS, when non-nil, also starts the HTTPS MCP listener
	// (-mcp-https-addr / -mcp-https-cert / -mcp-https-key) with a freshly
	// generated certificate, and connects Harness.Client to it instead of
	// the plain listener.
	MCPHTTPS *HTTPSHarnessOptions
}

// HTTPSHarnessOptions configures the HTTPS MCP listener of a harness.
type HTTPSHarnessOptions struct {
	// BindHost is the host part of -mcp-https-addr (the port is always
	// 0). Empty defaults to "127.0.0.1"; "0.0.0.0" binds every IPv4
	// interface. The client always dials 127.0.0.1.
	BindHost string

	// HTTPSOnly adds -no-http-mcp so the plain HTTP listener is off and
	// the HTTPS listener is the only MCP transport. Harness.BaseURL is
	// then empty.
	HTTPSOnly bool
}

// Harness is the value returned by StartHarness. It owns a running MCP
// server, an MCP client connected to it, and (optionally) an upstream
// HTTPS test server. Cleanup tears all three down.
type Harness struct {
	// BaseURL is the resolved http://host:port/ root of the running MCP
	// server. The MCP endpoint sits at BaseURL+"mcp"; the WebUI sits at
	// BaseURL+"".
	BaseURL string

	// Token is the Bearer token the harness generated for this server
	// instance. Tests may use it to construct alternative HTTP clients
	// (e.g. to assert auth-rejection behavior).
	Token string

	// Client is the JSON-RPC-over-HTTP client connected to the running
	// server. Its CallTool / MustOK / ExpectError methods are the
	// preferred interface for tests.
	Client *Client

	// UpstreamTLS is the optional upstream test server constructed when
	// HarnessOptions.UpstreamProto != "". Nil otherwise. Tests that
	// drive traffic through the proxy point proxy_start at the proxy
	// listener and then issue requests targeting UpstreamTLS.URL.
	UpstreamTLS *httptest.Server

	// MTLS is the per-harness mutual-TLS material, populated only when
	// HarnessOptions.EnableMTLS is true. Tests pass MTLS.ClientCertPath
	// / MTLS.ClientKeyPath to proxy_start so the proxy presents the
	// client certificate when dialling UpstreamTLS. Nil otherwise.
	MTLS *MTLSMaterial

	// UpstreamFingerprint records the TLS ClientHello observed by the
	// upstream test server, used by tests that assert the proxy's
	// configured TLS fingerprint profile actually shaped the wire (e.g.
	// USK-727 boot-order regression: -tls-fingerprint=chrome must take
	// effect even before proxy_start). Populated whenever UpstreamTLS is
	// non-nil; nil otherwise. See FingerprintObserver for the detection
	// contract.
	UpstreamFingerprint *FingerprintObserver

	// GRPCObservedHits is a per-method hit counter populated by the
	// "grpc" UpstreamProto. nil for other protocols. Tests assert on
	// the total request count via GRPCObservedHits.Total() to prove
	// pipeline behavior (e.g. SafetyFilter blocked vs reached). The
	// counter is incremented at the moment the upstream handler
	// receives the unmarshalled raw payload — i.e. AFTER any pipeline
	// step that drops the envelope earlier in the proxy.
	GRPCObservedHits *GRPCHitCounter

	// GRPCWebObservedHits is the gRPC-Web sibling of GRPCObservedHits,
	// populated by the "grpc-web" UpstreamProto. nil for other
	// protocols. The counter is incremented inside the http2.Server
	// handler after the inbound LPM frames have been decoded — i.e.
	// AFTER any pipeline step that dropped the envelope earlier in the
	// proxy.
	GRPCWebObservedHits *GRPCWebHitCounter

	// WSObservedHits is the WebSocket sibling of GRPCObservedHits,
	// populated by the "ws" UpstreamProto. nil for other protocols.
	// The counter is incremented inside the WS upstream serve loop for
	// every data frame (text/binary/continuation) received from the
	// proxy — i.e. AFTER any pipeline step that dropped the envelope
	// earlier in the proxy. Used by USK-767 SafetyFilter smoke as the
	// durable assertion that pipeline.SafetyStep enforced its WS arm.
	WSObservedHits *WSHitCounter

	// UpstreamCapture is the wire-observing upstream populated by the
	// "capture" UpstreamProto. nil for other protocols. It records the
	// raw proxy→upstream ClientHello bytes and the proxy's HTTP/2
	// send-shape (SETTINGS / conn WINDOW_UPDATE / pseudo-header order) so
	// USK-1011 can assert the configured tls_fingerprint profile produced
	// a coherent Firefox (or Chrome / standard) fingerprint on the wire.
	UpstreamCapture *UpstreamCapture

	// ExportDir is the server's export directory (-export-dir): the only
	// place manage export_flows / import_flows may read or write files
	// (USK-1127). The harness defaults it to a per-test t.TempDir() so
	// harness runs never touch the developer's ~/.yorishiro-proxy/exports;
	// HarnessOptions.ExtraArgs may override it.
	ExportDir string

	// ConfigPath is the on-disk path of the -config file materialised from
	// HarnessOptions.ConfigJSON. Empty when ConfigJSON is empty.
	ConfigPath string

	// HTTPSBaseURL is https://127.0.0.1:<port>/ of the HTTPS MCP listener,
	// populated only when HarnessOptions.MCPHTTPS is set.
	HTTPSBaseURL string

	// HTTPSRootCAs trusts the HTTPS MCP listener's certificate. Nil unless
	// HarnessOptions.MCPHTTPS is set.
	HTTPSRootCAs *x509.CertPool

	// HTTPSCACertPath is the PEM file of the CA that signed the HTTPS MCP
	// listener's certificate. Empty unless HarnessOptions.MCPHTTPS is set.
	HTTPSCACertPath string

	// policyReload drives the server's Policy Layer reload path — the same
	// mcpserver.RunOptions.PolicyReload hook the binary wires to SIGHUP.
	// See ReloadPolicy.
	policyReload *policyReloadDriver

	// Cleanup tears down the harness in this order: client session ->
	// MCP server (via context cancel + wait for Run) -> upstream test
	// server.
	// Idempotent: calling more than once is a no-op. t.Cleanup is also
	// registered automatically, so explicit defer is optional.
	Cleanup func()
}

// StartHarness boots a production-wired MCP server on a loopback
// ephemeral port, connects an MCP client, and returns a Harness ready
// for tool calls. It t.Fatal's on any setup error.
//
// Lifecycle: a goroutine running mcpserver.Run is spawned with a
// cancellable context. The OnHTTPListening hook delivers the resolved
// address through a channel so the harness has a real BaseURL by the
// time it returns. Cleanup cancels the run context, waits for the goroutine
// to exit, and reports any non-context-cancelled error via t.Errorf.
func StartHarness(t *testing.T, opts HarnessOptions) *Harness {
	t.Helper()

	validateOptions(t, opts)

	token, err := generateToken()
	if err != nil {
		t.Fatalf("mcptest: generate Bearer token: %v", err)
	}

	// Redirect server.json into the test's TempDir so harness runs do
	// not pollute the developer's ~/.yorishiro-proxy/server.json and
	// concurrent harness instances in the same test process do not
	// clobber each other's PID-scoped removeServerJSON cleanup.
	serverJSONPath := filepath.Join(t.TempDir(), "server.json")
	restoreServerJSON := mcpserver.SetServerJSONPathForTest(func() (string, error) {
		return serverJSONPath, nil
	})
	t.Cleanup(restoreServerJSON)

	var httpsMat *HTTPSMaterial
	if opts.MCPHTTPS != nil {
		httpsMat = NewHTTPSMaterial(t)
	}
	args, exportDir, configPath := buildRunArgs(t, opts, token, httpsMat)
	mtlsDir := t.TempDir()
	upstream, mtls, fpObserver, grpcHits, grpcWebHits, wsHits, capture, err := buildUpstream(t, opts, mtlsDir)
	if err != nil {
		t.Fatalf("mcptest: build upstream: %v", err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	httpsAddrCh := make(chan string, 1)
	runErrCh := make(chan error, 1)
	reload := newPolicyReloadDriver()
	go runMCPServer(runCtx, args, addrCh, httpsAddrCh, runErrCh, reload, opts)

	var baseURL, httpsBaseURL string
	if opts.MCPHTTPS == nil || !opts.MCPHTTPS.HTTPSOnly {
		addr := waitForListening(t, addrCh, runErrCh, runCancel, upstream)
		baseURL = fmt.Sprintf("http://%s/", addr)
	}
	endpoint, base := baseURL+"mcp", http.DefaultTransport
	if httpsMat != nil {
		httpsBaseURL = loopbackHTTPSURL(t, waitForListening(t, httpsAddrCh, runErrCh, runCancel, upstream))
		endpoint, base = httpsBaseURL+"mcp", httpsTransport(httpsMat.RootCAs)
	}

	// Connect the JSON-RPC-over-HTTP client. The wire format is the
	// MCP Streamable HTTP transport — identical to what
	// cmd/yorishiro-proxy/client.go uses against the production
	// server.
	client, err := newClient(runCtx, endpoint, token, opts.ToolCallTimeout, base)
	if err != nil {
		runCancel()
		if upstream != nil {
			upstream.Close()
		}
		<-runErrCh
		t.Fatalf("mcptest: connect MCP client: %v", err)
	}

	cleanup := makeCleanup(t, client, upstream, runCancel, runCtx, runErrCh)
	t.Cleanup(cleanup)

	h := &Harness{
		BaseURL:             baseURL,
		Token:               token,
		Client:              client,
		UpstreamTLS:         upstream,
		MTLS:                mtls,
		UpstreamFingerprint: fpObserver,
		GRPCObservedHits:    grpcHits,
		GRPCWebObservedHits: grpcWebHits,
		WSObservedHits:      wsHits,
		UpstreamCapture:     capture,
		ExportDir:           exportDir,
		ConfigPath:          configPath,
		HTTPSBaseURL:        httpsBaseURL,
		policyReload:        reload,
		Cleanup:             cleanup,
	}

	if httpsMat != nil {
		h.HTTPSRootCAs = httpsMat.RootCAs
		h.HTTPSCACertPath = httpsMat.CACertPath
	}
	return h
}

// loopbackHTTPSURL turns the HTTPS listener's resolved address (possibly
// 0.0.0.0 / [::]) into https://127.0.0.1:<port>/ — the name the test
// certificate covers and the go-sdk DNS-rebinding check accepts.
func loopbackHTTPSURL(t *testing.T, listenAddr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("mcptest: parse HTTPS listen address %q: %v", listenAddr, err)
	}
	return "https://" + net.JoinHostPort("127.0.0.1", port) + "/"
}

// httpsTransport is http.DefaultTransport trusting roots.
func httpsTransport(roots *x509.CertPool) http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	return tr
}

// CallTool invokes the named MCP tool with the given arguments and
// returns the structured result. Transport-level errors and JSON-RPC
// errors both flow into ToolResult.Err — callers that want a hard
// failure on error should use MustOK.
func (h *Harness) CallTool(t *testing.T, name string, args any) ToolResult {
	t.Helper()
	return h.Client.CallTool(t, name, args)
}

// MustOK invokes the named MCP tool and t.Fatal's if the call fails or
// the tool itself reports an error. The fatal message includes the
// underlying error / IsError content for debuggability.
func (h *Harness) MustOK(t *testing.T, name string, args any) ToolResult {
	t.Helper()
	res := h.Client.CallTool(t, name, args)
	if res.Err != nil {
		t.Fatalf("mcptest: tool %q failed: %v", name, res.Err)
	}
	if res.IsError {
		t.Fatalf("mcptest: tool %q returned IsError=true: %s", name, res.Text)
	}
	return res
}

// ExpectError invokes the named MCP tool and asserts the call surfaces
// an error whose message contains errSubstring. Substring matching is
// case-sensitive — tests with messages crossing case boundaries should
// pass an explicit lower/upper variant. Used by negative-path scenarios
// (auth failures, malformed args, etc.).
func (h *Harness) ExpectError(t *testing.T, name string, args any, errSubstring string) {
	t.Helper()
	res := h.Client.CallTool(t, name, args)
	combined := combineErrorText(res)
	if combined == "" {
		t.Fatalf("mcptest: tool %q expected error containing %q, got success: %s",
			name, errSubstring, res.Text)
	}
	if !strings.Contains(combined, errSubstring) {
		t.Fatalf("mcptest: tool %q error = %q, want substring %q", name, combined, errSubstring)
	}
}

// validateOptions rejects HarnessOptions configurations that are not
// supported by the current implementation. It t.Fatal's so the caller
// gets a clear pointer to the consuming Issue. Silent no-op would hide
// test bugs (a downstream test silently exercising the wrong path).
func validateOptions(t *testing.T, opts HarnessOptions) {
	t.Helper()
	switch opts.UpstreamProto {
	case "", "http/1.1", "grpc", "grpc-web", "ws", "capture":
		// supported
	case "h2", "h2c":
		t.Fatalf("mcptest: UpstreamProto=%q not yet implemented (deferred to USK-726)", opts.UpstreamProto)
	case "raw":
		t.Fatalf("mcptest: UpstreamProto=%q not yet implemented (deferred to USK-727)", opts.UpstreamProto)
	default:
		t.Fatalf("mcptest: UpstreamProto=%q is not a recognised value", opts.UpstreamProto)
	}
	if opts.EnableMTLS && opts.UpstreamProto == "" {
		// EnableMTLS requires an upstream server to anchor the client-cert
		// requirement against. Silently allowing it would let tests believe
		// they're verifying mTLS while no upstream is even running.
		t.Fatalf("mcptest: EnableMTLS=true requires UpstreamProto to be set (e.g. \"http/1.1\")")
	}
	if opts.EnableMTLS && (opts.UpstreamProto == "grpc" || opts.UpstreamProto == "grpc-web" || opts.UpstreamProto == "ws") {
		// The gRPC, gRPC-Web, and WS upstream paths do not currently
		// provision a client-cert requirement; only http/1.1 supports
		// mTLS. Surface this so tests fail loudly instead of silently
		// running without mTLS. (USK-767 SafetyFilter scope is the WS
		// Send-direction filter, not mTLS-over-WS.)
		t.Fatalf("mcptest: EnableMTLS=true is not supported with UpstreamProto=%q", opts.UpstreamProto)
	}
}

// buildRunArgs constructs the args slice fed to mcpserver.Run. Defaults
// are tuned for headless test mode: an OS-assigned loopback port, an
// ephemeral CA, an isolated SQLite path and export directory under
// t.TempDir(). It also returns the effective export directory and the
// materialised -config path ("" when ConfigJSON is empty).
func buildRunArgs(t *testing.T, opts HarnessOptions, token string, httpsMat *HTTPSMaterial) (args []string, exportDir, configPath string) {
	t.Helper()
	logLevel := opts.LogLevel
	if logLevel == "" {
		logLevel = "error"
	}
	dbPath := filepath.Join(t.TempDir(), "harness.db")
	exportDir = t.TempDir()
	if v, ok := flagValue(opts.ExtraArgs, "export-dir"); ok {
		exportDir = v
	}
	args = []string{
		"-mcp-http-addr", "127.0.0.1:0",
		"-mcp-http-token", token,
		"-db", dbPath,
		"-export-dir", exportDir,
		"-log-level", logLevel,
		// httptest.NewTLSServer uses a self-signed leaf certificate that
		// the proxy's upstream-TLS verification would otherwise reject.
		// The harness is a test fixture targeting only loopback test
		// upstreams, so skipping verification is safe and necessary for
		// any scenario that drives traffic through the proxy.
		"-insecure",
	}
	_, hasCACert := flagValue(opts.ExtraArgs, "ca-cert")
	_, hasCAKey := flagValue(opts.ExtraArgs, "ca-key")
	if !hasCACert && !hasCAKey {
		args = append(args, "-ca-ephemeral")
	}
	if opts.TLSFingerprint != "" {
		args = append(args, "-tls-fingerprint", opts.TLSFingerprint)
	}
	if opts.MCPHTTPS != nil {
		host := opts.MCPHTTPS.BindHost
		if host == "" {
			host = "127.0.0.1"
		}
		args = append(args,
			"-mcp-https-addr", net.JoinHostPort(host, "0"),
			"-mcp-https-cert", httpsMat.CertPath,
			"-mcp-https-key", httpsMat.KeyPath,
		)
		if opts.MCPHTTPS.HTTPSOnly {
			args = append(args, "-no-http-mcp")
		}
	}
	if opts.ConfigJSON != "" {
		configPath = filepath.Join(t.TempDir(), "harness-config.json")
		if err := writeConfigFile(configPath, opts.ConfigJSON); err != nil {
			t.Fatalf("mcptest: write config file: %v", err)
		}
		args = append(args, "-config", configPath)
	}
	args = append(args, opts.ExtraArgs...)
	return args, exportDir, configPath
}

// flagValue reports the last value given for the named flag in args,
// accepting the four spellings the flag package parses: -name v, --name v,
// -name=v and --name=v. A trailing "-name" with no value reports ok with
// an empty value (flag.Parse would reject it anyway).
func flagValue(args []string, name string) (value string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := strings.TrimPrefix(args[i], "-")
		a = strings.TrimPrefix(a, "-")
		if a == args[i] {
			continue // not a flag
		}
		if a == name {
			ok = true
			value = ""
			if i+1 < len(args) {
				value = args[i+1]
				i++
			}
			continue
		}
		if strings.HasPrefix(a, name+"=") {
			ok = true
			value = strings.TrimPrefix(a, name+"=")
		}
	}
	return value, ok
}

// writeConfigFile materialises HarnessOptions.ConfigJSON to disk so that
// mcpserver.Run's `-config` flag can pick it up. Split out so tests that
// fake the filesystem can swap it without touching buildRunArgs.
func writeConfigFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

// buildUpstream constructs the optional upstream test server.
// Returns all-nil (with a nil error) when no upstream is requested.
// When EnableMTLS is set, the returned server is configured with
// tls.RequireAndVerifyClientCert plus a ClientCAs pool seeded from a
// freshly-generated test CA, and the corresponding client material is
// returned so the harness can hand the on-disk paths to the test.
//
// Every upstream is wired with a FingerprintObserver via
// installFingerprintObserver so tests can assert the TLS fingerprint
// profile (e.g. uTLS Chrome) configured on the proxy actually shaped
// the ClientHello on the wire (USK-727).
//
// Supported UpstreamProto values:
//   - "http/1.1": httptest TLS server with a fixed echo handler. mTLS
//     supported when EnableMTLS=true (handler echoes verified client CN).
//   - "grpc": httptest TLS server with EnableHTTP2=true hosting a
//     *grpc.Server with rawCodec + UnknownServiceHandler so any
//     "/svc/method" target is accepted. The fourth return value is a
//     gRPC hit counter incremented inside the gRPC stream handler so
//     tests can assert payload-level pipeline behavior. mTLS not
//     supported.
//   - "grpc-web": TLS+h2 listener hosting a hand-rolled http.Handler
//     that decodes inbound application/grpc-web+proto LPM frames and
//     writes back a single data frame plus a trailer frame. The fifth
//     return value is a gRPC-Web hit counter incremented inside the
//     handler. mTLS not supported.
//   - "ws": TLS (NextProtos=http/1.1) HTTP/1.1 server that performs the
//     RFC 6455 WebSocket handshake on /ws and counts every data frame
//     received. The sixth return value is a WS hit counter incremented
//     inside the WS serve loop so SafetyFilter tests can assert blocked
//     frames never reached the upstream. mTLS not supported.
//   - "capture": TLS (NextProtos=h2 only) upstream that peeks the raw
//     proxy→upstream ClientHello and parses the proxy's HTTP/2 send-shape.
//     The seventh return value is the *UpstreamCapture handle USK-1011
//     asserts fingerprint coherence against. mTLS not supported.
//
// validateOptions has already rejected unrecognised variants by the
// time this is called.
func buildUpstream(tb testing.TB, opts HarnessOptions, mtlsDir string) (*httptest.Server, *MTLSMaterial, *FingerprintObserver, *GRPCHitCounter, *GRPCWebHitCounter, *WSHitCounter, *UpstreamCapture, error) {
	switch opts.UpstreamProto {
	case "":
		return nil, nil, nil, nil, nil, nil, nil, nil
	case "grpc":
		srv, fpObs, hits, err := buildGRPCUpstream()
		if err != nil {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("build grpc upstream: %w", err)
		}
		return srv, nil, fpObs, hits, nil, nil, nil, nil
	case "grpc-web":
		srv, fpObs, hits, err := buildGRPCWebUpstream(tb)
		if err != nil {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("build grpc-web upstream: %w", err)
		}
		return srv, nil, fpObs, nil, hits, nil, nil, nil
	case "ws":
		srv, fpObs, hits, err := buildWSUpstream(opts.WSUpstreamMaxFrameSize)
		if err != nil {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("build ws upstream: %w", err)
		}
		return srv, nil, fpObs, nil, nil, hits, nil, nil
	case "capture":
		srv, capture, err := buildCaptureUpstream()
		if err != nil {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("build capture upstream: %w", err)
		}
		return srv, nil, nil, nil, nil, nil, capture, nil
	case "http/1.1":
		srv, mtls, fpObs, err := buildHTTP1Upstream(opts, mtlsDir)
		if err != nil {
			return nil, nil, nil, nil, nil, nil, nil, err
		}
		return srv, mtls, fpObs, nil, nil, nil, nil, nil
	default:
		// Should be unreachable: validateOptions already filtered.
		return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("unsupported UpstreamProto: %q", opts.UpstreamProto)
	}
}

// buildHTTP1Upstream stands up the HTTP/1.1 echo upstream, optionally with
// mTLS (RequireAndVerifyClientCert seeded from a freshly-generated test CA).
// Split out of buildUpstream so the top-level dispatch stays flat.
func buildHTTP1Upstream(opts HarnessOptions, mtlsDir string) (*httptest.Server, *MTLSMaterial, *FingerprintObserver, error) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		// In mTLS mode echo the verified client CN so tests can assert
		// the cert really reached the server. In plain mode emit the
		// historical fixed body so existing smoke tests keep matching.
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			_, _ = fmt.Fprintf(w, "mcptest upstream echo (client_cn=%s)\n",
				r.TLS.PeerCertificates[0].Subject.CommonName)
			return
		}
		_, _ = io.WriteString(w, "mcptest upstream echo\n")
	})

	if !opts.EnableMTLS {
		// httptest.NewTLSServer auto-configures a self-signed leaf cert
		// during StartTLS; we use NewUnstartedServer + a templated
		// tls.Config so we can layer GetConfigForClient on top for the
		// fingerprint observation hook.
		srv := httptest.NewUnstartedServer(handler)
		tlsCfg, fpObs := installFingerprintObserver(nil)
		srv.TLS = tlsCfg
		srv.StartTLS()
		return srv, nil, fpObs, nil
	}

	mtls, err := generateMTLSMaterial(mtlsDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate mTLS material: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mtls.CACertPEM) {
		return nil, nil, nil, fmt.Errorf("append test CA to pool")
	}

	srv := httptest.NewUnstartedServer(handler)
	tlsCfg, fpObs := installFingerprintObserver(&tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	})
	srv.TLS = tlsCfg
	srv.StartTLS()
	return srv, mtls, fpObs, nil
}

// runMCPServer is the goroutine entry point for the boot path. It
// builds a fresh flag.FlagSet (per the mcpserver.Run contract) and
// publishes the resolved listen address through addrCh; the final
// return value of Run lands in runErrCh.
func runMCPServer(ctx context.Context, args []string, addrCh, httpsAddrCh chan<- string, runErrCh chan<- error, reload *policyReloadDriver, hopts HarnessOptions) {
	fs := flag.NewFlagSet("mcptest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	runErrCh <- mcpserver.Run(ctx, fs, args, mcpserver.RunOptions{
		Version:             "mcptest",
		OriginalDstResolver: hopts.OriginalDstResolver,
		NameResolver:        hopts.NameResolver,
		PolicyReload:        reload.install,
		OnPolicyReload:      reload.report,
		OnHTTPListening: func(addr string) {
			// Non-blocking send: addrCh is buffered to size 1.
			// Guard with select so a misbehaving caller cannot
			// deadlock the boot goroutine if it reads addrCh
			// twice.
			select {
			case addrCh <- addr:
			default:
			}
		},
		OnHTTPSListening: func(addr string) {
			select {
			case httpsAddrCh <- addr:
			default:
			}
		},
	})
}

// waitForListening blocks until the MCP server publishes its listen
// address, mcpserver.Run exits early, or the boot timeout elapses. On
// the failure paths it cancels the run context and tears down the
// upstream test server before t.Fatal'ing.
func waitForListening(t *testing.T, addrCh <-chan string, runErrCh <-chan error, runCancel context.CancelFunc, upstream *httptest.Server) string {
	t.Helper()
	select {
	case addr := <-addrCh:
		return addr
	case err := <-runErrCh:
		runCancel()
		if upstream != nil {
			upstream.Close()
		}
		t.Fatalf("mcptest: mcpserver.Run exited before listening: %v", err)
	case <-time.After(15 * time.Second):
		runCancel()
		if upstream != nil {
			upstream.Close()
		}
		<-runErrCh
		t.Fatalf("mcptest: timed out waiting for MCP server to start listening")
	}
	return "" // unreachable; t.Fatalf above
}

// makeCleanup returns the Harness.Cleanup callback. Wrapped in a
// sync.Once so callers can safely invoke it multiple times (the
// example in the Issue uses defer h.Cleanup() in addition to
// t.Cleanup, which would otherwise fire the teardown twice).
//
// The proxy is stopped before the upstream: while mcpserver.Run is alive
// it holds pooled upstream connections open, so closing the upstream
// first made its Close wait on connections nobody was going to release
// (USK-1206). Once Run has returned, those connections are gone and the
// upstream closes at once.
func makeCleanup(t *testing.T, client *Client, upstream *httptest.Server, runCancel context.CancelFunc, runCtx context.Context, runErrCh <-chan error) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			client.Close()
			runCancel()
			select {
			case err := <-runErrCh:
				if err != nil && runCtx.Err() == nil {
					t.Errorf("mcptest: mcpserver.Run returned unexpected error: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("mcptest: mcpserver.Run did not exit within 10s of context cancel")
			}
			if upstream != nil {
				upstream.Close()
			}
		})
	}
}

// combineErrorText returns a unified error string from a ToolResult.
// Both transport errors (Err) and tool-reported errors (IsError +
// Text) qualify. Empty result means the call succeeded.
func combineErrorText(res ToolResult) string {
	if res.Err != nil {
		return res.Err.Error()
	}
	if res.IsError {
		return res.Text
	}
	return ""
}

// generateToken returns a 64-character hex string suitable for the MCP
// HTTP Bearer token. Mirrors mcp.GenerateToken's format so the token
// is indistinguishable from one generated by the production server.
func generateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
