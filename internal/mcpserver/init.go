package mcpserver

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/cert"
	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/connector/transport"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	h2pool "github.com/usk6666/yorishiro-proxy/internal/layer/http2/pool"
	"github.com/usk6666/yorishiro-proxy/internal/logging"
	"github.com/usk6666/yorishiro-proxy/internal/mcp"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
	"github.com/usk6666/yorishiro-proxy/internal/proxybuild"
	rulescommon "github.com/usk6666/yorishiro-proxy/internal/rules/common"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
	httprules "github.com/usk6666/yorishiro-proxy/internal/rules/http"
	sserules "github.com/usk6666/yorishiro-proxy/internal/rules/sse"
	wsrules "github.com/usk6666/yorishiro-proxy/internal/rules/ws"
	"github.com/usk6666/yorishiro-proxy/internal/safety"
)

// InfraResult holds infrastructure components initialized by InitInfra.
type InfraResult struct {
	Logger  *slog.Logger
	Store   *flow.SQLiteStore
	Cleanup func()
}

// InitInfra resolves the DB path, sets up the logger, opens the SQLite
// store, and starts the flow cleaner. The returned cleanup function closes
// all resources.
func InitInfra(ctx context.Context, cfg *config.Config) (*InfraResult, error) {
	// Apply smart DB path resolution: project name -> ~/.yorishiro-proxy/<name>.db.
	resolvedDBPath, err := config.ResolveDBPath(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path: %w", err)
	}
	cfg.DBPath = resolvedDBPath

	// Initialize logger.
	// Logs go to stderr by default (the logging package never writes to stdout),
	// keeping stdout clean for MCP JSON-RPC messages.
	logger, logCleanup, err := logging.Setup(logging.Config{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		File:   cfg.LogFile,
	})
	if err != nil {
		return nil, fmt.Errorf("init logger: %w", err)
	}
	slog.SetDefault(logger)

	// Sweep orphaned yorishiro-body-* temp files from prior crashed or killed
	// runs before initializing any further state. Failures are logged but
	// never block startup.
	config.SweepOrphanBodyFiles(config.ResolveBodySpillDir(cfg), logger)

	// Ensure the database directory exists (e.g. ~/.yorishiro-proxy/).
	if err := config.EnsureDBDir(cfg.DBPath); err != nil {
		logCleanup()
		return nil, fmt.Errorf("ensure db directory: %w", err)
	}

	// Initialize SQLite flow store.
	store, err := flow.NewSQLiteStore(ctx, cfg.DBPath, logger)
	if err != nil {
		logCleanup()
		return nil, fmt.Errorf("init flow store: %w", err)
	}

	// Build composite cleanup function.
	var cleanerStop func()
	cleanup := func() {
		if cleanerStop != nil {
			cleanerStop()
		}
		store.Close()
		logCleanup()
	}

	// Start flow cleaner if retention policy is configured.
	cleanerCfg := flow.CleanerConfig{
		MaxStreams: cfg.RetentionMaxFlows,
		MaxAge:     cfg.RetentionMaxAge,
		Interval:   cfg.CleanupInterval,
	}
	if cleanerCfg.Enabled() {
		cleaner := flow.NewCleaner(store, cleanerCfg, logger)
		cleaner.Start(ctx)
		cleanerStop = cleaner.Stop
		logger.Info("flow cleaner started",
			"max_flows", cleanerCfg.MaxStreams,
			"max_age", cleanerCfg.MaxAge,
			"interval", cleanerCfg.Interval)
	}

	return &InfraResult{Logger: logger, Store: store, Cleanup: cleanup}, nil
}

// InitFlowSink attaches the flow sink configured by proxyCfg.FlowSink to
// store (USK-1119). It must run right after the store opens and before
// anything writes. A sink that cannot open its file refuses boot: running
// without the configured replica would silently lose the evidence it
// exists to preserve. The store's Close flushes and closes the sink.
func InitFlowSink(store *flow.SQLiteStore, proxyCfg *config.ProxyConfig, logger *slog.Logger) error {
	if store == nil || proxyCfg == nil || proxyCfg.FlowSink == nil {
		return nil
	}
	if err := proxyCfg.FlowSink.Validate(); err != nil {
		return fmt.Errorf("flow sink config: %w", err)
	}
	r := proxyCfg.FlowSink.Resolved()
	dir, err := filepath.Abs(r.Dir)
	if err != nil {
		return fmt.Errorf("flow sink: resolve directory %q: %w", r.Dir, err)
	}
	sink, err := flow.NewFileSink(flow.SinkConfig{
		Dir:            dir,
		MaxFileBytes:   r.MaxFileBytes,
		MaxFiles:       r.MaxFiles,
		QueueMaxEvents: r.QueueMaxEvents,
		QueueMaxBytes:  r.QueueMaxBytes,
		IncludeBodies:  r.IncludeBodies,
		WireLevel:      r.WireLevel,
		Fsync:          r.Fsync,
	}, store, logger)
	if err != nil {
		logger.Error("flow sink failed to start", "dir", dir, "error", err)
		return fmt.Errorf("init flow sink: %w", err)
	}
	store.SetCommitObserver(sink)
	wireLevel := r.WireLevel
	if wireLevel == "" {
		wireLevel = "all"
	}
	logger.Info("flow sink started",
		"dir", dir,
		"run_id", sink.Stats().RunID,
		"max_file_bytes", r.MaxFileBytes,
		"max_files", r.MaxFiles,
		"queue_max_events", r.QueueMaxEvents,
		"queue_max_bytes", r.QueueMaxBytes,
		"include_bodies", r.IncludeBodies,
		"wire_level", wireLevel)
	return nil
}

// InitSafetyFilter creates a SafetyFilter engine from config file settings
// and CLI/env overrides. Returns nil if SafetyFilter is not enabled or not
// configured.
func InitSafetyFilter(cfg *config.Config, proxyCfg *config.ProxyConfig, logger *slog.Logger) (*safety.Engine, error) {
	sfCfg := proxyCfg.SafetyFilter

	// Determine if SafetyFilter is enabled.
	// Priority: CLI flag/env var > config file > default (disabled).
	enabled := false
	if sfCfg != nil {
		enabled = sfCfg.Enabled
	}
	if cfg.SafetyFilterEnabled != nil {
		enabled = *cfg.SafetyFilterEnabled
	}

	if !enabled {
		return nil, nil
	}

	// Build safety.Config from the config file settings.
	engineCfg := safety.Config{}
	if sfCfg != nil {
		// Validate before building.
		if err := config.ValidateSafetyFilterConfig(sfCfg); err != nil {
			return nil, fmt.Errorf("safety filter config: %w", err)
		}

		if sfCfg.Input != nil {
			for _, rule := range sfCfg.Input.Rules {
				rc := safety.RuleConfig{
					Preset:  rule.Preset,
					ID:      rule.ID,
					Name:    rule.Name,
					Pattern: rule.Pattern,
					Targets: rule.Targets,
				}

				// Set action: use section-level action if set, otherwise default to "block".
				action := "block"
				if sfCfg.Input.Action != "" {
					action = sfCfg.Input.Action
				}
				rc.Action = action

				engineCfg.InputRules = append(engineCfg.InputRules, rc)
			}
		}

		if sfCfg.Output != nil {
			for _, rule := range sfCfg.Output.Rules {
				rc := safety.RuleConfig{
					Preset:      rule.Preset,
					ID:          rule.ID,
					Name:        rule.Name,
					Pattern:     rule.Pattern,
					Targets:     rule.Targets,
					Replacement: rule.Replacement,
				}

				// Set action: use section-level action if set, otherwise default to "mask".
				action := "mask"
				if sfCfg.Output.Action != "" {
					action = sfCfg.Output.Action
				}
				rc.Action = action

				engineCfg.OutputRules = append(engineCfg.OutputRules, rc)
			}
		}
	}

	engine, err := safety.NewEngine(engineCfg)
	if err != nil {
		return nil, fmt.Errorf("init safety filter: %w", err)
	}

	logger.Info("safety filter enabled",
		"input_rules", len(engine.InputRules()),
		"output_rules", len(engine.OutputRules()))

	return engine, nil
}

// InitRateLimiter creates a RateLimiter and applies policy limits from the
// config.
func InitRateLimiter(policy *config.TargetScopePolicyConfig, logger *slog.Logger) *connector.RateLimiter {
	rl := connector.NewRateLimiter()
	if policy != nil && policy.RateLimits != nil {
		// Same conversion as the runtime reload (policySnapshot, USK-1115).
		rl.SetPolicyLimits(policyRateLimits(policy))
		logger.Info("rate limits policy loaded",
			"max_rps", policy.RateLimits.MaxRequestsPerSecond,
			"max_rps_per_host", policy.RateLimits.MaxRequestsPerHostPerSecond)
	}
	return rl
}

// InitBudgetManager creates a BudgetManager and applies the policy-layer
// diagnostic session budget from the config (USK-819). The Agent layer
// (MCP `security set_budget`) cannot exceed these limits — enforcement is
// already implemented inside BudgetManager.validateAgentBudgetLocked, this
// helper just feeds the operator-supplied ceiling at boot time so the
// JSON-config field stops being inert.
func InitBudgetManager(policy *config.TargetScopePolicyConfig, logger *slog.Logger) *connector.BudgetManager {
	bm := connector.NewBudgetManager()
	if policy != nil && policy.Budget != nil {
		// Same conversion as the runtime reload (policySnapshot, USK-1115).
		budget := policyBudget(policy)
		bm.SetPolicyBudget(budget)
		logger.Info("budget policy loaded",
			"max_total_requests", budget.MaxTotalRequests,
			"max_duration", budget.MaxDuration)
	}
	return bm
}

// InitPassthroughList creates and populates the TLS passthrough list from
// config.
func InitPassthroughList(cfg *config.Config, logger *slog.Logger) *connector.PassthroughList {
	passthrough := connector.NewPassthroughList()
	for _, pattern := range cfg.TLSPassthrough {
		if !passthrough.Add(pattern) {
			logger.Warn("ignoring invalid TLS passthrough pattern", "pattern", pattern)
		}
	}
	if passthrough.Len() > 0 {
		logger.Info("TLS passthrough configured", "patterns", passthrough.Len())
	}
	return passthrough
}

// InitTargetScope builds a TargetScope. It always returns a non-nil instance
// so a single shared pointer flows into BOTH the MCP control plane
// (mcp.NewConnector → s.connector.targetScope, mutated by
// `security set_target_scope`) AND the live data path (proxybuild.Deps.Scope
// → connector handler gates + pipeline HostScopeStep/HTTPScopeStep). When
// policy is nil the scope is empty (no policy rules, no agent rules) and
// CheckTarget allows everything — until an MCP `set_target_scope` adds agent
// rules, after which the same pointer is observed by every handler gate.
//
// USK-879: returning nil here decoupled the MCP-side scope from the data-path
// scope. The mcp.Server's finalizeDefaults synthesised a *separate* empty
// TargetScope when the supplied pointer was nil, so SetAgentRules mutated the
// MCP-only instance while the live CONNECT / plain-HTTP / SOCKS5 handler
// gates and the HostScope/HTTPScope steps continued to hold nil. AI agents
// scoping themselves via set_target_scope then routed denied traffic through
// the proxy as a transport with zero enforcement — a security contract
// violation. Always returning a fresh non-nil scope guarantees both layers
// observe the same mutations.
//
// The SOCKS5 negotiator picks up the scope via connector wiring (USK-690),
// not via a per-handler setter.
func InitTargetScope(policy *config.TargetScopePolicyConfig) *connector.TargetScope {
	targetScope := connector.NewTargetScope()
	if policy != nil {
		allows := ConvertTargetRules(policy.Allows)
		denies := ConvertTargetRules(policy.Denies)
		targetScope.SetPolicyRules(allows, denies)
	}
	return targetScope
}

// ConvertTargetRules converts config.TargetRuleConfig entries into
// connector.TargetRule values. Returns nil for an empty input.
//
// The rules are expected to have passed config.TargetScopePolicyConfig.Validate
// (LoadConfigs guarantees it for both boot sources). Schemes are lowercased
// here, mirroring the Agent layer's toTargetRules (USK-1084), so both layers
// hold the canonical §3.8 tokens; the config struct keeps the operator's
// spelling.
func ConvertTargetRules(cfgRules []config.TargetRuleConfig) []connector.TargetRule {
	if len(cfgRules) == 0 {
		return nil
	}
	rules := make([]connector.TargetRule, len(cfgRules))
	for i, r := range cfgRules {
		schemes := r.Schemes
		if len(schemes) > 0 {
			normalized := make([]string, len(schemes))
			for j, s := range schemes {
				normalized[j] = strings.ToLower(s)
			}
			schemes = normalized
		}
		rules[i] = connector.TargetRule{
			Hostname:   r.Hostname,
			Ports:      r.Ports,
			PathPrefix: r.PathPrefix,
			Schemes:    schemes,
		}
	}
	return rules
}

// ResolveHTTPToken returns the Bearer token to use for MCP HTTP
// authentication. If token is non-empty it is returned as-is. Otherwise
// a random token is generated and logged to stderr so the operator can
// retrieve it.
func ResolveHTTPToken(token string, logger *slog.Logger) (string, error) {
	if token != "" {
		return token, nil
	}
	generated, err := mcp.GenerateToken()
	if err != nil {
		return "", err
	}
	// Log the auto-generated token at Info (summary) and Debug (full value).
	// The token appears at Debug level only to avoid forwarding the credential
	// to centralized log aggregation systems.
	logger.Info("generated MCP HTTP Bearer token (check server.json or use -mcp-http-token to set explicitly)")
	logger.Debug("generated MCP HTTP Bearer token", "token", generated)
	return generated, nil
}

// InitCA initializes the CA for TLS interception using one of three modes:
//
//  1. Explicit: -ca-cert and -ca-key flags specify paths (loaded from files).
//  2. Auto-persist (default): CA is stored in ~/.yorishiro-proxy/ca/.
//     If files exist, the CA is loaded; otherwise a new CA is generated and saved.
//  3. Ephemeral: --ca-ephemeral generates an in-memory CA with no file persistence.
func InitCA(cfg *config.Config, logger *slog.Logger) (*cert.CA, error) {
	hasCert := cfg.CACertPath != ""
	hasKey := cfg.CAKeyPath != ""
	if hasCert != hasKey {
		return nil, fmt.Errorf("both -ca-cert and -ca-key must be specified together")
	}

	// Explicit mode: user-specified paths.
	if hasCert && hasKey {
		if cfg.CAEphemeral {
			return nil, fmt.Errorf("--ca-ephemeral cannot be used with -ca-cert/-ca-key")
		}
		ca := &cert.CA{}
		if err := ca.Load(cfg.CACertPath, cfg.CAKeyPath); err != nil {
			return nil, fmt.Errorf("load CA from %s / %s: %w", cfg.CACertPath, cfg.CAKeyPath, err)
		}
		ca.SetSource(cert.CASource{
			Persisted: true,
			CertPath:  cfg.CACertPath,
			KeyPath:   cfg.CAKeyPath,
			Explicit:  true,
		})
		logger.Info("loaded CA certificate", "cert_path", cfg.CACertPath)
		return ca, nil
	}

	// Ephemeral mode: in-memory only.
	if cfg.CAEphemeral {
		ca := &cert.CA{}
		if err := ca.Generate(); err != nil {
			return nil, fmt.Errorf("generate ephemeral CA: %w", err)
		}
		logger.Info("generated ephemeral CA certificate (in-memory only)")
		return ca, nil
	}

	// Auto-persist mode (default).
	return initCAAutoPersist(cfg, logger)
}

// initCAAutoPersist implements the auto-persist CA mode. It loads an
// existing CA from the default path, or generates and saves a new one.
func initCAAutoPersist(cfg *config.Config, logger *slog.Logger) (*cert.CA, error) {
	caDir := cert.DefaultCADir()
	certPath := cert.DefaultCACertPath()
	keyPath := cert.DefaultCAKeyPath()

	// Allow test override of the data directory.
	if cfg.CADataDir != "" {
		caDir = cfg.CADataDir
		certPath = filepath.Join(caDir, "ca.crt")
		keyPath = filepath.Join(caDir, "ca.key")
	}

	ca := &cert.CA{}

	// Try loading existing CA files.
	if _, err := os.Stat(certPath); err == nil {
		if err := ca.Load(certPath, keyPath); err != nil {
			return nil, fmt.Errorf("load persisted CA from %s: %w", certPath, err)
		}
		ca.SetSource(cert.CASource{
			Persisted: true,
			CertPath:  certPath,
			KeyPath:   keyPath,
		})
		logger.Info("loaded persisted CA certificate", "cert_path", certPath)
		return ca, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("check CA certificate file %s: %w", certPath, err)
	}

	// Generate a new CA.
	if err := ca.Generate(); err != nil {
		return nil, fmt.Errorf("generate CA: %w", err)
	}

	// Create CA directory with restrictive permissions.
	if err := os.MkdirAll(caDir, 0700); err != nil {
		logger.Warn("failed to create CA directory, continuing with ephemeral CA",
			"dir", caDir, "error", err)
		return ca, nil
	}

	// Save the CA files.
	if err := ca.Save(certPath, keyPath); err != nil {
		logger.Warn("failed to save CA certificate, continuing with ephemeral CA",
			"cert_path", certPath, "error", err)
		return ca, nil
	}

	ca.SetSource(cert.CASource{
		Persisted: true,
		CertPath:  certPath,
		KeyPath:   keyPath,
	})
	logger.Info("generated and saved CA certificate",
		"cert_path", certPath,
		"install_hint", "Install the CA certificate from the path above into your OS/browser trust store for HTTPS interception")
	return ca, nil
}

// InitPluginV2Engine constructs the pluginv2.Engine, ensures the
// pluginv2_kv table exists, and loads the typed pluginv2 plugin list from
// proxyCfg.Plugins. Errors propagate so misconfigured plugins fail boot
// (per-plugin OnError defaults to "skip" so individual broken plugins are
// tolerated without aborting the proxy).
func InitPluginV2Engine(ctx context.Context, store *flow.SQLiteStore, proxyCfg *config.ProxyConfig, logger *slog.Logger) (*pluginv2.Engine, error) {
	eng := pluginv2.NewEngine(logger)
	// USK-1408: plugin_max_body_size — the largest HTTP body any hook sees.
	eng.SetMaxBodySize(config.ResolvePluginMaxBodySize(proxyCfg))
	if err := eng.SetDB(ctx, store.DB()); err != nil {
		eng.Close()
		return nil, fmt.Errorf("init pluginv2 store: %w", err)
	}
	if len(proxyCfg.Plugins) > 0 {
		if err := eng.LoadPlugins(ctx, proxyCfg.Plugins); err != nil {
			eng.Close()
			return nil, fmt.Errorf("load pluginv2 plugins: %w", err)
		}
		logger.Info("pluginv2 plugins loaded", "count", len(proxyCfg.Plugins))
	}
	return eng, nil
}

// assembleLiveManager assembles the connector.BuildConfig and constructs
// the live RFC-001 proxybuild.Manager in one step. Extracted so the caller
// stays under the gocyclo budget.
func assembleLiveManager(
	cfg *config.Config,
	proxyCfg *config.ProxyConfig,
	store *flow.SQLiteStore,
	issuer *cert.Issuer,
	pluginv2Engine *pluginv2.Engine,
	holdQueue *rulescommon.HoldQueue,
	releaseTracker *rulescommon.ReleaseTracker,
	holdTracker *rulescommon.HoldTracker,
	httpInterceptEngine *httprules.InterceptEngine,
	wsInterceptEngine *wsrules.InterceptEngine,
	grpcInterceptEngine *grpcrules.InterceptEngine,
	sseInterceptEngine *sserules.InterceptEngine,
	httpTransformEngine *httprules.TransformEngine,
	sseTransformEngine *sserules.TransformEngine,
	passthrough *connector.PassthroughList,
	targetScope *connector.TargetScope,
	liveConns *connector.LiveConns,
	rateLimiter *connector.RateLimiter,
	budgetManager *connector.BudgetManager,
	safetyEngine *safety.Engine,
	perProtoSafety PerProtocolSafetyEngines,
	hostTLSRegistry *transport.HostTLSRegistry,
	socks5Negotiator *connector.SOCKS5Negotiator,
	recordScope *flow.RecordScope,
	liveOpts LiveManagerOptions,
	logger *slog.Logger,
) (*proxybuild.Manager, error) {
	buildCfg := NewLiveBuildConfig(cfg, proxyCfg, issuer, pluginv2Engine, hostTLSRegistry)
	return NewLiveManager(cfg, proxyCfg, store, issuer, pluginv2Engine,
		holdQueue, releaseTracker, holdTracker, httpInterceptEngine, wsInterceptEngine, grpcInterceptEngine, sseInterceptEngine,
		httpTransformEngine, sseTransformEngine, passthrough, targetScope, liveConns, rateLimiter, budgetManager, safetyEngine, perProtoSafety, buildCfg,
		socks5Negotiator, recordScope, liveOpts, logger)
}

// NewLiveBuildConfig assembles the connector.BuildConfig consumed by every
// per-listener stack. PluginV2Engine reaches every Layer construction site
// + the tls.on_handshake hook. Per-protocol caps (body spill, gRPC LPM, WS
// frame, SSE event) are resolved from proxyCfg via the config-package helpers.
func NewLiveBuildConfig(
	cfg *config.Config,
	proxyCfg *config.ProxyConfig,
	issuer *cert.Issuer,
	pluginv2Engine *pluginv2.Engine,
	hostTLSRegistry *transport.HostTLSRegistry,
) *connector.BuildConfig {
	bc := &connector.BuildConfig{
		ProxyConfig:        proxyCfg,
		Issuer:             issuer,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		PluginV2Engine:     pluginv2Engine,
		ALPNCache:          connector.NewALPNCache(connector.DefaultALPNCacheSize, connector.DefaultALPNCacheTTL),
		HTTP2Pool:          h2pool.New(h2pool.PoolOptions{}),
		BodySpillDir:       config.ResolveBodySpillDir(cfg),
		BodySpillThreshold: config.ResolveBodySpillThreshold(cfg),
		MaxRawCaptureSize:  config.ResolveMaxRawCaptureSize(cfg),
		// USK-862: HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS advertised to
		// clients on the inbound (ServerRole) Layer. Zero falls through to
		// the H2 layer default (defaultMaxConcurrentStreams = 500); see
		// internal/layer/http2/connstate.go.
		MaxConcurrentStreams: cfg.MaxConcurrentStreams,
		// USK-733: thread the runtime-mutable HostTLSRegistry into the live
		// dial path so `proxy_start(client_cert=..., client_key=...)`
		// updates reach the next outbound TLS handshake. The startup-time
		// HostTLSResolver and ClientCert snapshot below are kept as
		// fallbacks for hosts the registry has no entry for.
		HostTLSRegistry: hostTLSRegistry,
	}
	bc.HostTLSResolver = connector.NewHostTLSResolver(proxyCfg.HostTLS)
	bc.WSMaxFrameSize = config.ResolveWSMaxFrameSize(proxyCfg.WebSocket)
	bc.WSDeflateEnabled = config.ResolveWSDeflateEnabled(proxyCfg.WebSocket)
	// USK-854: WS hold-window keepalive injection. Opt-in by design (the
	// resolver returns false unless the operator set the config field).
	bc.WSHoldKeepaliveEnabled = config.ResolveWSHoldKeepaliveEnabled(proxyCfg.WebSocket)
	bc.WSHoldKeepaliveInterval = config.ResolveWSHoldKeepaliveInterval(proxyCfg.WebSocket)
	bc.GRPCMaxMessageSize = uint32(config.ResolveGRPCMaxMessageSize(proxyCfg.GRPC))
	bc.SSEMaxEventSize = config.ResolveSSEMaxEventSize(proxyCfg.SSE)
	// USK-802: per-Stream record caps for streaming protocols. Resolved into
	// BuildConfig so proxybuild's RecordStep construction picks up the
	// operator-configured value (or the package default when unset).
	bc.GRPCMaxMessagesPerStream = config.ResolveGRPCMaxMessagesPerStream(proxyCfg.GRPC)
	bc.SSEMaxEventsPerStream = config.ResolveSSEMaxEventsPerStream(proxyCfg.SSE)
	bc.MaxBodySize = config.ResolveMaxBodySize(proxyCfg)
	// USK-1408: record-only body cap, threaded to every listener's
	// RecordStep via Deps.RecordMaxBodySize below.
	bc.RecordMaxBodySize = config.ResolveMaxRecordBodySize(proxyCfg)
	// USK-1013 / USK-1438: default the upstream TLS fingerprint to "none"
	// (config.DefaultTLSFingerprint). Pass a nil cfg so the live-dial path keeps its proxyCfg-only
	// contract (it has historically not consulted top-level cfg.TLSFingerprint,
	// unlike the resend axis in InitTLSTransport).
	//
	// USK-1021: the stored value is the fingerprint *identity*, so an explicit
	// "none" is kept verbatim rather than flattened to "" — that keeps the
	// reporting surfaces able to distinguish "operator opted out" from
	// "nothing configured", and matches what a runtime proxy_start / configure
	// override installs. The sentinel is resolved to the standard crypto/tls
	// stack at the dial seam by bc.EffectiveUTLSProfile().
	bc.TLSFingerprint = config.ResolveTLSFingerprint(nil, proxyCfg)

	return bc
}

// LiveManagerOptions carries optional seams for NewLiveManager
// (USK-1316): the transparent listener's original-destination resolver
// and the name-binding resolver. The zero value uses the platform
// resolvers.
type LiveManagerOptions struct {
	OriginalDstResolver connector.OriginalDstResolver
	NameResolver        connector.NameResolver
}

// NewLiveManager constructs the live RFC-001 proxybuild.Manager. The
// StackFactory closure captures the per-process singletons (logger,
// store, build config, plugin engine, hold queue, rate limiter,
// passthrough list) so each StartNamed call assembles a Stack pointing
// at the same dependencies.
//
// SetMaxConnections / SetPeekTimeout are seeded from cfg so listener
// defaults match the legacy behavior; the Manager re-applies them to
// every newly-started listener via its stored values.
func NewLiveManager(
	cfg *config.Config,
	proxyCfg *config.ProxyConfig,
	store *flow.SQLiteStore,
	issuer *cert.Issuer,
	pluginv2Engine *pluginv2.Engine,
	holdQueue *rulescommon.HoldQueue,
	releaseTracker *rulescommon.ReleaseTracker,
	holdTracker *rulescommon.HoldTracker,
	httpInterceptEngine *httprules.InterceptEngine,
	wsInterceptEngine *wsrules.InterceptEngine,
	grpcInterceptEngine *grpcrules.InterceptEngine,
	sseInterceptEngine *sserules.InterceptEngine,
	httpTransformEngine *httprules.TransformEngine,
	sseTransformEngine *sserules.TransformEngine,
	passthrough *connector.PassthroughList,
	targetScope *connector.TargetScope,
	liveConns *connector.LiveConns,
	rateLimiter *connector.RateLimiter,
	budgetManager *connector.BudgetManager,
	safetyEngine *safety.Engine,
	perProtoSafety PerProtocolSafetyEngines,
	buildCfg *connector.BuildConfig,
	socks5Negotiator *connector.SOCKS5Negotiator,
	recordScope *flow.RecordScope,
	liveOpts LiveManagerOptions,
	logger *slog.Logger,
) (*proxybuild.Manager, error) {
	// PassthroughList, RateLimiter, and TargetScope come straight from
	// connector.* and are threaded directly into proxybuild.Deps so the
	// per-listener Pipeline's HostScopeStep / HTTPScopeStep enforces the
	// configured policy (USK-782 wiring fix surfacing as part of the
	// blocked-recording AC). socks5Negotiator is the process-singleton
	// owned by the caller (USK-770) so MCP socks5_auth runtime mutations
	// reach every listener built from this factory.
	// h1Metrics is constructed before NewManager so the same pointer is
	// captured by both: the Manager exposes it via H1UpstreamMetrics()
	// (consumed by the MCP query(resource:"status") tool), and the
	// factory closure threads it into every per-listener Deps so every
	// h1Chain / retryingUpstreamChannel updates the same Manager-level
	// counter set. USK-1000.
	h1Metrics := proxybuild.NewH1UpstreamMetrics()
	// h2Metrics is the USK-1001 h1-parity counter set for the HTTP/2
	// upstream redial / refused-retry surface. Same construction +
	// dual-plumb pattern as h1Metrics — one struct per Manager, shared
	// by every per-CONNECT redialChain via Deps.
	h2Metrics := proxybuild.NewH2UpstreamMetrics()
	// USK-1142: one capacity-rejection aggregator per Manager, shared by
	// every listener's FullListener (via Deps) and the TCP forward accept
	// loops (via the Manager) so query(status).connection_rejections and
	// the blocked_by="capacity" audit Streams see every refusal. It
	// writes through the same store and honours the same capture_scope
	// as the live RecordStep. It is process-lifetime (it outlives
	// proxy_stop / proxy_start, both of which go through StopAll), so it
	// is closed from the store's OnClose hook instead: at shutdown that
	// runs after the deferred StopAll and before the database closes,
	// aborting any queued audit writes rather than letting them fail
	// against a closed store.
	rejections := proxybuild.NewConnectionRejections(proxybuild.ConnectionRejectionsConfig{
		Store:  store,
		Scope:  recordScope,
		Logger: logger,
	})
	if store != nil {
		store.OnClose(rejections.Close)
	}
	// USK-1186: the static request-head bound from the config file's
	// request_timeout_ms (default when omitted, 0 when disabled); the
	// Manager seeding below carries the disabled state itself.
	staticRequestTimeout := bootRequestTimeout(proxyCfg)
	factoryOpts := func(ctx context.Context, name, addr string, lo proxybuild.ListenerOptions) (*proxybuild.Stack, error) {
		return proxybuild.BuildLiveStack(ctx, proxybuild.Deps{
			// USK-1316: per-listener transparent mode + test seams.
			TransparentMode:        lo.TransparentMode,
			TransparentPeekTimeout: lo.TransparentPeekTimeout,
			// USK-1117: per-listener forward_as_received.
			ForwardAsReceived:       lo.ForwardAsReceived,
			OriginalDstResolver:     liveOpts.OriginalDstResolver,
			NameResolver:            liveOpts.NameResolver,
			Logger:                  logger,
			ListenerName:            name,
			ListenAddr:              addr,
			FlowStore:               store,
			PluginV2Engine:          pluginv2Engine,
			BuildConfig:             buildCfg,
			HoldQueue:               holdQueue,
			InterceptReleaseTracker: releaseTracker,
			InterceptHoldTracker:    holdTracker,
			HTTPInterceptEngine:     httpInterceptEngine,
			WSInterceptEngine:       wsInterceptEngine,
			GRPCInterceptEngine:     grpcInterceptEngine,
			SSEInterceptEngine:      sseInterceptEngine,
			HTTPTransformEngine:     httpTransformEngine,
			SSETransformEngine:      sseTransformEngine,
			HTTPSafetyEngine:        perProtoSafety.HTTP,
			WSSafetyEngine:          perProtoSafety.WS,
			GRPCSafetyEngine:        perProtoSafety.GRPC,
			SafetyInputLogOnly:      perProtoSafety.LogOnly,
			PeekTimeout:             cfg.PeekTimeout,
			RequestTimeout:          staticRequestTimeout,
			MaxConnections:          cfg.MaxConnections,
			PassthroughList:         passthrough,
			Scope:                   targetScope,
			LiveConns:               liveConns,
			RateLimiter:             rateLimiter,
			BudgetManager:           budgetManager,
			SOCKS5Negotiator:        socks5Negotiator,
			RecordScope:             recordScope,
			// USK-802: per-Stream record caps surface via BuildConfig so a
			// single resolved value drives RecordStep construction across
			// every listener built by this factory.
			RecordGRPCMaxMessagesPerStream: buildCfg.GRPCMaxMessagesPerStream,
			RecordSSEMaxEventsPerStream:    buildCfg.SSEMaxEventsPerStream,
			// USK-1408: max_record_body_size.
			RecordMaxBodySize: buildCfg.RecordMaxBodySize,
			// USK-1000: shared HTTP/1.x upstream redial / replay counters.
			H1UpstreamMetrics: h1Metrics,
			// USK-1001: shared HTTP/2 upstream redial / refused-retry
			// counters (h1 parity). Same shared-singleton pattern.
			H2UpstreamMetrics: h2Metrics,
			// USK-1142: shared capacity-rejection aggregator.
			ConnectionRejections: rejections,
		})
	}
	factory := func(ctx context.Context, name, addr string) (*proxybuild.Stack, error) {
		return factoryOpts(ctx, name, addr, proxybuild.ListenerOptions{})
	}
	mgr, err := proxybuild.NewManager(proxybuild.ManagerConfig{
		Logger:                  logger,
		StackFactory:            factory,
		StackFactoryWithOptions: factoryOpts,
		// BuildConfig is the process-singleton handed to every Stack via
		// the factory closure. Sharing the same pointer with the Manager
		// lets Manager.SetUpstreamProxy mutate the live dial-path's
		// dynamic upstream-proxy slot at runtime (USK-734).
		BuildConfig: buildCfg,
		// USK-1000: bind the metrics counters so Manager.H1UpstreamMetrics
		// returns the same counters every Deps update.
		H1UpstreamMetrics: h1Metrics,
		// USK-1001: bind the h2 metrics counters so
		// Manager.H2UpstreamMetrics returns the same counters every
		// Deps update.
		H2UpstreamMetrics: h2Metrics,
		// USK-1142: bind the capacity-rejection aggregator so
		// Manager.ConnectionRejections reports what every listener and
		// TCP forward produced.
		ConnectionRejections: rejections,
	})
	if err != nil {
		return nil, fmt.Errorf("init proxybuild manager: %w", err)
	}
	mgr.SetPeekTimeout(cfg.PeekTimeout)
	// USK-844 / USK-1186: seed the Manager-level client timeout state from
	// the config file's request_timeout_ms / client_idle_timeout_ms so MCP
	// configure / proxy_start and query read a populated state, and so
	// listeners started later inherit it via StartNamed's tunable fan-out.
	applyBootClientTimeouts(mgr, proxyCfg)
	mgr.SetMaxConnections(cfg.MaxConnections)

	// issuer is reachable via buildCfg; kept on the parameter list for
	// future cleanup work (USK-697 connector-adapter migration).
	// safetyEngine is the read-only Policy Layer view consumed by the
	// `security` MCP tool — wired via mcp.NewPipeline in
	// buildMCPComponents, not via proxybuild.Deps.
	_ = issuer
	_ = safetyEngine
	return mgr, nil
}

// InitHostTLSRegistry builds a transport.HostTLSRegistry. The global
// mTLS client certificate comes from cfg.ClientCertPath / cfg.ClientKeyPath
// when both are set, otherwise from proxyCfg.ClientCertPath /
// proxyCfg.ClientKeyPath when both of those are set. Per-host entries come
// only from proxyCfg.HostTLS (the -config file's host_tls).
func InitHostTLSRegistry(cfg *config.Config, proxyCfg *config.ProxyConfig, logger *slog.Logger) (*transport.HostTLSRegistry, error) {
	reg := transport.NewHostTLSRegistry()

	if cfg.ClientCertPath != "" && cfg.ClientKeyPath != "" {
		globalTLS := &transport.HostTLSConfig{
			ClientCertPath: cfg.ClientCertPath,
			ClientKeyPath:  cfg.ClientKeyPath,
		}
		if err := globalTLS.Validate(); err != nil {
			return nil, fmt.Errorf("global client cert: %w", err)
		}
		reg.SetGlobal(globalTLS)
		logger.Info("global mTLS client certificate configured",
			"cert", cfg.ClientCertPath, "key", cfg.ClientKeyPath)
	}

	if proxyCfg.ClientCertPath != "" && proxyCfg.ClientKeyPath != "" && reg.Global() == nil {
		globalTLS := &transport.HostTLSConfig{
			ClientCertPath: proxyCfg.ClientCertPath,
			ClientKeyPath:  proxyCfg.ClientKeyPath,
		}
		if err := globalTLS.Validate(); err != nil {
			return nil, fmt.Errorf("proxy config global client cert: %w", err)
		}
		reg.SetGlobal(globalTLS)
		logger.Info("global mTLS client certificate configured from proxy config",
			"cert", proxyCfg.ClientCertPath, "key", proxyCfg.ClientKeyPath)
	}
	if err := applyHostTLSEntries(reg, proxyCfg.HostTLS, "proxy config ", logger); err != nil {
		return nil, err
	}

	return reg, nil
}

// applyHostTLSEntries adds per-host TLS configurations from a map to the
// registry.
func applyHostTLSEntries(reg *transport.HostTLSRegistry, entries map[string]*config.HostTLSEntry, prefix string, logger *slog.Logger) error {
	for hostname, entry := range entries {
		hostCfg := &transport.HostTLSConfig{
			ClientCertPath: entry.ClientCertPath,
			ClientKeyPath:  entry.ClientKeyPath,
			TLSVerify:      entry.TLSVerify,
			CABundlePath:   entry.CABundlePath,
		}
		if err := hostCfg.Validate(); err != nil {
			return fmt.Errorf("%shost_tls[%s]: %w", prefix, hostname, err)
		}
		reg.Set(hostname, hostCfg)
		logger.Info("per-host TLS configured", "source", prefix+"config", "host", hostname)
	}
	return nil
}

// InitTLSTransport builds the transport.TLSTransport implementation used
// by the typed-resend MCP tools (and exposed via configure_tool). uTLS
// transport is selected when a TLS fingerprint profile is set; the
// standard transport is used otherwise. The HostTLSRegistry threaded in
// here applies per-host mTLS / verify overrides.
//
// TLSFingerprint resolution order (USK-719, default "none" per USK-1438):
//
//  1. proxyCfg.TLSFingerprint — populated by `-tls-fingerprint` CLI flag
//     and by the proxy-config file's `tls_fingerprint`. This is the
//     surface most users discover first.
//  2. cfg.TLSFingerprint — populated by the top-level config file's
//     `tls_fingerprint`. Kept for backward compatibility.
//  3. "none" — the default when both are empty (config.DefaultTLSFingerprint).
//
// The "none" opt-out sentinel resolves to "" (via config.UTLSProfileFor) and
// falls back to StandardTransport.
//
// An unparseable profile name logs a warning and degrades to
// StandardTransport. Since USK-1032 all three entry points (config file via
// ProxyConfig.Validate, `-tls-fingerprint` via ApplyTLSFingerprintFlag, and
// the MCP proxy_start / configure tools) reject unknown names before boot
// reaches here, so this branch is defence-in-depth rather than the primary
// guard. It deliberately stays fail-soft: making it fail-hard would change
// the signature to return an error and add a new boot-failure mode for an
// input that is now unreachable.
func InitTLSTransport(cfg *config.Config, proxyCfg *config.ProxyConfig, reg *transport.HostTLSRegistry, logger *slog.Logger) transport.TLSTransport {
	fingerprint := config.UTLSProfileFor(config.ResolveTLSFingerprint(cfg, proxyCfg))

	if fingerprint != "" {
		profile, err := transport.ParseBrowserProfile(fingerprint)
		if err != nil {
			logger.Warn("invalid TLS fingerprint profile, using standard transport", "error", err)
			return &transport.StandardTransport{
				InsecureSkipVerify: cfg.InsecureSkipVerify,
				HostTLS:            reg,
			}
		}
		logger.Info("uTLS fingerprint enabled", "profile", profile.String())
		return &transport.UTLSTransport{
			Profile:            profile,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			HostTLS:            reg,
		}
	}
	return &transport.StandardTransport{
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		HostTLS:            reg,
	}
}
