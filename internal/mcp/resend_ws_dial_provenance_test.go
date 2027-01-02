package mcp

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// USK-1065: the WebSocket twin of USK-1056 (gRPC) and USK-1064 (HTTP).
// resend_ws / fuzz_ws derive useTLS from the recovered scheme. On a
// WebSocket-over-HTTP/2 flow (RFC 8441 extended CONNECT) that scheme is the
// client-declared :scheme, so a TLS h2 stream that declared `:scheme: http`
// (or none) used to be replayed in cleartext on port 80 with its recorded
// credentials. Stream.ConnInfo.TLSVersion is the independent observation:
// it may upgrade the dial to TLS and never rewrites a recorded value.

// saveUSK1065WSFlow stores a Stream + send Flow in the shape the live
// recorder produces for a WebSocket upgrade: Protocol "ws" (the stream is
// retagged after the 2xx), the send Flow's HTTPVersion is the producing
// Layer's version ("h2" / "h2c" for RFC 8441 extended CONNECT, whose
// Method is CONNECT; "http/1.1" for an Upgrade GET), Flow.URL carries the
// declared scheme and the client's authority, and ConnInfo.TLSVersion is
// what RecordStep stamps ("" leaves ConnInfo nil). It goes through the real
// SQLite store so Flow.URL takes its String()/url.Parse round-trip.
func saveUSK1065WSFlow(t *testing.T, store flow.Store, rawURL, httpVersion, observedTLS string) string {
	t.Helper()
	ctx := context.Background()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	id := "usk1065-" + uuid.NewString()
	st := &flow.Stream{ID: id, ConnID: uuid.NewString(), Protocol: "ws", Scheme: u.Scheme, State: "complete", Timestamp: time.Now().UTC()}
	if observedTLS != "" {
		st.ConnInfo = &flow.ConnectionInfo{TLSVersion: observedTLS, TLSCipher: "TLS_AES_128_GCM_SHA256", TLSALPN: "h2"}
	}
	if err := store.SaveStream(ctx, st); err != nil {
		t.Fatalf("SaveStream: %v", err)
	}
	method := "CONNECT"
	if strings.EqualFold(httpVersion, "http/1.1") {
		method = "GET"
	}
	send := &flow.Flow{
		StreamID:    id,
		Sequence:    0,
		Direction:   "send",
		Timestamp:   time.Now().UTC(),
		Method:      method,
		URL:         u,
		Headers:     map[string][]string{"authorization": {"Bearer recorded-secret"}},
		HTTPVersion: httpVersion,
	}
	if err := store.SaveFlow(ctx, send); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	return id
}

const (
	usk1065UpgradeMarker = "dialling with TLS"
	usk1065HostMarker    = "client-declared authority"
)

// TestBuildResendWSPlan_DialTLSFromObservedTransport covers Test Plan rows
// 1 and 2: the upgrade condition, and that only the transport changes.
func TestBuildResendWSPlan_DialTLSFromObservedTransport(t *testing.T) {
	cases := []struct {
		name        string
		flowURL     string
		flowVersion string
		observedTLS string
		input       resendWSInput

		wantUpgraded  bool
		wantUseTLS    bool
		wantAddr      string
		wantURLScheme string
		wantHostWarn  bool
	}{
		{
			// Row 1, the attack shape: h2 over TLS with `:scheme: http`.
			name: "h2_declared_http_with_observed_tls_upgrades", flowURL: "http://api.example.com/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (a) `:scheme` omitted: the blank survives the store.
			name: "h2_missing_scheme_with_observed_tls_upgrades", flowURL: "//api.example.com/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (b) h2 vs h2c is derived from the declared :scheme.
			name: "h2c_with_observed_tls_upgrades", flowURL: "http://api.example.com/ws", flowVersion: "h2c", observedTLS: "TLS 1.2",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (c) An HTTP/1.1 scheme is the Layer's config, not a claim.
			name: "http11_with_observed_tls_is_not_upgraded", flowURL: "http://api.example.com/ws", flowVersion: "http/1.1", observedTLS: "TLS 1.3",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (d) An unknown version gives no protocol provenance.
			name: "unversioned_with_observed_tls_is_not_upgraded", flowURL: "http://api.example.com/ws", flowVersion: "", observedTLS: "TLS 1.3",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (e) One-sided: no observation is not evidence.
			name: "h2_without_observation_stays_cleartext", flowURL: "http://api.example.com/ws", flowVersion: "h2",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (f) Never downgrade: an https recording stays on TLS.
			name: "h2_https_without_observation_stays_tls", flowURL: "https://api.example.com/ws", flowVersion: "h2",
			wantUseTLS: true, wantAddr: "api.example.com:443", wantURLScheme: "https", wantHostWarn: true,
		},
		{
			// (f') An https recording with an observation is already a TLS
			// dial; it is not reported as an upgrade.
			name: "h2_https_with_observation_is_not_an_upgrade", flowURL: "https://api.example.com/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			wantUseTLS: true, wantAddr: "api.example.com:443", wantURLScheme: "https", wantHostWarn: true,
		},
		{
			// (g) An explicit scheme is the escape hatch.
			name: "explicit_scheme_ws_disables_upgrade", flowURL: "http://api.example.com/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			input:      resendWSInput{Scheme: "ws"},
			wantUseTLS: false, wantAddr: "api.example.com:80", wantURLScheme: "http", wantHostWarn: true,
		},
		{
			// (h) target_addr redirects the dial; it does not disable the
			// upgrade, and the dial is no longer client-declared.
			name: "target_addr_is_dialled_with_tls", flowURL: "http://api.example.com/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			input:        resendWSInput{TargetAddr: "10.0.0.5:9443"},
			wantUpgraded: true, wantUseTLS: true, wantAddr: "10.0.0.5:9443", wantURLScheme: "http",
		},
		{
			// An explicit port is kept; only the transport changes.
			name: "explicit_port_is_kept_when_upgraded", flowURL: "http://api.example.com:8443/ws", flowVersion: "h2", observedTLS: "TLS 1.3",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:8443", wantURLScheme: "http", wantHostWarn: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			id := saveUSK1065WSFlow(t, store, tc.flowURL, tc.flowVersion, tc.observedTLS)
			s := mkServerFromLegacyDeps(legacyDeps{store: store})
			input := tc.input
			input.FlowID = id
			input.Opcode = "text"

			plan, err := s.buildResendWSPlan(context.Background(), &input)
			if err != nil {
				t.Fatalf("buildResendWSPlan: %v", err)
			}
			if plan.useTLS != tc.wantUseTLS || plan.dialAddr != tc.wantAddr {
				t.Errorf("dial = (%q, tls=%v), want (%q, tls=%v)", plan.dialAddr, plan.useTLS, tc.wantAddr, tc.wantUseTLS)
			}
			if plan.tlsUpgradedFromObservation != tc.wantUpgraded {
				t.Errorf("plan.tlsUpgradedFromObservation = %v, want %v", plan.tlsUpgradedFromObservation, tc.wantUpgraded)
			}
			if plan.upgradeURL.Scheme != tc.wantURLScheme {
				t.Errorf("plan.upgradeURL.Scheme = %q, want %q (the declared scheme is never rewritten)", plan.upgradeURL.Scheme, tc.wantURLScheme)
			}
			recorded, _ := url.Parse(tc.flowURL)
			if wantHost := recorded.Host; plan.upgradeURL.Host != wantHost {
				t.Errorf("plan.upgradeURL.Host = %q, want %q (the Host header is never rewritten)", plan.upgradeURL.Host, wantHost)
			}
			if got := containsSubstr(plan.warnings, usk1065UpgradeMarker); got != tc.wantUpgraded {
				t.Errorf("upgrade warning present = %v, want %v; warnings = %q", got, tc.wantUpgraded, plan.warnings)
			}
			if got := containsSubstr(plan.warnings, usk1065HostMarker); got != tc.wantHostWarn {
				t.Errorf("client-declared-authority warning present = %v, want %v; warnings = %q", got, tc.wantHostWarn, plan.warnings)
			}
			if tc.wantUpgraded {
				for _, want := range []string{`observed "` + tc.observedTLS + `"`, `scheme="ws"`, "that stream's connection"} {
					if !containsSubstr(plan.warnings, want) {
						t.Errorf("warnings = %q, want one containing %q", plan.warnings, want)
					}
				}
			}
		})
	}
}

// TestBuildResendWSPlan_FromScratchHasNoDialWarnings is Test Plan row 2(i):
// Mode B has no recording to reconcile.
func TestBuildResendWSPlan_FromScratchHasNoDialWarnings(t *testing.T) {
	s := mkServerFromLegacyDeps(legacyDeps{store: newTestStore(t)})
	plan, err := s.buildResendWSPlan(context.Background(), &resendWSInput{TargetAddr: "api.example.com:80", Path: "/ws", Opcode: "text"})
	if err != nil {
		t.Fatalf("buildResendWSPlan: %v", err)
	}
	if plan.useTLS || plan.tlsUpgradedFromObservation || len(plan.warnings) != 0 {
		t.Errorf("plan = (tls=%v, upgraded=%v, warnings=%q), want a cleartext dial with no warnings", plan.useTLS, plan.tlsUpgradedFromObservation, plan.warnings)
	}
}

// TestBuildResendWSPlan_UpgradeQuotesRecordedStrings is Test Plan row 3:
// the observed version can be imported verbatim (manage import_flows) and
// warnings[] bypasses the Output Filter, so it is %q-quoted (CWE-117).
func TestBuildResendWSPlan_UpgradeQuotesRecordedStrings(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1065WSFlow(t, store, "http://api.example.com/ws", "h2", "TLS 1.3\nINJECTED")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	plan, err := s.buildResendWSPlan(context.Background(), &resendWSInput{FlowID: id, Opcode: "text"})
	if err != nil {
		t.Fatalf("buildResendWSPlan: %v", err)
	}
	if !plan.tlsUpgradedFromObservation {
		t.Fatal("plan.tlsUpgradedFromObservation = false, want true")
	}
	for _, w := range plan.warnings {
		if strings.Contains(w, "\n") {
			t.Errorf("warning carries a raw newline: %q", w)
		}
	}
	if !containsSubstr(plan.warnings, `"TLS 1.3\nINJECTED"`) {
		t.Errorf("warnings = %q, want the observed version %%q-quoted", plan.warnings)
	}
}

// TestBuildResendWSPlan_HostProvenanceWarning is Test Plan row 4: without
// target_addr the dial target is the recorded, client-declared authority
// on every HTTP version.
func TestBuildResendWSPlan_HostProvenanceWarning(t *testing.T) {
	for _, version := range []string{"h2", "http/1.1"} {
		t.Run(version, func(t *testing.T) {
			store := newTestStore(t)
			id := saveUSK1065WSFlow(t, store, "https://api.example.com/ws", version, "")
			s := mkServerFromLegacyDeps(legacyDeps{store: store})
			plan, err := s.buildResendWSPlan(context.Background(), &resendWSInput{FlowID: id, Opcode: "text"})
			if err != nil {
				t.Fatalf("buildResendWSPlan: %v", err)
			}
			if !containsSubstr(plan.warnings, usk1065HostMarker) || !containsSubstr(plan.warnings, `"api.example.com"`) {
				t.Errorf("warnings = %q, want a client-declared-authority note with the authority %%q-quoted", plan.warnings)
			}
			if !containsSubstr(plan.warnings, "target_addr") {
				t.Errorf("warnings = %q, want the note to name target_addr", plan.warnings)
			}
		})
	}
}

// TestBuildResendWSPlan_DoesNotTouchRecording: the source Flow.URL and
// Stream stay as recorded after an upgraded plan is built.
func TestBuildResendWSPlan_DoesNotTouchRecording(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1065WSFlow(t, store, "http://api.example.com/ws", "h2", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	plan, err := s.buildResendWSPlan(context.Background(), &resendWSInput{FlowID: id, Opcode: "text"})
	if err != nil {
		t.Fatalf("buildResendWSPlan: %v", err)
	}
	if !plan.tlsUpgradedFromObservation {
		t.Fatal("plan.tlsUpgradedFromObservation = false, want true")
	}
	st, err := store.GetStream(context.Background(), id)
	if err != nil {
		t.Fatalf("GetStream: %v", err)
	}
	if st.Scheme != "http" {
		t.Errorf("Stream.Scheme = %q, want http", st.Scheme)
	}
	flows, err := store.GetFlows(context.Background(), id, flow.FlowListOptions{})
	if err != nil || len(flows) == 0 {
		t.Fatalf("GetFlows: %v (%d flows)", err, len(flows))
	}
	if flows[0].URL.Scheme != "http" || flows[0].HTTPVersion != "h2" {
		t.Errorf("source flow = (%q, %q), want (http, h2)", flows[0].URL.Scheme, flows[0].HTTPVersion)
	}
}

// TestWrapResendWSRunError_ExplainsObservedTransportUpgrade is Test Plan
// row 7. The non-upgraded wrap stays byte-identical.
func TestWrapResendWSRunError_ExplainsObservedTransportUpgrade(t *testing.T) {
	inner := errors.New("tls handshake api.example.com: EOF")
	unchanged := "resend_ws: " + inner.Error()

	if got := wrapResendWSRunError(&resendWSPlan{}, inner).Error(); got != unchanged {
		t.Errorf("non-upgraded error = %q, want exactly %q", got, unchanged)
	}

	err := wrapResendWSRunError(&resendWSPlan{
		useTLS:                     true,
		tlsUpgradedFromObservation: true,
		declaredScheme:             "http",
		observedUpstreamTLSVersion: "TLS 1.3",
	}, inner)
	if !errors.Is(err, inner) {
		t.Error("errors.Is(err, inner) = false, want true")
	}
	for _, want := range []string{"resend_ws: " + inner.Error(), "upgraded to TLS", `observed "TLS 1.3"`, `scheme was "http"`, `scheme="ws"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err.Error(), want)
		}
	}
}

// TestHandleResendWS_UpgradedDialJudgedOnTransportScheme is Test Plan row
// 5: once upgraded, the wire legs are judged on https (the transport that is
// actually used), so a deny scoped to https on the host blocks the resend
// before any dial.
func TestHandleResendWS_UpgradedDialJudgedOnTransportScheme(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1065WSFlow(t, store, "http://blocked.invalid/ws", "h2", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{
		store:       store,
		targetScope: newScopeWithRules(t, nil, nil, nil, []connector.TargetRule{{Hostname: "blocked.invalid", Schemes: []string{"https"}}}),
	})
	timeout := 500
	_, _, err := s.handleResendWS(context.Background(), nil, resendWSInput{FlowID: id, Opcode: "text", Payload: "hi", TimeoutMs: &timeout})
	if err == nil || !strings.Contains(err.Error(), "blocked by agent deny rule") {
		t.Fatalf("handleResendWS error = %v, want a target scope block", err)
	}
}

// TestBuildFuzzWSPlan_CarriesDialProvenance is Test Plan row 8: fuzz_ws
// reuses the builder, so its base plan dials TLS and carries both notes,
// and a variant's clone does not share the warnings slice.
func TestBuildFuzzWSPlan_CarriesDialProvenance(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1065WSFlow(t, store, "http://api.example.com/ws", "h2", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	plan, err := s.buildFuzzWSPlan(context.Background(), &fuzzWSInput{
		FlowID:    id,
		Opcode:    "text",
		Positions: []fuzzWSPosition{{Path: "payload", Payloads: []string{"a", "b"}}},
	})
	if err != nil {
		t.Fatalf("buildFuzzWSPlan: %v", err)
	}
	if !plan.base.useTLS || plan.base.dialAddr != "api.example.com:443" {
		t.Errorf("base dial = (%q, tls=%v), want (api.example.com:443, tls=true)", plan.base.dialAddr, plan.base.useTLS)
	}
	for _, marker := range []string{usk1065UpgradeMarker, usk1065HostMarker} {
		if !containsSubstr(plan.base.warnings, marker) {
			t.Errorf("base warnings = %q, want one containing %q", plan.base.warnings, marker)
		}
	}
	if len(plan.base.warnings) == 0 {
		t.Fatal("base warnings empty; cannot check the clone")
	}
	clone := cloneResendWSPlanForFuzz(plan.base)
	original := plan.base.warnings[0]
	clone.warnings[0] = "mutated"
	if plan.base.warnings[0] != original {
		t.Errorf("mutating the clone's warnings changed the base: %q", plan.base.warnings[0])
	}
}
