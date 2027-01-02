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
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
)

// USK-1064: the HTTP twin of USK-1056. resend_http / fuzz_http derive the
// dial from the recovered HTTPMessage's Scheme / Authority. On an
// HTTP/2-origin flow the scheme is the client-declared :scheme, so an
// h2-over-TLS request carrying `:scheme: http` used to be replayed in
// cleartext on port 80. Stream.ConnInfo.TLSVersion — the TLS version the
// proxy itself observed on the upstream leg — is the second, independent
// source: it may upgrade the dial to TLS, and never rewrites the scheme.

// saveUSK1064HTTPFlow stores a Stream + send Flow in the shape the live
// recorder produces for an HTTP request: Stream.Scheme mirrors the
// client-declared scheme (RecordStep semanticScheme), the send Flow carries
// the producing Layer's version (httpaggregator stamps "h2c" for an h2
// request whose :scheme is http — HTTPVersionFromH2Scheme), and
// ConnInfo.TLSVersion is what RecordStep.updateStreamTLS writes from the
// upstream leg's TLS snapshot ("" leaves ConnInfo nil). It goes through the
// real SQLite store so Flow.URL takes its String()/url.Parse round-trip.
func saveUSK1064HTTPFlow(t *testing.T, store flow.Store, rawURL, httpVersion, observedTLS string) string {
	t.Helper()
	ctx := context.Background()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	id := "usk1064-" + uuid.NewString()
	st := &flow.Stream{ID: id, ConnID: uuid.NewString(), Protocol: "http", Scheme: u.Scheme, State: "complete", Timestamp: time.Now().UTC()}
	if observedTLS != "" {
		st.ConnInfo = &flow.ConnectionInfo{TLSVersion: observedTLS, TLSCipher: "TLS_AES_128_GCM_SHA256", TLSALPN: "h2"}
	}
	if err := store.SaveStream(ctx, st); err != nil {
		t.Fatalf("SaveStream: %v", err)
	}
	send := &flow.Flow{
		StreamID:    id,
		Sequence:    0,
		Direction:   "send",
		Timestamp:   time.Now().UTC(),
		Method:      "GET",
		URL:         u,
		Headers:     map[string][]string{"authorization": {"Bearer recorded-secret"}},
		HTTPVersion: httpVersion,
	}
	if err := store.SaveFlow(ctx, send); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	return id
}

func containsSubstr(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

const (
	usk1064UpgradeMarker = "dialling with TLS"
	usk1064HostMarker    = "client-declared authority"
)

// TestBuildResendHTTPEnvelope_DialTLSFromObservedTransport covers Test Plan
// rows 3-7: the eligibility rule of the upgrade and that it never distorts
// the request. In every case msg.Scheme must stay the recovered value.
func TestBuildResendHTTPEnvelope_DialTLSFromObservedTransport(t *testing.T) {
	cases := []struct {
		name        string
		flowURL     string
		flowVersion string
		observedTLS string
		input       resendHTTPInput

		wantUpgraded bool
		wantUseTLS   bool
		wantAddr     string
		wantScheme   string
		wantVersion  string
		wantErr      string
	}{
		{
			// The attack shape: h2 over TLS with `:scheme: http`.
			name: "h2c_recorded_with_observed_tls_upgrades", flowURL: "http://api.example.com/x", flowVersion: "h2c", observedTLS: "TLS 1.3",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantScheme: "http", wantVersion: "h2",
		},
		{
			// Row 3: `:scheme` omitted — the blank survives the store and
			// the fallback resolves "http".
			name: "schemeless_h2_with_observed_tls_upgrades", flowURL: "//api.example.com/x", flowVersion: "h2", observedTLS: "TLS 1.3",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantScheme: "http", wantVersion: "h2",
		},
		{
			// One-sided: no observation is not evidence.
			name: "h2c_without_observation_stays_cleartext", flowURL: "http://api.example.com/x", flowVersion: "h2c",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantScheme: "http", wantVersion: "h2c",
		},
		{
			// Row 4: an HTTP/1.x scheme is the Layer's config, not a client
			// claim (tcp_forwards tls:false upstream_tls:true shape).
			name: "http11_with_observed_tls_is_not_upgraded", flowURL: "http://api.example.com/x", flowVersion: "http/1.1", observedTLS: "TLS 1.3",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantScheme: "http", wantVersion: "http/1.1",
		},
		{
			// Row 5: an unknown version gives no protocol provenance.
			name: "unversioned_with_observed_tls_is_not_upgraded", flowURL: "http://api.example.com/x", flowVersion: "", observedTLS: "TLS 1.3",
			wantUseTLS: false, wantAddr: "api.example.com:80", wantScheme: "http", wantVersion: "http/1.1",
		},
		{
			// Row 6: an explicit scheme is the escape hatch.
			name: "explicit_scheme_http_disables_upgrade", flowURL: "http://api.example.com/x", flowVersion: "h2c", observedTLS: "TLS 1.3",
			input:      resendHTTPInput{Scheme: "http"},
			wantUseTLS: false, wantAddr: "api.example.com:80", wantScheme: "http", wantVersion: "h2c",
		},
		{
			// Row 6: an explicit h2c asks for cleartext HTTP/2.
			name: "explicit_http_version_h2c_disables_upgrade", flowURL: "http://api.example.com/x", flowVersion: "h2c", observedTLS: "TLS 1.3",
			input:      resendHTTPInput{HTTPVersion: "h2c"},
			wantUseTLS: false, wantAddr: "api.example.com:80", wantScheme: "http", wantVersion: "h2c",
		},
		{
			// Row 6: an explicit h2 with no scheme is checked against the
			// transport, so it is accepted once upgraded.
			name: "explicit_http_version_h2_succeeds_when_upgraded", flowURL: "http://api.example.com/x", flowVersion: "h2c", observedTLS: "TLS 1.3",
			input:        resendHTTPInput{HTTPVersion: "h2"},
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:443", wantScheme: "http", wantVersion: "h2",
		},
		{
			// ... and still rejected without an observation.
			name: "explicit_http_version_h2_rejected_without_observation", flowURL: "http://api.example.com/x", flowVersion: "h2c",
			input:   resendHTTPInput{HTTPVersion: "h2"},
			wantErr: "h2 requires scheme https",
		},
		{
			// Never downgrade: an https recording stays on TLS.
			name: "h2_https_without_observation_stays_tls", flowURL: "https://api.example.com/x", flowVersion: "h2",
			wantUseTLS: true, wantAddr: "api.example.com:443", wantScheme: "https", wantVersion: "h2",
		},
		{
			// An explicit port is kept; only the transport changes.
			name: "explicit_port_is_kept_when_upgraded", flowURL: "http://api.example.com:8443/x", flowVersion: "h2c", observedTLS: "TLS 1.2",
			wantUpgraded: true, wantUseTLS: true, wantAddr: "api.example.com:8443", wantScheme: "http", wantVersion: "h2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			id := saveUSK1064HTTPFlow(t, store, tc.flowURL, tc.flowVersion, tc.observedTLS)
			s := mkServerFromLegacyDeps(legacyDeps{store: store})
			input := tc.input
			input.FlowID = id

			env, meta, err := s.buildResendHTTPEnvelopeCore(context.Background(), &input, true)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("build error = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildResendHTTPEnvelopeCore: %v", err)
			}
			msg := env.Message.(*envelope.HTTPMessage)
			if msg.Scheme != tc.wantScheme {
				t.Errorf("msg.Scheme = %q, want %q (the scheme on the wire is never rewritten)", msg.Scheme, tc.wantScheme)
			}
			if msg.HTTPVersion != tc.wantVersion {
				t.Errorf("msg.HTTPVersion = %q, want %q", msg.HTTPVersion, tc.wantVersion)
			}
			if meta.TLSUpgraded != tc.wantUpgraded {
				t.Errorf("meta.TLSUpgraded = %v, want %v", meta.TLSUpgraded, tc.wantUpgraded)
			}
			addr, useTLS, _, err := resolveResendHTTPDial(msg, "", meta.TLSUpgraded)
			if err != nil {
				t.Fatalf("resolveResendHTTPDial: %v", err)
			}
			if useTLS != tc.wantUseTLS || addr != tc.wantAddr {
				t.Errorf("dial = (%q, tls=%v), want (%q, tls=%v)", addr, useTLS, tc.wantAddr, tc.wantUseTLS)
			}
			upgradeWarned := containsSubstr(meta.DialWarnings, usk1064UpgradeMarker)
			if upgradeWarned != tc.wantUpgraded {
				t.Errorf("upgrade warning present = %v, want %v; DialWarnings = %q", upgradeWarned, tc.wantUpgraded, meta.DialWarnings)
			}
			if tc.wantUpgraded {
				for _, want := range []string{`scheme "http"`, `observed "` + tc.observedTLS + `"`, `scheme="http"`} {
					if !containsSubstr(meta.DialWarnings, want) {
						t.Errorf("DialWarnings = %q, want one containing %q", meta.DialWarnings, want)
					}
				}
			}
		})
	}
}

// TestBuildResendHTTPEnvelope_UpgradeQuotesRecordedStrings: the observed
// version can be imported verbatim (manage import_flows) and warnings[]
// bypasses the Output Filter, so it is %q-quoted (CWE-117).
func TestBuildResendHTTPEnvelope_UpgradeQuotesRecordedStrings(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1064HTTPFlow(t, store, "http://api.example.com/x", "h2c", "TLS 1.3\nINJECTED")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	_, meta, err := s.buildResendHTTPEnvelopeCore(context.Background(), &resendHTTPInput{FlowID: id}, true)
	if err != nil {
		t.Fatalf("buildResendHTTPEnvelopeCore: %v", err)
	}
	if !meta.TLSUpgraded {
		t.Fatalf("meta.TLSUpgraded = false, want true")
	}
	for _, w := range meta.DialWarnings {
		if strings.Contains(w, "\n") {
			t.Errorf("warning carries a raw newline: %q", w)
		}
	}
	if !containsSubstr(meta.DialWarnings, `"TLS 1.3\nINJECTED"`) {
		t.Errorf("DialWarnings = %q, want the observed version %%q-quoted", meta.DialWarnings)
	}
}

// TestBuildResendHTTPEnvelope_DoesNotTouchRecording is Test Plan row 7:
// the source Flow.URL and Stream.Scheme stay as recorded.
func TestBuildResendHTTPEnvelope_DoesNotTouchRecording(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1064HTTPFlow(t, store, "http://api.example.com/x", "h2c", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	_, meta, err := s.buildResendHTTPEnvelopeCore(context.Background(), &resendHTTPInput{FlowID: id}, true)
	if err != nil {
		t.Fatalf("buildResendHTTPEnvelopeCore: %v", err)
	}
	if !meta.TLSUpgraded {
		t.Fatalf("meta.TLSUpgraded = false, want true")
	}
	st, err := store.GetStream(context.Background(), id)
	if err != nil {
		t.Fatalf("GetStream: %v", err)
	}
	if st.Scheme != "http" {
		t.Errorf("Stream.Scheme = %q, want %q", st.Scheme, "http")
	}
	flows, err := store.GetFlows(context.Background(), id, flow.FlowListOptions{})
	if err != nil || len(flows) == 0 {
		t.Fatalf("GetFlows: %v (%d flows)", err, len(flows))
	}
	if got := flows[0].URL.Scheme; got != "http" {
		t.Errorf("source Flow.URL.Scheme = %q, want %q", got, "http")
	}
	if flows[0].HTTPVersion != "h2c" {
		t.Errorf("source Flow.HTTPVersion = %q, want h2c", flows[0].HTTPVersion)
	}
}

// TestBuildResendHTTPEnvelope_HostProvenanceWarning is Test Plan row 8: a
// flow_id resend without override_host is told that the dial target is the
// client-declared authority; override_host, an explicit authority, or a
// from-scratch request carry no such note.
func TestBuildResendHTTPEnvelope_HostProvenanceWarning(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1064HTTPFlow(t, store, "https://api.example.com/x", "h2", "")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	cases := []struct {
		name  string
		input resendHTTPInput
		want  bool
	}{
		{name: "flow_id_without_override_host", input: resendHTTPInput{FlowID: id}, want: true},
		{name: "flow_id_with_override_host", input: resendHTTPInput{FlowID: id, OverrideHost: "127.0.0.1:8443"}},
		{name: "flow_id_with_explicit_authority", input: resendHTTPInput{FlowID: id, Authority: "other.example.com"}},
		{name: "from_scratch", input: resendHTTPInput{Method: "GET", Scheme: "https", Authority: "api.example.com", Path: "/"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input
			_, meta, err := s.buildResendHTTPEnvelopeCore(context.Background(), &input, true)
			if err != nil {
				t.Fatalf("buildResendHTTPEnvelopeCore: %v", err)
			}
			got := containsSubstr(meta.DialWarnings, usk1064HostMarker)
			if got != tc.want {
				t.Errorf("host-provenance warning present = %v, want %v; DialWarnings = %q", got, tc.want, meta.DialWarnings)
			}
			if tc.want && !containsSubstr(meta.DialWarnings, `"api.example.com"`) {
				t.Errorf("DialWarnings = %q, want the authority %%q-quoted", meta.DialWarnings)
			}
			if containsSubstr(meta.DialWarnings, usk1064UpgradeMarker) {
				t.Errorf("DialWarnings = %q, want no upgrade note (https recording)", meta.DialWarnings)
			}
		})
	}
}

// TestWrapResendHTTPRunError_ExplainsObservedTransportUpgrade is Test Plan
// row 9. The non-upgraded wrap stays byte-identical.
func TestWrapResendHTTPRunError_ExplainsObservedTransportUpgrade(t *testing.T) {
	inner := errors.New("tls handshake 127.0.0.1:8443: EOF")
	unchanged := "resend_http: " + inner.Error()

	if got := wrapResendHTTPRunError(resendHTTPEnvelopeMeta{}, inner).Error(); got != unchanged {
		t.Errorf("non-upgraded error = %q, want exactly %q", got, unchanged)
	}

	err := wrapResendHTTPRunError(resendHTTPEnvelopeMeta{
		TLSUpgraded:                true,
		DeclaredScheme:             "http",
		ObservedUpstreamTLSVersion: "TLS 1.3",
	}, inner)
	if !errors.Is(err, inner) {
		t.Error("errors.Is(err, inner) = false, want true")
	}
	for _, want := range []string{inner.Error(), "upgraded to TLS", `observed "TLS 1.3"`, `scheme was "http"`, `scheme="http"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err.Error(), want)
		}
	}
}

// TestHandleResendHTTP_UpgradedDialJudgedOnTransportScheme is Test Plan
// row 11: once upgraded, the wire legs are judged on https (the transport
// that is actually used), so a deny scoped to https on the host blocks the
// resend before any dial.
func TestHandleResendHTTP_UpgradedDialJudgedOnTransportScheme(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1064HTTPFlow(t, store, "http://blocked.invalid/x", "h2c", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{
		store:       store,
		targetScope: newScopeWithRules(t, nil, nil, nil, []connector.TargetRule{{Hostname: "blocked.invalid", Schemes: []string{"https"}}}),
	})
	timeout := 500
	_, _, err := s.handleResendHTTP(context.Background(), nil, resendHTTPInput{FlowID: id, TimeoutMs: &timeout})
	if err == nil || !strings.Contains(err.Error(), "blocked by agent deny rule") {
		t.Fatalf("handleResendHTTP error = %v, want a target scope block", err)
	}
}

// TestBuildFuzzHTTPPlan_CarriesDialWarningsWithBodyPosition is Test Plan
// row 10 at plan level: the variants dial TLS and the transport notes
// survive a body position (which drops only the USK-1400 truncation note).
func TestBuildFuzzHTTPPlan_CarriesDialWarningsWithBodyPosition(t *testing.T) {
	store := newTestStore(t)
	id := saveUSK1064HTTPFlow(t, store, "http://api.example.com/x", "h2c", "TLS 1.3")
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	for _, positions := range [][]fuzzHTTPPosition{
		nil,
		{{Path: "body", Payloads: []string{"a", "b"}}},
	} {
		plan, err := s.buildFuzzHTTPPlan(context.Background(), &fuzzHTTPInput{FlowID: id, Positions: positions})
		if err != nil {
			t.Fatalf("buildFuzzHTTPPlan(%d positions): %v", len(positions), err)
		}
		if !plan.useTLS || plan.dialAddr != "api.example.com:443" {
			t.Errorf("plan dial = (%q, tls=%v), want (api.example.com:443, tls=true)", plan.dialAddr, plan.useTLS)
		}
		if plan.baseMsg.Scheme != "http" {
			t.Errorf("plan.baseMsg.Scheme = %q, want http", plan.baseMsg.Scheme)
		}
		for _, marker := range []string{usk1064UpgradeMarker, usk1064HostMarker} {
			if !containsSubstr(plan.warnings, marker) {
				t.Errorf("plan.warnings (%d positions) = %q, want one containing %q", len(positions), plan.warnings, marker)
			}
		}
	}
}
