package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1430: resend_http with only flow_id sends the recorded HTTP/1.x
// request as the plain-HTTP forward proxy would have sent it: the header
// section byte-for-byte (names, casing, order, OWS) minus
// Proxy-Connection / Proxy-Authorization, deterministic across resends.
//
// The fixtures are recorded the way the live recorder stores a request
// the forward proxy received (internal/pipeline/record_step.go:
// RawBytes = the received head + body, Headers = keyValuesToMap of the
// parsed headers, URL from the wire path); the request is the
// differential oracle's Case 2 (internal/mcptest/differential_integration_test.go).

const replayTestResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

// startReplayCapture listens on loopback, reads one HTTP/1.x request per
// connection with the real parser, answers it and reports the exact bytes
// read from the connection.
func startReplayCapture(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hits := make(chan []byte, 32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var buf bytes.Buffer
				br := bufio.NewReader(io.TeeReader(c, &buf))
				req, err := parser.ParseRequest(br)
				if err == nil && req.Body != nil {
					_, _ = io.Copy(io.Discard, req.Body)
				}
				hits <- append([]byte(nil), buf.Bytes()...)
				_, _ = c.Write([]byte(replayTestResponse))
			}(c)
		}
	}()
	return ln.Addr().String(), hits
}

func waitReplayHit(t *testing.T, hits <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-hits:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("upstream received no request")
		return nil
	}
}

func assertNoReplayHit(t *testing.T, hits <-chan []byte) {
	t.Helper()
	select {
	case b := <-hits:
		t.Errorf("upstream received a request, want none: %q", b)
	case <-time.After(200 * time.Millisecond):
	}
}

// replaySeed is one recorded HTTP/1.x send Flow.
type replaySeed struct {
	raw      string            // Flow.RawBytes ("" = none recorded)
	scheme   string            // Stream.Scheme / URL scheme
	version  string            // Flow.HTTPVersion
	body     []byte            // Flow.Body
	metadata map[string]string // Flow.Metadata
	// headers overrides the parsed header map (for a head that does not
	// parse); nil = keyValuesToMap of the parsed headers.
	headers map[string][]string
	method  string // used when raw does not parse
	url     string // used when raw does not parse
}

// seedReplayFlow stores s like RecordStep does and returns the stream id.
func seedReplayFlow(t *testing.T, store flow.Store, s replaySeed) string {
	t.Helper()
	ctx := context.Background()
	id := "usk1430-" + uuid.NewString()
	if s.scheme == "" {
		s.scheme = "http"
	}
	if err := store.SaveStream(ctx, &flow.Stream{ID: id, Protocol: "http", Scheme: s.scheme, State: "complete", Timestamp: time.Now().UTC()}); err != nil {
		t.Fatalf("SaveStream: %v", err)
	}
	f := &flow.Flow{
		StreamID:    id,
		Direction:   "send",
		Timestamp:   time.Now().UTC(),
		HTTPVersion: s.version,
		Body:        s.body,
		Metadata:    s.metadata,
		Headers:     s.headers,
		Method:      s.method,
	}
	if s.raw != "" {
		f.RawBytes = []byte(s.raw)
	}
	if req, err := parser.ParseRequest(bufio.NewReader(strings.NewReader(s.raw))); err == nil {
		f.Method = req.Method
		if f.Headers == nil {
			f.Headers = map[string][]string{}
			for _, h := range req.Headers {
				f.Headers[h.Name] = append(f.Headers[h.Name], h.Value)
			}
		}
		authority := req.Headers.Get("Host")
		target := req.RequestURI
		if i := strings.Index(target, "://"); i > 0 {
			rest := target[i+3:]
			end := strings.IndexAny(rest, "/?")
			if end < 0 {
				end = len(rest)
			}
			if authority == "" {
				authority = rest[:end]
			}
			target = rest[end:]
		}
		path, rawQuery, _ := strings.Cut(target, "?")
		f.URL = envelope.URLFromWirePath(s.scheme, authority, path, rawQuery)
	} else if s.url != "" {
		u, err := url.Parse(s.url)
		if err != nil {
			t.Fatalf("parse %q: %v", s.url, err)
		}
		f.URL = u
	}
	if err := store.SaveFlow(ctx, f); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	return id
}

func setupReplaySession(t *testing.T, opts ...ServerOption) (*gomcp.ClientSession, flow.Store) {
	t.Helper()
	ctx := context.Background()
	store := newTestStore(t)
	srv := newServer(ctx, nil, store, nil, opts...)
	ct, st := gomcp.NewInMemoryTransports()
	ss, err := srv.server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })
	client := gomcp.NewClient(&gomcp.Implementation{Name: "usk-1430", Version: "v0.0.1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, store
}

func callReplayResend(t *testing.T, cs *gomcp.ClientSession, args map[string]any) (*gomcp.CallToolResult, resendHTTPResult) {
	t.Helper()
	if _, ok := args["timeout_ms"]; !ok {
		args["timeout_ms"] = 5000
	}
	res, err := cs.CallTool(context.Background(), &gomcp.CallToolParams{Name: "resend_http", Arguments: args})
	if err != nil {
		t.Fatalf("CallTool resend_http: %v", err)
	}
	var out resendHTTPResult
	if !res.IsError {
		if err := json.Unmarshal([]byte(extractTextContent(res)), &out); err != nil {
			t.Fatalf("decode resend_http result: %v (%s)", err, extractTextContent(res))
		}
	}
	return res, out
}

func mustResendOK(t *testing.T, cs *gomcp.ClientSession, args map[string]any) resendHTTPResult {
	t.Helper()
	res, out := callReplayResend(t, cs, args)
	if res.IsError {
		t.Fatalf("resend_http failed: %s", extractTextContent(res))
	}
	return out
}

func replayCase2(up string) string {
	return "POST http://" + up + "/differential/post HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"host: " + up + "\r\n" +
		"Proxy-Connection: Keep-Alive\r\n" +
		"X-Dup: one\r\n" +
		"x-dup: two\r\n" +
		"proxy-authorization: Basic dXNlcjpwYXNz\r\n" +
		"Content-Type: application/json\r\n" +
		"content-length: 15\r\n" +
		"\r\n" + `{"k":"v","n":1}`
}

// TestResendHTTP_FlowIDReplaysRecordedHeaderSection is Test Plan row 2.
func TestResendHTTP_FlowIDReplaysRecordedHeaderSection(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := seedReplayFlow(t, store, replaySeed{raw: replayCase2(up), version: "http/1.1", body: []byte(`{"k":"v","n":1}`)})

	want := "POST /differential/post HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"host: " + up + "\r\n" +
		"X-Dup: one\r\n" +
		"x-dup: two\r\n" +
		"Content-Type: application/json\r\n" +
		"content-length: 15\r\n" +
		"\r\n" + `{"k":"v","n":1}`
	for i := 0; i < 5; i++ {
		mustResendOK(t, cs, map[string]any{"flow_id": id})
		if got := waitReplayHit(t, hits); string(got) != want {
			t.Fatalf("resend %d: upstream received\n%q\nwant\n%q", i+1, got, want)
		}
	}
}

// TestResendHTTP_FlowIDDropsProxyHeadersAnyCasing is Test Plan row 3.
func TestResendHTTP_FlowIDDropsProxyHeadersAnyCasing(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	raw := "GET http://" + up + "/p HTTP/1.1\r\n" +
		"Host: " + up + "\r\n" +
		"PROXY-AUTHORIZATION: Basic YTpi\r\n" +
		"proxy-connection: keep-alive\r\n" +
		"Proxy-Authorization: Basic\r\n  Zm9sZA==\r\n" +
		"X-Keep: yes\r\n" +
		"\r\n"
	id := seedReplayFlow(t, store, replaySeed{raw: raw, version: "http/1.1"})
	ctx := context.Background()
	before, err := store.GetFlows(ctx, id, flow.FlowListOptions{Direction: "send"})
	if err != nil || len(before) != 1 {
		t.Fatalf("GetFlows before = %d, %v", len(before), err)
	}

	mustResendOK(t, cs, map[string]any{"flow_id": id})
	got := waitReplayHit(t, hits)
	if strings.Contains(strings.ToLower(string(got)), "proxy-") || strings.Contains(string(got), "Zm9sZA==") {
		t.Errorf("upstream received a Proxy header: %q", got)
	}
	if want := "GET /p HTTP/1.1\r\nHost: " + up + "\r\nX-Keep: yes\r\n\r\n"; string(got) != want {
		t.Errorf("upstream received\n%q\nwant\n%q", got, want)
	}

	after, err := store.GetFlows(ctx, id, flow.FlowListOptions{Direction: "send"})
	if err != nil || len(after) != 1 {
		t.Fatalf("GetFlows after = %d, %v", len(after), err)
	}
	if !bytes.Equal(after[0].RawBytes, []byte(raw)) {
		t.Errorf("original flow RawBytes changed: %q", after[0].RawBytes)
	}
	if !reflect.DeepEqual(after[0].Headers, before[0].Headers) {
		t.Errorf("original flow Headers changed: %v, was %v", after[0].Headers, before[0].Headers)
	}
}

// TestResendHTTP_ExplicitHeadersSentAsGiven is Test Plan row 4 (a
// regression guard: green before and after).
func TestResendHTTP_ExplicitHeadersSentAsGiven(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := seedReplayFlow(t, store, replaySeed{raw: replayCase2(up), version: "http/1.1", body: []byte(`{"k":"v","n":1}`)})

	mustResendOK(t, cs, map[string]any{
		"flow_id": id,
		"headers": []map[string]any{
			{"name": "Host", "value": up},
			{"name": "Proxy-Authorization", "value": "Basic eg=="},
			{"name": "X-B", "value": "2"},
		},
	})
	want := "POST /differential/post HTTP/1.1\r\n" +
		"Host: " + up + "\r\n" +
		"Proxy-Authorization: Basic eg==\r\n" +
		"X-B: 2\r\n" +
		"Content-Length: 15\r\n" +
		"\r\n" + `{"k":"v","n":1}`
	if got := waitReplayHit(t, hits); string(got) != want {
		t.Errorf("upstream received\n%q\nwant\n%q", got, want)
	}
}

// TestResendHTTP_HTTP10RecordingKeepsVersion is Test Plan row 5.
func TestResendHTTP_HTTP10RecordingKeepsVersion(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	raw := "GET http://" + up + "/x HTTP/1.0\r\nHost: " + up + "\r\nX-A:  1 \r\n\r\n"
	id := seedReplayFlow(t, store, replaySeed{raw: raw, version: "http/1.0"})

	out := mustResendOK(t, cs, map[string]any{"flow_id": id})
	if want := "GET /x HTTP/1.0\r\nHost: " + up + "\r\nX-A:  1 \r\n\r\n"; string(waitReplayHit(t, hits)) != want {
		t.Errorf("upstream did not receive the HTTP/1.0 request %q", want)
	}
	flows, err := store.GetFlows(context.Background(), out.StreamID, flow.FlowListOptions{Direction: "send"})
	if err != nil || len(flows) == 0 {
		t.Fatalf("GetFlows(resend stream %q) = %d, %v", out.StreamID, len(flows), err)
	}
	if flows[0].HTTPVersion != "http/1.0" {
		t.Errorf("resend send flow http_version = %q, want http/1.0", flows[0].HTTPVersion)
	}
}

// replayManyHeaders is an HTTP/1.0 recording with ten distinct header
// names, so a map-ordered send is caught with overwhelming probability.
func replayManyHeaders(up string) string {
	return "GET http://" + up + "/x HTTP/1.0\r\n" +
		"Zeta: 1\r\n" +
		"host: " + up + "\r\n" +
		"Alpha:  2 \r\n" +
		"Proxy-Authorization: Basic YTpi\r\n" +
		"Mid: 3\r\n" +
		"beta: 4\r\n" +
		"Omega: 5\r\n" +
		"Proxy-Connection: close\r\n" +
		"Gamma: 6\r\n" +
		"delta: 7\r\n" +
		"Kappa: 8\r\n" +
		"\r\n"
}

var replayManyHeadersOrder = []string{"Zeta", "host", "Alpha", "Mid", "beta", "Omega", "Gamma", "delta", "Kappa"}

func parsedReplayRequest(t *testing.T, b []byte) *parser.RawRequest {
	t.Helper()
	req, err := parser.ParseRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		t.Fatalf("parse upstream request %q: %v", b, err)
	}
	return req
}

// TestResendHTTP_ExplicitVersionKeepsRecordedOrder is Test Plan row 6.
func TestResendHTTP_ExplicitVersionKeepsRecordedOrder(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	id := seedReplayFlow(t, store, replaySeed{raw: replayManyHeaders(up), version: "http/1.0"})

	for i := 0; i < 3; i++ {
		mustResendOK(t, cs, map[string]any{"flow_id": id, "http_version": "http/1.1"})
		req := parsedReplayRequest(t, waitReplayHit(t, hits))
		if req.Proto != "HTTP/1.1" || req.RequestURI != "/x" {
			t.Errorf("request line = %q %q, want /x HTTP/1.1", req.RequestURI, req.Proto)
		}
		var names []string
		for _, h := range req.Headers {
			if strings.EqualFold(h.Name, "Content-Length") {
				continue
			}
			names = append(names, h.Name)
		}
		if !reflect.DeepEqual(names, replayManyHeadersOrder) {
			t.Errorf("resend %d header names = %v, want the recorded order without Proxy-* %v", i+1, names, replayManyHeadersOrder)
		}
	}
}

// TestBuildResendHTTPEnvelope_MapFallbackSortedWithoutProxy is Test Plan
// row 7: without usable raw bytes the header map is sent sorted by name,
// without Proxy-*, the same every time.
func TestBuildResendHTTPEnvelope_MapFallbackSortedWithoutProxy(t *testing.T) {
	headers := map[string][]string{
		"Zeta": {"1"}, "Host": {"example.com"}, "Alpha": {"2"}, "Mid": {"3"}, "beta": {"4"},
		"Omega": {"5"}, "PROXY-AUTHORIZATION": {"Basic YTpi"}, "proxy-connection": {"close"},
		"Gamma": {"6"}, "X-Dup": {"one", "two"},
	}
	cases := []struct {
		name string
		raw  string
	}{
		{name: "no raw bytes", raw: ""},
		{name: "head cut before the blank line", raw: "GET /x HTTP/1.1\r\nZeta: 1\r\nHost: example.com\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			s := mkServerFromLegacyDeps(legacyDeps{store: store})
			id := seedReplayFlow(t, store, replaySeed{
				raw: tc.raw, version: "http/1.1", headers: headers,
				method: "GET", url: "http://example.com/x",
			})
			var first []envelope.KeyValue
			for i := 0; i < 20; i++ {
				env, err := s.buildResendHTTPEnvelope(context.Background(), &resendHTTPInput{FlowID: id})
				if err != nil {
					t.Fatalf("buildResendHTTPEnvelope: %v", err)
				}
				got := env.Message.(*envelope.HTTPMessage).Headers
				if i == 0 {
					first = got
				} else if !reflect.DeepEqual(got, first) {
					t.Fatalf("headers differ between builds: %v vs %v", got, first)
				}
			}
			var names []string
			for _, kv := range first {
				if strings.HasPrefix(strings.ToLower(kv.Name), "proxy-") {
					t.Errorf("fallback headers carry %q", kv.Name)
				}
				names = append(names, kv.Name)
			}
			if !sort.StringsAreSorted(names) {
				t.Errorf("fallback header names %v are not sorted", names)
			}
			var dups []string
			for _, kv := range first {
				if kv.Name == "X-Dup" {
					dups = append(dups, kv.Value)
				}
			}
			if !reflect.DeepEqual(dups, []string{"one", "two"}) {
				t.Errorf("X-Dup values = %v, want recorded order [one two]", dups)
			}
		})
	}
}

// TestResendHTTP_AbsoluteFormRecordingScope is Test Plan row 8: a
// Host-less absolute-form recording is sent with its target as recorded,
// so the scope check must judge that target's authority.
func TestResendHTTP_AbsoluteFormRecordingScope(t *testing.T) {
	up, hits := startReplayCapture(t)
	scope := newScopeWithRules(t, nil, []connector.TargetRule{{Hostname: "denied.example"}}, nil, nil)
	cs, store := setupReplaySession(t, WithTargetScope(scope))
	id := seedReplayFlow(t, store, replaySeed{raw: "GET http://denied.example/x HTTP/1.0\r\nX-A: 1\r\n\r\n", version: "http/1.0"})

	for _, args := range []map[string]any{
		{"flow_id": id, "authority": up},
		{"flow_id": id, "authority": up, "path": "/y"},
	} {
		res, _ := callReplayResend(t, cs, args)
		text := extractTextContent(res)
		if !res.IsError || !strings.Contains(text, "blocked by target scope") || !strings.Contains(text, "denied.example") {
			t.Errorf("resend_http %v = (IsError %v) %q, want a target scope block naming denied.example", args, res.IsError, text)
		}
		assertNoReplayHit(t, hits)
	}
}

// TestInheritResendHTTPReplay_RawHeadCutFallsBack: a recording whose head
// was capped at max_raw_capture_size stores the capped head followed by
// the body, and RecordStep marks it with http_anomaly_raw_header_truncated
// (the anomaly Detail as value). The replay path must not re-parse those
// bytes — here the multipart body supplies a blank line, so they would
// parse — and must leave the caller on the Flow.Headers fallback
// (USK-1430 review F-1).
func TestInheritResendHTTPReplay_RawHeadCutFallsBack(t *testing.T) {
	raw := "POST /up HTTP/1.1\r\nHost: a.example\r\nX-Long: a" +
		"1a\r\n--b\r\nContent-Type: x\r\n\r\nhello\r\n--b--\r\n\r\n0\r\n\r\n"
	sendFlow := &flow.Flow{
		Direction:   "send",
		HTTPVersion: "http/1.1",
		RawBytes:    []byte(raw),
		Metadata: map[string]string{
			"http_anomaly_raw_header_truncated": "RawBytes capped at 45 of 4096 header bytes (max_raw_capture_size)",
		},
	}
	f := &resendHTTPBaseFields{scheme: "http"}
	if inheritResendHTTPReplay(sendFlow, f) {
		t.Errorf("inheritResendHTTPReplay(capped head) = true with headers %v; want false (fall back to Flow.Headers)", f.headers)
	}
	if f.replay != nil {
		t.Errorf("f.replay set for a capped head")
	}
}

// TestResendHTTP_RecordCappedChunkedBody is Test Plan row 10.
func TestResendHTTP_RecordCappedChunkedBody(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	raw := "POST http://" + up + "/c HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"Host: " + up + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"X-Z: z\r\n" +
		"\r\n" +
		"a\r\n0123"
	id := seedReplayFlow(t, store, replaySeed{
		raw: raw, version: "http/1.1", body: []byte("0123456789"),
		metadata: map[string]string{"http_anomaly_raw_body_truncated": "RawBody capped at 32 bytes"},
	})

	mustResendOK(t, cs, map[string]any{"flow_id": id})
	want := "POST /c HTTP/1.1\r\n" +
		"X-A:  1 \r\n" +
		"Host: " + up + "\r\n" +
		"X-Z: z\r\n" +
		"Content-Length: 10\r\n" +
		"\r\n" +
		"0123456789"
	if got := waitReplayHit(t, hits); string(got) != want {
		t.Errorf("upstream received\n%q\nwant\n%q", got, want)
	}
}

// TestResendHTTP_DeclaredBodyNeverSent: Content-Length 10 recorded with no
// body bytes (the client closed first) is re-framed with Content-Length 0,
// so the upstream does not wait for bytes that never come (USK-1430
// review F-2).
func TestResendHTTP_DeclaredBodyNeverSent(t *testing.T) {
	up, hits := startReplayCapture(t)
	cs, store := setupReplaySession(t)
	raw := "POST /p HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 10\r\n\r\n"
	id := seedReplayFlow(t, store, replaySeed{
		raw: raw, version: "http/1.1",
		metadata: map[string]string{"http_anomaly_truncated_body": "body ended after 0 of 10 bytes"},
	})
	mustResendOK(t, cs, map[string]any{"flow_id": id})
	want := "POST /p HTTP/1.1\r\nHost: " + up + "\r\nContent-Length: 0\r\n\r\n"
	if got := waitReplayHit(t, hits); string(got) != want {
		t.Errorf("upstream received\n%q\nwant\n%q", got, want)
	}
}

// TestBuildFuzzHTTPPlan_InheritsWireOrderedHeaders is Test Plan row 11:
// headers[N] on a flow_id fuzz is the Nth recorded wire header (Proxy-*
// excluded), the same on every plan.
func TestBuildFuzzHTTPPlan_InheritsWireOrderedHeaders(t *testing.T) {
	store := newTestStore(t)
	s := mkServerFromLegacyDeps(legacyDeps{store: store})
	const up = "127.0.0.1:9"
	id := seedReplayFlow(t, store, replaySeed{raw: replayCase2(up), version: "http/1.1", body: []byte(`{"k":"v","n":1}`)})
	want := []envelope.KeyValue{
		{Name: "X-A", Value: "1"},
		{Name: "host", Value: up},
		{Name: "X-Dup", Value: "one"},
		{Name: "x-dup", Value: "two"},
		{Name: "Content-Type", Value: "application/json"},
		{Name: "content-length", Value: "15"},
	}
	for i := 0; i < 10; i++ {
		plan, err := s.buildFuzzHTTPPlan(context.Background(), &fuzzHTTPInput{
			FlowID:    id,
			Positions: []fuzzHTTPPosition{{Path: "headers[0].value", Payloads: []string{"z"}}},
		})
		if err != nil {
			t.Fatalf("buildFuzzHTTPPlan: %v", err)
		}
		if plan.hostInjected {
			t.Errorf("hostInjected = true, want false (the recording has a host header)")
		}
		if !reflect.DeepEqual(plan.baseMsg.Headers, want) {
			t.Fatalf("plan %d base headers = %v, want %v", i+1, plan.baseMsg.Headers, want)
		}
		if plan.baseEnv.Opaque != nil {
			t.Errorf("fuzz base envelope carries an Opaque; fuzz_http stays on the synthetic path")
		}
	}
}
