package mcptest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// TranscriptMismatch is one difference between a golden transcript and a
// replay. Want and Got are compact JSON.
type TranscriptMismatch struct {
	Step int
	Path string
	Want string
	Got  string
}

// transcriptUpdateEnv is the env var that turns a golden run into an
// update run.
const transcriptUpdateEnv = "MCPTEST_UPDATE_GOLDEN"

const (
	transcriptAwaitTimeout = 10 * time.Second
	transcriptAsyncTimeout = 20 * time.Second
	transcriptPollInterval = 30 * time.Millisecond
)

// transcriptUpdateRequested reports whether MCPTEST_UPDATE_GOLDEN=1.
func transcriptUpdateRequested() bool { return os.Getenv(transcriptUpdateEnv) == "1" }

// ReplayTranscript runs in's steps against a fresh Harness and a fresh
// plain-HTTP upstream answering with in.UpstreamCase, and returns a copy
// of in whose recorded steps carry the normalized responses. Steps run in
// order; a broken session (unknown upstream case, unbound placeholder,
// await timeout) fails t.
func ReplayTranscript(t *testing.T, in *Transcript) *Transcript {
	t.Helper()
	var response []byte
	for _, c := range DifferentialHTTP1Corpus() {
		if c.Name == in.UpstreamCase {
			response = c.Response
		}
	}
	if response == nil {
		t.Fatalf("mcptest: transcript %s: unknown upstream_case %q", in.Session, in.UpstreamCase)
	}
	up := startDifferentialUpstream(t, response)
	h := StartHarness(t, HarnessOptions{})

	r := &transcriptRun{
		t:      t,
		h:      h,
		binder: newTranscriptBinder(),
		async:  map[string]chan transcriptHTTPResult{},
	}
	r.binder.prebind("<upstream>", up.addr())

	out := *in
	out.Steps = make([]TranscriptStep, len(in.Steps))
	for i, s := range in.Steps {
		s.Response = nil
		resp, err := r.step(s)
		if err != nil {
			// The steps replayed so far show which placeholders were bound,
			// which is what a session author needs to fix the request.
			partial, _ := MarshalTranscript(&Transcript{Steps: out.Steps[:i]})
			t.Fatalf("mcptest: transcript %s step %d (%s): %v\nsteps replayed so far:\n%s", in.Session, i, s.Kind, err, partial)
		}
		s.Response = resp
		out.Steps[i] = s
	}
	return &out
}

type transcriptHTTPResult struct {
	resp []byte
	err  error
}

type transcriptRun struct {
	t      *testing.T
	h      *Harness
	binder *transcriptBinder
	async  map[string]chan transcriptHTTPResult
}

func (r *transcriptRun) step(s TranscriptStep) (json.RawMessage, error) {
	switch s.Kind {
	case TranscriptStepTool:
		return r.tool(s.Request.Params)
	case TranscriptStepProxyHTTP:
		addr, err := r.binder.denormalize(s.Proxy)
		if err != nil {
			return nil, err
		}
		req, err := r.binder.denormalize(s.HTTP)
		if err != nil {
			return nil, err
		}
		if s.Async == "" {
			resp, err := differentialRoundTrip(addr, []byte(req))
			return r.httpResponse(resp, err)
		}
		if _, dup := r.async[s.Async]; dup {
			return nil, fmt.Errorf("async %q started twice", s.Async)
		}
		ch := make(chan transcriptHTTPResult, 1)
		r.async[s.Async] = ch
		// Ends via differentialRoundTrip's own 15 s deadline at the latest;
		// the buffered channel never blocks the send.
		go func() {
			resp, err := differentialRoundTrip(addr, []byte(req))
			ch <- transcriptHTTPResult{resp: resp, err: err}
		}()
		return nil, nil
	case TranscriptStepAwaitProxyHTTP:
		ch, ok := r.async[s.Async]
		if !ok {
			return nil, fmt.Errorf("no async proxy_http named %q", s.Async)
		}
		delete(r.async, s.Async)
		select {
		case res := <-ch:
			return r.httpResponse(res.resp, res.err)
		case <-time.After(transcriptAsyncTimeout):
			return nil, fmt.Errorf("async %q did not finish within %v", s.Async, transcriptAsyncTimeout)
		}
	case TranscriptStepAwaitFlows:
		return nil, r.awaitFlows(s.Count, s.Origin)
	case TranscriptStepAwaitHeld:
		n := s.Count
		if n <= 0 {
			n = 1
		}
		return nil, r.awaitHeld(n)
	}
	return nil, fmt.Errorf("unknown step kind %q", s.Kind)
}

// tool calls one tool with the placeholders of its arguments swapped for
// live values and records {"result": ...} or {"error": ...}.
func (r *transcriptRun) tool(p TranscriptToolRequest) (json.RawMessage, error) {
	args, err := r.binder.denormalizeJSON(p.Arguments)
	if err != nil {
		return nil, err
	}
	var callArgs any = map[string]any{}
	if len(args) > 0 {
		callArgs = args
	}
	res := r.h.CallTool(r.t, p.Name, callArgs)
	if res.Err != nil {
		return encodeTranscriptJSON(map[string]any{"error": r.binder.normalizeString(res.Err.Error())})
	}
	norm, err := r.binder.normalizeToolResult(res.Raw)
	if err != nil {
		return nil, err
	}
	return encodeTranscriptJSON(map[string]json.RawMessage{"result": norm})
}

// httpResponse records a proxy response: its bytes as normalized text
// when valid UTF-8, else base64, plus the error if the exchange failed.
func (r *transcriptRun) httpResponse(resp []byte, err error) (json.RawMessage, error) {
	out := map[string]any{}
	if len(resp) > 0 || err == nil {
		if utf8.Valid(resp) {
			out["http"] = r.binder.normalizeString(string(resp))
		} else {
			out["http_base64"] = resp
		}
	}
	if err != nil {
		out["error"] = r.binder.normalizeString(err.Error())
	}
	return encodeTranscriptJSON(out)
}

// awaitFlows polls query(flows) until exactly count flows (of origin, if
// set) exist, all complete with a send and a receive message. For origin
// "proxy" it also waits for both raw dumps of query(flow), since the
// proxy's Stream row lands before its Flow rows.
func (r *transcriptRun) awaitFlows(count int, origin string) error {
	args := map[string]any{"resource": "flows", "limit": 1000}
	if origin != "" {
		args["filter"] = map[string]any{"origin": origin}
	}
	deadline := time.Now().Add(transcriptAwaitTimeout)
	last := ""
	for {
		res := r.h.CallTool(r.t, "query", args)
		if res.Err == nil && !res.IsError {
			var parsed struct {
				Flows []transcriptFlowRow `json:"flows"`
			}
			if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
				return fmt.Errorf("decode query(flows): %w", err)
			}
			last = fmt.Sprintf("%+v", parsed.Flows)
			if len(parsed.Flows) == count && r.flowsComplete(parsed.Flows, origin == "proxy") {
				return nil
			}
		} else {
			last = fmt.Sprintf("err=%v text=%s", res.Err, res.Text)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("want %d complete flows (origin %q) within %v, last: %s", count, origin, transcriptAwaitTimeout, last)
		}
		time.Sleep(transcriptPollInterval)
	}
}

type transcriptFlowRow struct {
	ID           string `json:"id"`
	State        string `json:"state"`
	MessageCount int    `json:"message_count"`
}

func (r *transcriptRun) flowsComplete(flows []transcriptFlowRow, wantRaw bool) bool {
	for _, f := range flows {
		if f.State != "complete" || f.MessageCount < 2 {
			return false
		}
		if !wantRaw {
			continue
		}
		res := r.h.CallTool(r.t, "query", map[string]any{"resource": "flow", "id": f.ID})
		if res.Err != nil || res.IsError {
			return false
		}
		var flow struct {
			RawRequest  string `json:"raw_request"`
			RawResponse string `json:"raw_response"`
		}
		if json.Unmarshal([]byte(res.Text), &flow) != nil || flow.RawRequest == "" || flow.RawResponse == "" {
			return false
		}
	}
	return true
}

// awaitHeld polls query(intercept_queue) until at least n entries are
// held.
func (r *transcriptRun) awaitHeld(n int) error {
	deadline := time.Now().Add(transcriptAwaitTimeout)
	for {
		res := r.h.CallTool(r.t, "query", map[string]any{"resource": "intercept_queue"})
		if res.Err == nil && !res.IsError {
			items, _ := res.Decoded["items"].([]any)
			if len(items) >= n {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("want %d held entries within %v, last: err=%v text=%s", n, transcriptAwaitTimeout, res.Err, res.Text)
		}
		time.Sleep(transcriptPollInterval)
	}
}

// CompareTranscripts reports every response difference between want (the
// golden) and got (a replay), naming the step and the JSON path.
func CompareTranscripts(want, got *Transcript) []TranscriptMismatch {
	var ms []TranscriptMismatch
	if len(want.Steps) != len(got.Steps) {
		return append(ms, TranscriptMismatch{
			Step: -1, Path: "steps",
			Want: fmt.Sprintf("%d steps", len(want.Steps)),
			Got:  fmt.Sprintf("%d steps", len(got.Steps)),
		})
	}
	for i := range want.Steps {
		w, g := want.Steps[i], got.Steps[i]
		if w.Kind != g.Kind {
			ms = append(ms, TranscriptMismatch{Step: i, Path: "kind", Want: transcriptCompact(w.Kind), Got: transcriptCompact(g.Kind)})
			continue
		}
		switch {
		case !w.recorded():
			// Await steps and async proxy_http starts record nothing.
		case len(w.Response) == 0:
			ms = append(ms, TranscriptMismatch{
				Step: i, Path: "response",
				Want: "<missing: run with " + transcriptUpdateEnv + "=1>",
				Got:  string(g.Response),
			})
		case len(g.Response) == 0:
			ms = append(ms, TranscriptMismatch{Step: i, Path: "response", Want: string(w.Response), Got: "<missing>"})
		default:
			wv, werr := decodeTranscriptJSON(w.Response)
			gv, gerr := decodeTranscriptJSON(g.Response)
			if werr != nil || gerr != nil {
				ms = append(ms, TranscriptMismatch{Step: i, Path: "response", Want: string(w.Response), Got: string(g.Response)})
				continue
			}
			compareTranscriptValues(i, "response", wv, gv, &ms)
		}
	}
	return ms
}

func compareTranscriptValues(step int, path string, w, g any, ms *[]TranscriptMismatch) {
	switch wx := w.(type) {
	case map[string]any:
		gx, ok := g.(map[string]any)
		if !ok {
			break
		}
		keys := map[string]bool{}
		for k := range wx {
			keys[k] = true
		}
		for k := range gx {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wv, wok := wx[k]
			gv, gok := gx[k]
			p := path + "." + k
			switch {
			case !wok:
				*ms = append(*ms, TranscriptMismatch{Step: step, Path: p, Want: "<absent>", Got: transcriptCompact(gv)})
			case !gok:
				*ms = append(*ms, TranscriptMismatch{Step: step, Path: p, Want: transcriptCompact(wv), Got: "<absent>"})
			default:
				compareTranscriptValues(step, p, wv, gv, ms)
			}
		}
		return
	case []any:
		gx, ok := g.([]any)
		if !ok || len(gx) != len(wx) {
			break
		}
		for i := range wx {
			compareTranscriptValues(step, fmt.Sprintf("%s[%d]", path, i), wx[i], gx[i], ms)
		}
		return
	}
	if ws, gs := transcriptCompact(w), transcriptCompact(g); ws != gs {
		*ms = append(*ms, TranscriptMismatch{Step: step, Path: path, Want: ws, Got: gs})
	}
}

func transcriptCompact(v any) string {
	b, err := encodeTranscriptJSON(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// AssertTranscriptGolden replays the golden at path and fails t on any
// difference. With MCPTEST_UPDATE_GOLDEN=1 it replays the session twice
// instead and rewrites the golden only if both runs agree.
func AssertTranscriptGolden(t *testing.T, path string) {
	t.Helper()
	want, err := LoadTranscript(path)
	if err != nil {
		t.Fatalf("mcptest: %v", err)
	}
	if transcriptUpdateRequested() {
		var runs [2][]byte
		for i := range runs {
			b, err := MarshalTranscript(ReplayTranscript(t, want))
			if err != nil {
				t.Fatalf("mcptest: %v", err)
			}
			runs[i] = b
		}
		written, err := maybeWriteTranscriptGolden(path, runs[0], runs[1])
		if err != nil {
			t.Fatalf("mcptest: %v\n%s", err, transcriptLineDiff(string(runs[0]), string(runs[1])))
		}
		if !written {
			t.Fatalf("mcptest: golden %s not written", path)
		}
		return
	}
	got := ReplayTranscript(t, want)
	reportTranscriptMismatches(t, path, want, got, CompareTranscripts(want, got))
}

// reportTranscriptMismatches fails t once per mismatch and adds a line
// diff of the first differing step.
func reportTranscriptMismatches(t *testing.T, path string, want, got *Transcript, ms []TranscriptMismatch) {
	t.Helper()
	if len(ms) == 0 {
		return
	}
	for _, m := range ms {
		t.Errorf("%s step %d %s:\n  want %s\n  got  %s", path, m.Step, m.Path, m.Want, m.Got)
	}
	first := ms[0].Step
	if first < 0 || first >= len(want.Steps) || first >= len(got.Steps) {
		return
	}
	t.Errorf("%s step %d diff (-golden +replay); regenerate with %s=1 if the change is intended:\n%s",
		path, first, transcriptUpdateEnv,
		transcriptLineDiff(transcriptStepText(want.Steps[first]), transcriptStepText(got.Steps[first])))
}

func transcriptStepText(s TranscriptStep) string {
	b, err := MarshalTranscript(&Transcript{Steps: []TranscriptStep{s}})
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// transcriptLineDiff is a minimal LCS line diff: "-" lines only in a,
// "+" lines only in b, unchanged lines are omitted.
func transcriptLineDiff(a, b string) string {
	al := strings.Split(a, "\n")
	bl := strings.Split(b, "\n")
	lcs := make([][]int, len(al)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(bl)+1)
	}
	for i := len(al) - 1; i >= 0; i-- {
		for j := len(bl) - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(al) || j < len(bl) {
		switch {
		case i < len(al) && j < len(bl) && al[i] == bl[j]:
			i++
			j++
		case i < len(al) && (j == len(bl) || lcs[i+1][j] >= lcs[i][j+1]):
			out.WriteString("- " + al[i] + "\n")
			i++
		default:
			out.WriteString("+ " + bl[j] + "\n")
			j++
		}
	}
	return out.String()
}

// maybeWriteTranscriptGolden writes first to path when update mode is on
// (MCPTEST_UPDATE_GOLDEN=1), both runs agree, and no tool step without
// expect_error returned an error. It returns whether it wrote; a refusal
// is an error and writes nothing.
func maybeWriteTranscriptGolden(path string, first, second []byte) (bool, error) {
	if !transcriptUpdateRequested() {
		return false, nil
	}
	if !bytes.Equal(first, second) {
		return false, fmt.Errorf("golden %s not written: two runs of the session normalized differently", path)
	}
	var tr Transcript
	if err := json.Unmarshal(first, &tr); err != nil {
		return false, fmt.Errorf("golden %s not written: decode: %w", path, err)
	}
	if steps := transcriptUnexpectedErrorSteps(&tr); len(steps) > 0 {
		return false, fmt.Errorf("golden %s not written: tool steps %v returned an error response; "+
			"fix the request (a <uuid:N> may have shifted) or set \"expect_error\": true on the step", path, steps)
	}
	if err := os.WriteFile(path, first, 0o644); err != nil {
		return false, fmt.Errorf("write golden %s: %w", path, err)
	}
	return true, nil
}

// transcriptUnexpectedErrorSteps lists the tool steps of tr, without
// expect_error, whose response is a JSON-RPC error ({"error": ...}) or a
// tool error ({"result": {"isError": true, ...}}).
func transcriptUnexpectedErrorSteps(tr *Transcript) []int {
	var steps []int
	for i, s := range tr.Steps {
		if s.Kind != TranscriptStepTool || s.ExpectError || len(s.Response) == 0 {
			continue
		}
		var resp struct {
			Error  json.RawMessage `json:"error"`
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(s.Response, &resp); err != nil || len(resp.Error) > 0 || resp.Result.IsError {
			steps = append(steps, i)
		}
	}
	return steps
}
