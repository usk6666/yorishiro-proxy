package mcp

// resend_http_spill_test.go — USK-1428: resend_http / fuzz_http release the
// spill files (HTTPMessage.BodyBuffer, Envelope.RawBuffer) of a response
// larger than body_spill_threshold once they are done with it.
//
// resend / fuzz do not wire body_spill_dir, so the Layers spill into
// os.TempDir at config.DefaultBodySpillThreshold. Each test points TMPDIR
// at its own directory (t.Setenv, hence no t.Parallel) and counts the files
// carrying config.BodySpillPrefix there after the tool returned.

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"go.starlark.net/starlark"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/flow"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
	"github.com/usk6666/yorishiro-proxy/internal/pluginv2"
)

// spillBodyLen is just over the default spill threshold, so both the
// decoded body and the wire body of the response are file-backed.
const spillBodyLen = int(config.DefaultBodySpillThreshold) + 64<<10

func spillBody() []byte {
	b := bytes.Repeat([]byte("0123456789abcdef"), spillBodyLen/16+1)
	return b[:spillBodyLen]
}

// useSpillTempDir redirects os.TempDir (the resend Layers' spill dir) to a
// fresh directory and returns it.
func useSpillTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	if got := os.TempDir(); got != dir {
		t.Fatalf("os.TempDir() = %q after setting TMPDIR, want %q", got, dir)
	}
	return dir
}

func countResendSpillFiles(t *testing.T, dir string) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, config.BodySpillPrefix+"*"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	return len(m)
}

// spillH1Upstream describes the raw HTTP/1.1 upstream's reply.
type spillH1Upstream struct {
	interim  bool // send "103 Early Hints" before the final response
	truncate bool // declare a longer Content-Length and close early
}

// spillH1Head is the final response's header section for body length n.
func spillH1Head(n int) string {
	return "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
		strconv.Itoa(n) + "\r\nConnection: close\r\n\r\n"
}

// start listens on loopback and answers every request (read with the real
// parser) with the spill-sized response.
func (u spillH1Upstream) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	body := spillBody()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				req, err := parser.ParseRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				if req.Body != nil {
					_, _ = io.Copy(io.Discard, req.Body)
				}
				if u.interim {
					_, _ = io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n")
				}
				declared := len(body)
				if u.truncate {
					declared += 1 << 20
				}
				_, _ = io.WriteString(c, spillH1Head(declared))
				_, _ = c.Write(body)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// seedSpillH1Flow records an HTTP/1.1 GET to up (Host, X-F headers).
func seedSpillH1Flow(t *testing.T, store flow.Store, up string) string {
	t.Helper()
	raw := "GET /big HTTP/1.1\r\nHost: " + up + "\r\nX-F: f\r\n\r\n"
	return seedReplayFlow(t, store, replaySeed{raw: raw, version: "http/1.1"})
}

func receiveFlows(t *testing.T, store flow.Store, streamID string) []*flow.Flow {
	t.Helper()
	flows, err := store.GetFlows(context.Background(), streamID, flow.FlowListOptions{Direction: "receive"})
	if err != nil {
		t.Fatalf("GetFlows(%s): %v", streamID, err)
	}
	return flows
}

// Test Plan row 1.
func TestResendHTTP_SpilledH1Response_ReleasesSpillFiles(t *testing.T) {
	dir := useSpillTempDir(t)
	up := spillH1Upstream{}.start(t)
	cs, store := setupReplaySession(t)
	id := seedSpillH1Flow(t, store, up)

	out := mustResendOK(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
	if out.StatusCode != 200 {
		t.Errorf("status = %d, want 200", out.StatusCode)
	}
	if got := receiveFlows(t, store, out.StreamID); len(got) == 0 {
		t.Errorf("no receive flow recorded for stream %s", out.StreamID)
	}
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after resend_http = %d, want 0", got)
	}
}

// Test Plan row 2.
func TestResendHTTP_SpilledH2CResponse_ReleasesSpillFiles(t *testing.T) {
	dir := useSpillTempDir(t)
	body := spillBody()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	authority := srv.Listener.Addr().String()

	cs, store := setupReplaySession(t)
	id := saveVersionedHTTPFlow(t, store, "http://"+authority+"/big", "h2c", map[string][]string{"user-agent": {"spill-test"}})

	out := mustResendOK(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
	if out.StatusCode != 200 {
		t.Errorf("status = %d, want 200", out.StatusCode)
	}
	recv := receiveFlows(t, store, out.StreamID)
	if len(recv) == 0 {
		t.Fatalf("no receive flow recorded for stream %s", out.StreamID)
	}
	if recv[0].HTTPVersion != "h2c" {
		t.Errorf("receive flow http_version = %q, want h2c", recv[0].HTTPVersion)
	}
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after an h2c resend_http = %d, want 0", got)
	}
}

// Test Plan row 3.
func TestFuzzHTTP_SpilledH1Responses_ReleaseSpillFiles(t *testing.T) {
	dir := useSpillTempDir(t)
	up := spillH1Upstream{}.start(t)
	cs, store := setupReplaySession(t)
	id := seedSpillH1Flow(t, store, up)

	out, _ := callTruncFuzz(t, cs, map[string]any{
		"flow_id":    id,
		"timeout_ms": 30000,
		"positions":  []map[string]any{{"path": "headers[1].value", "payloads": []string{"p1", "p2"}}},
	})
	if len(out.Variants) != 2 {
		t.Fatalf("variants = %d, want 2", len(out.Variants))
	}
	for _, v := range out.Variants {
		if v.Error != "" || v.StatusCode != 200 {
			t.Errorf("variant %d: status=%d error=%q, want 200 and no error", v.Index, v.StatusCode, v.Error)
		}
		if got := receiveFlows(t, store, v.StreamID); len(got) == 0 {
			t.Errorf("variant %d: no receive flow recorded for stream %s", v.Index, v.StreamID)
		}
	}
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after fuzz_http = %d, want 0", got)
	}
}

// setKeyOnResponseHook is a post-pipeline on_response hook that sets one
// key of the response message dict.
func setKeyOnResponseHook(key string, val starlark.Value) pluginv2.Hook {
	return pluginv2.Hook{
		Protocol:   pluginv2.ProtoHTTP,
		Event:      pluginv2.EventOnResponse,
		Phase:      pluginv2.PhasePostPipeline,
		PluginName: "spill-" + key,
		Fn: starlark.NewBuiltin("set_"+key, func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
			msg := args[0].(*pluginv2.MessageDict)
			return starlark.None, msg.SetKey(starlark.String(key), val)
		}),
	}
}

func receiveVariant(t *testing.T, flows []*flow.Flow, variant string) *flow.Flow {
	t.Helper()
	for _, f := range flows {
		if f.Metadata["variant"] == variant {
			return f
		}
	}
	t.Fatalf("%s receive variant not recorded (%d receive flows)", variant, len(flows))
	return nil
}

// Test Plan row 4: a plugin that mutates the spilled response still gets
// both variants recorded unchanged, nothing is released twice (a double
// Release panics), and no spill file remains. status is a MessageOnly
// mutation (the substitute's RawBuffer is nil); body replacement drops the
// Layer's BodyBuffer reference in the dispatcher.
func TestResendHTTP_SpilledH1Response_PluginMutation(t *testing.T) {
	body := spillBody()
	cases := []struct {
		name       string
		hook       pluginv2.Hook
		wantStatus int
		wantBody   []byte
	}{
		{name: "message_only_status", hook: setKeyOnResponseHook("status", starlark.MakeInt(299)), wantStatus: 299, wantBody: body},
		{name: "body_replacement", hook: setKeyOnResponseHook("body", starlark.Bytes("new")), wantStatus: 200, wantBody: []byte("new")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := useSpillTempDir(t)
			up := spillH1Upstream{}.start(t)
			eng := pluginv2.NewEngine(nil)
			// plugin_max_body_size above the response, so the hook sees
			// and can change the spilled body.
			eng.SetMaxBodySize(2 * int64(spillBodyLen))
			eng.Registry().Register(c.hook)
			cs, store := setupReplaySession(t, WithPluginv2Engine(eng))
			id := seedSpillH1Flow(t, store, up)

			out := mustResendOK(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
			recv := receiveFlows(t, store, out.StreamID)
			orig := receiveVariant(t, recv, "original")
			if orig.StatusCode != 200 || !bytes.Equal(orig.Body, body) {
				t.Errorf("original variant: status=%d body=%d bytes, want 200 and the %d upstream bytes", orig.StatusCode, len(orig.Body), len(body))
			}
			wantRaw := append([]byte(spillH1Head(len(body))), body...)
			if !bytes.Equal(orig.RawBytes, wantRaw) {
				t.Errorf("original variant RawBytes = %d bytes, want the %d wire bytes", len(orig.RawBytes), len(wantRaw))
			}
			mod := receiveVariant(t, recv, "modified")
			if mod.StatusCode != c.wantStatus || !bytes.Equal(mod.Body, c.wantBody) {
				t.Errorf("modified variant: status=%d body=%d bytes, want %d and %d bytes", mod.StatusCode, len(mod.Body), c.wantStatus, len(c.wantBody))
			}
			if got := countResendSpillFiles(t, dir); got != 0 {
				t.Errorf("spill files left after resend_http = %d, want 0", got)
			}
		})
	}
}

// Test Plan row 5: an interim 103 ahead of the spilled 200.
func TestResendHTTP_SpilledH1Response_AfterInterim(t *testing.T) {
	dir := useSpillTempDir(t)
	up := spillH1Upstream{interim: true}.start(t)
	cs, store := setupReplaySession(t)
	id := seedSpillH1Flow(t, store, up)

	out := mustResendOK(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
	if out.StatusCode != 200 {
		t.Errorf("status = %d, want 200", out.StatusCode)
	}
	var statuses []int
	for _, f := range receiveFlows(t, store, out.StreamID) {
		statuses = append(statuses, f.StatusCode)
	}
	if len(statuses) != 2 || statuses[0] != 103 || statuses[1] != 200 {
		t.Errorf("recorded receive statuses = %v, want [103 200]", statuses)
	}
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after resend_http = %d, want 0", got)
	}
}

// Test Plan row 6: the upstream closes before the declared Content-Length,
// after more than the threshold. Whatever the tool reports, no spill file
// remains.
func TestResendHTTP_SpilledH1Response_TruncatedBody(t *testing.T) {
	dir := useSpillTempDir(t)
	up := spillH1Upstream{truncate: true}.start(t)
	cs, store := setupReplaySession(t)
	id := seedSpillH1Flow(t, store, up)

	_, _ = callReplayResend(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after a truncated resend_http response = %d, want 0", got)
	}
}

// Test Plan row 7: resendBufferRelease applies the session backstop's
// accounting to one Pipeline run. Each input buffer starts at the Layer's
// refCount=1; env.Clone() stands in for the Pipeline snapshot.
func TestResendBufferRelease_Accounting(t *testing.T) {
	newFile := func(t *testing.T, dir string) *bodybuf.BodyBuffer {
		t.Helper()
		b, err := bodybuf.NewFile(dir, config.BodySpillPrefix, 0)
		if err != nil {
			t.Fatalf("bodybuf.NewFile: %v", err)
		}
		if _, err := b.Write([]byte("spilled")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		return b
	}
	cases := []struct {
		name string
		// mutate turns the input into the Pipeline output, doing what the
		// Step that produced it would have done to the references.
		mutate func(in *envelope.Envelope) *envelope.Envelope
	}{
		{name: "unchanged", mutate: func(in *envelope.Envelope) *envelope.Envelope { return in }},
		{name: "body_buffer_swapped", mutate: func(in *envelope.Envelope) *envelope.Envelope {
			// releaseDroppedBody: the Layer reference is released and the
			// substitute carries its own bytes.
			out := *in
			m := *in.Message.(*envelope.HTTPMessage)
			_ = m.BodyBuffer.Release()
			m.BodyBuffer = nil
			m.Body = []byte("new")
			out.Message = &m
			return &out
		}},
		{name: "raw_buffer_nil_on_output", mutate: func(in *envelope.Envelope) *envelope.Envelope {
			// applyMessageOnly: the substitute drops RawBuffer without
			// releasing it.
			out := *in
			out.RawBuffer = nil
			return &out
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			in := &envelope.Envelope{
				Direction: envelope.Receive,
				Protocol:  envelope.ProtocolHTTP,
				RawBuffer: newFile(t, dir),
				Message:   &envelope.HTTPMessage{Status: 200, BodyBuffer: newFile(t, dir)},
			}
			pre := in.Message.(*envelope.HTTPMessage).BodyBuffer
			preRaw := in.RawBuffer
			_ = in.Clone() // Pipeline snapshot: Retains both buffers.
			out := c.mutate(in)

			release := resendBufferRelease(pre, preRaw, out, nil)
			release()
			release() // idempotent: a second call must not Release again (that would panic)
			if got := countResendSpillFiles(t, dir); got != 0 {
				t.Errorf("spill files left = %d, want 0", got)
			}
		})
	}
	t.Run("no_buffers", func(t *testing.T) {
		release := resendBufferRelease(nil, nil, &envelope.Envelope{Message: &envelope.HTTPMessage{}}, nil)
		release()
		release()
	})
	// A Respond outcome's synthetic response holds its own references
	// (one each, as session.bodyBufRegistry.trackEnvelope releases).
	t.Run("respond_response_buffers", func(t *testing.T) {
		dir := t.TempDir()
		in := &envelope.Envelope{Message: &envelope.HTTPMessage{Status: 200}}
		resp := &envelope.Envelope{
			Direction: envelope.Receive,
			Protocol:  envelope.ProtocolHTTP,
			RawBuffer: newFile(t, dir),
			Message:   &envelope.HTTPMessage{Status: 403, BodyBuffer: newFile(t, dir)},
		}
		release := resendBufferRelease(nil, nil, in, resp)
		release()
		release()
		if got := countResendSpillFiles(t, dir); got != 0 {
			t.Errorf("spill files left = %d, want 0", got)
		}
	})
}

// The h2c twin of TestResendHTTP_SpilledH1Response_TruncatedBody: the
// upstream sends HEADERS and more than the threshold of DATA, then resets
// the stream (http.ErrAbortHandler -> RST_STREAM). Whatever the tool
// reports, no spill file remains — the h2 Layer releases the partial
// buffers itself on that error path.
func TestResendHTTP_SpilledH2CResponse_TruncatedBody(t *testing.T) {
	dir := useSpillTempDir(t)
	body := spillBody()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)+1<<20))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)
	authority := srv.Listener.Addr().String()

	cs, store := setupReplaySession(t)
	id := saveVersionedHTTPFlow(t, store, "http://"+authority+"/big", "h2c", map[string][]string{"user-agent": {"spill-test"}})

	_, _ = callReplayResend(t, cs, map[string]any{"flow_id": id, "timeout_ms": 30000})
	if got := countResendSpillFiles(t, dir); got != 0 {
		t.Errorf("spill files left after a truncated h2c resend_http response = %d, want 0", got)
	}
}
