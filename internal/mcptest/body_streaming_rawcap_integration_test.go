//go:build e2e && !e2e_smoke

// USK-1495: with an http plugin hook loaded and plugin_max_body_size =
// max_body_size, a body over max_body_size framed heavily enough (chunk
// extensions) that the BufferUpTo probe's raw capture approaches its cap
// (2 × max_body_size) used to fall back to full buffering and was not
// delivered. The probe now switches to streaming before the cap: the body
// is delivered in full and byte-identical, the hook does not run, and the
// flow is recorded with the leading wire bytes. Driven through the
// production wiring (config JSON → mcpserver init → proxybuild body-mode
// predicate → HTTP/1.x Layers).
//
// The harness cannot lower body_spill_threshold (default 10 MiB, which
// must not exceed max_body_size), so max_body_size is 10 MiB here; the
// 1 MiB / one-byte-chunk shapes of the Issue are covered at the http1
// Layer seam (body_stream_rawcap_test.go).
package mcptest_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/mcptest"
)

const (
	rawCapMaxBody    = 10 << 20
	rawCapBodyLen    = 11 << 20
	rawCapRecordCap  = 256 << 10
	rawCapIOTimeout  = 60 * time.Second
	rawCapRespHead   = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	rawCapUploadPath = "/rawcap-upload"
)

// rawCapFramedChunks frames n deterministic bytes as 64-byte chunks whose
// chunk-size line carries a chunk extension padding it to 96 bytes
// (RFC 9112 §7.1.1), ~2.5 wire bytes per body byte.
func rawCapFramedChunks(n int) []byte {
	const chunk, line = 64, 96
	var w bytes.Buffer
	w.Grow(n/chunk*(line+chunk+2) + line + 8)
	body := make([]byte, chunk)
	for i := 0; i < n; i += chunk {
		c := body[:min(chunk, n-i)]
		for j := range c {
			c[j] = byte('a' + (i+j)%26)
		}
		size := fmt.Sprintf("%x;", len(c))
		w.WriteString(size + strings.Repeat("e", line-len(size)-2) + "\r\n")
		w.Write(c)
		w.WriteString("\r\n")
	}
	w.WriteString("0\r\n\r\n")
	return w.Bytes()
}

func rawCapConfig(t *testing.T, name, script string) string {
	t.Helper()
	scriptPath := writePluginScript(t, name+".star", script)
	return bodyLimitConfigJSON(t, map[string]any{
		"max_body_size":        rawCapMaxBody,
		"plugin_max_body_size": rawCapMaxBody,
		"max_record_body_size": rawCapRecordCap,
		"plugins":              []map[string]any{{"name": name, "path": scriptPath}},
	})
}

// rawCapRecordedFlow polls query(flow) of streamID until it is complete with
// both raw sides recorded, and returns them.
func rawCapRecordedFlow(t *testing.T, h *mcptest.Harness, streamID string) (rawReq, rawResp []byte) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": streamID})
		var f struct {
			State       string `json:"state"`
			RawRequest  string `json:"raw_request"`
			RawResponse string `json:"raw_response"`
		}
		if err := json.Unmarshal([]byte(res.Text), &f); err != nil {
			t.Fatalf("decode query(flow): %v", err)
		}
		if f.State == "complete" && f.RawRequest != "" && f.RawResponse != "" {
			req, err1 := base64.StdEncoding.DecodeString(f.RawRequest)
			resp, err2 := base64.StdEncoding.DecodeString(f.RawResponse)
			if err1 != nil || err2 != nil {
				t.Fatalf("decode raw_request / raw_response: %v / %v", err1, err2)
			}
			return req, resp
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow %s not complete with raw bytes within 10s (state %q)", streamID, f.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// assertRecordedWirePrefix checks that recorded is head followed by a
// non-empty prefix of body.
func assertRecordedWirePrefix(t *testing.T, side string, recorded []byte, head string, body []byte) {
	t.Helper()
	full := append([]byte(head), body...)
	if len(recorded) <= len(head) || !bytes.HasPrefix(full, recorded) {
		t.Errorf("recorded %s = %d bytes, want the %d-byte head followed by a prefix of the wire body", side, len(recorded), len(head))
	}
}

func TestE2E_BodyStreaming_PluginProbeRawCap_Response(t *testing.T) {
	wire := rawCapFramedChunks(rawCapBodyLen)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(rawCapIOTimeout))
		if _, _, err := readUploadHead(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = c.Write(append([]byte(rawCapRespHead), wire...))
		_, _ = io.Copy(io.Discard, c)
	}()
	upstream := ln.Addr().String()

	h, proxyAddr := startBodyLimitProxy(t, rawCapConfig(t, "response_stamp", pluginScriptResponseStamp))
	c := dialUploadProxy(t, proxyAddr)
	_ = c.SetDeadline(time.Now().Add(rawCapIOTimeout))
	fmt.Fprintf(c, "GET http://%s/rawcap HTTP/1.1\r\nHost: %s\r\n\r\n", upstream, upstream)
	br := bufio.NewReader(c)
	head, _, err := readUploadHead(br)
	if err != nil {
		t.Fatalf("read response head (so far %q): %v", head, err)
	}
	if !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("response head = %q, want 200", head)
	}
	if strings.Contains(strings.ToLower(head), "x-plugin-saw") {
		t.Errorf("hook ran on a body past the probe's raw cap: %q", head)
	}
	got := make([]byte, len(wire))
	if n, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("client received %d of %d body wire bytes: %v", n, len(wire), err)
	}
	if !bytes.Equal(got, wire) {
		t.Errorf("client body wire bytes differ from what the upstream sent")
	}

	id := waitRecordCapStream(t, h, "/rawcap")
	_, rawResp := rawCapRecordedFlow(t, h, id)
	assertRecordedWirePrefix(t, "raw_response", rawResp, rawCapRespHead, wire)
}

func TestE2E_BodyStreaming_PluginProbeRawCap_Request(t *testing.T) {
	wire := rawCapFramedChunks(rawCapBodyLen)
	type upReq struct {
		head string
		body []byte
		err  error
	}
	reqs := make(chan upReq, 1)
	upstream, _ := startUploadUpstream(t, func(c net.Conn, br *bufio.Reader) {
		head, _, err := readUploadHead(br)
		if err != nil {
			reqs <- upReq{head: head, err: err}
			return
		}
		b := make([]byte, len(wire))
		n, err := io.ReadFull(br, b)
		reqs <- upReq{head: head, body: b[:n], err: err}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})

	h, proxyAddr := startBodyLimitProxy(t, rawCapConfig(t, "request_stamp", pluginScriptRequestStamp))
	c := dialUploadProxy(t, proxyAddr)
	_ = c.SetDeadline(time.Now().Add(rawCapIOTimeout))
	clientHead := fmt.Sprintf("POST http://%s%s HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", upstream, rawCapUploadPath, upstream)
	go func() { _, _ = c.Write(append([]byte(clientHead), wire...)) }()

	resp, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(resp), "HTTP/1.1 200 OK") {
		t.Fatalf("client response = %.200q, want 200 (the body must not be refused)", resp)
	}
	var r upReq
	select {
	case r = <-reqs:
	case <-time.After(rawCapIOTimeout):
		t.Fatal("upstream saw no request")
	}
	if r.err != nil {
		t.Fatalf("upstream received %d of %d body wire bytes: %v", len(r.body), len(wire), r.err)
	}
	if !bytes.Equal(r.body, wire) {
		t.Errorf("upstream body wire bytes differ from what the client sent")
	}
	if strings.Contains(strings.ToLower(r.head), "x-plugin-saw") {
		t.Errorf("upstream head = %q: the hook ran on a body past the probe's raw cap", r.head)
	}

	id := waitRecordCapStream(t, h, rawCapUploadPath)
	rawReq, _ := rawCapRecordedFlow(t, h, id)
	assertRecordedWirePrefix(t, "raw_request", rawReq, clientHead, wire)
}
