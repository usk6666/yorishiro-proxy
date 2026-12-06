package mcptest

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Self-checks of the gRPC-Web differential oracle's pure comparators: a
// faithful observation passes, and each mutation of a leg or of the
// recording is reported under its invariant.

const diffGRPCWebUnitUpstream = "127.0.0.1:9"

func diffGRPCWebUnitFrame(flag byte, s string) []byte { return GRPCLPMBytes(flag, []byte(s)) }

func diffGRPCWebUnitRequestFrames() [][]byte {
	return [][]byte{diffGRPCWebUnitFrame(0, "\x0a\x04hell"), diffGRPCWebUnitFrame(0, "\x0a\x03abc")}
}

func diffGRPCWebUnitResponseFrames() [][]byte {
	return [][]byte{
		diffGRPCWebUnitFrame(0, "\x0a\x06world!"),
		diffGRPCWebUnitFrame(0, "\x0a\x03oks"),
		diffGRPCWebUnitFrame(0x80, "grpc-status:0\r\ngrpc-message:OK\r\nx-trailer:t1\r\n"),
	}
}

func diffGRPCWebUnitBody(text bool, frames [][]byte) []byte {
	bin := bytes.Join(frames, nil)
	if !text {
		return bin
	}
	return []byte(base64.StdEncoding.EncodeToString(bin))
}

func diffGRPCWebUnitType(text bool) string {
	if text {
		return "application/grpc-web-text+proto"
	}
	return "application/grpc-web+proto"
}

func diffGRPCWebUnitH1Request(text bool, body []byte) []byte {
	return []byte(fmt.Sprintf("POST http://%s/pkg.Svc/Call HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Content-Type: %s\r\n"+
		"X-Grpc-Web: 1\r\n"+
		"grpc-timeout: 9999m\r\n"+
		"Content-Length: %d\r\n"+
		"\r\n%s", diffGRPCWebUnitUpstream, diffGRPCWebUnitUpstream, diffGRPCWebUnitType(text), len(body), body))
}

func diffGRPCWebUnitH1Response(text bool, body []byte) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\n"+
		"Content-Type: %s\r\n"+
		"X-Resp: r1\r\n"+
		"Content-Length: %d\r\n"+
		"\r\n%s", diffGRPCWebUnitType(text), len(body), body))
}

func diffGRPCWebUnitH2Request(text bool, data ...[]byte) H2Message {
	return H2Message{
		Headers: []H2Field{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/pkg.Svc/Call"},
			{Name: ":authority", Value: diffGRPCWebUnitUpstream},
			{Name: ":scheme", Value: "https"},
			{Name: "content-type", Value: diffGRPCWebUnitType(text)},
			{Name: "x-grpc-web", Value: "1"},
			{Name: "grpc-timeout", Value: "9999m"},
		},
		Data: data,
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

func diffGRPCWebUnitH2Response(text bool, data ...[]byte) H2Message {
	return H2Message{
		Headers: []H2Field{
			{Name: ":status", Value: "200"},
			{Name: "content-type", Value: diffGRPCWebUnitType(text)},
			{Name: "x-resp", Value: "r1"},
		},
		Data: data,
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

// diffGRPCWebUnitSplit cuts b at the given offsets.
func diffGRPCWebUnitSplit(b []byte, at ...int) [][]byte {
	var out [][]byte
	prev := 0
	for _, a := range at {
		out = append(out, b[prev:a])
		prev = a
	}
	return append(out, b[prev:])
}

// diffGRPCWebUnitRows builds the recording of one call the way the
// gRPC-Web Layer and RecordStep store it: per direction a raw-less
// GRPCStart with the structured head, one GRPCData row per data frame
// (raw = the frame, base64-encoded on its own for -text), and a GRPCEnd
// (send: the raw-less flush sentinel, grpc_status 0; receive: raw = the
// trailer frame). -text adds one grpcweb-base64 row with the wire body,
// HTTP/2 one h2-frame row per source DATA frame.
func diffGRPCWebUnitRows(t *testing.T, want grpcWebRecordingWant) []differentialRawChunk {
	t.Helper()
	var rows []differentialRawChunk
	seq := 0
	add := func(r differentialRawChunk) {
		r.ID = r.Direction + "-" + strconv.Itoa(seq)
		r.Sequence = seq
		seq++
		rows = append(rows, r)
	}
	enc := func(text bool, b []byte) []byte {
		if !text {
			return b
		}
		return []byte(base64.StdEncoding.EncodeToString(b))
	}
	for _, side := range []struct {
		dir string
		d   grpcWebDirWant
	}{{"send", want.Request}, {"receive", want.Response}} {
		d := side.d
		startMD := map[string]string{"protocol": "grpc-web", "grpc_event": "start", "grpc_content_type": d.ContentType}
		if d.Timeout != "" {
			startMD["grpc_timeout"] = d.Timeout
		}
		if d.AcceptEncoding != "" {
			startMD["grpc_accept_encoding"] = d.AcceptEncoding
		}
		add(differentialRawChunk{
			Direction: side.dir,
			Metadata:  startMD,
			Method:    d.Method, URL: d.URL, StatusCode: d.StatusCode, Headers: d.Headers,
		})
		bin := d.Body
		if d.Text {
			var err error
			if bin, err = base64.StdEncoding.DecodeString(string(d.Body)); err != nil {
				t.Fatalf("decode %s body: %v", side.dir, err)
			}
		}
		lpms, err := parseGRPCLPMs(bin)
		if err != nil {
			t.Fatalf("parse %s frames: %v", side.dir, err)
		}
		var trailer []byte
		for _, l := range lpms {
			frame := GRPCLPMBytes(l.Flag, l.Payload)
			if l.Flag&0x80 != 0 {
				trailer = frame
				continue
			}
			add(differentialRawChunk{
				Direction: side.dir,
				Metadata: map[string]string{
					"protocol": "grpc-web", "grpc_event": "data", "grpc_compressed": "false",
					"grpc_wire_length": strconv.Itoa(int(l.Length)),
				},
				Body: l.Payload, Raw: enc(d.Text, frame), HasRaw: true,
			})
		}
		end := differentialRawChunk{Direction: side.dir, Metadata: map[string]string{"protocol": "grpc-web", "grpc_event": "end", "grpc_status": "0"}, HasRaw: true}
		if side.dir == "receive" {
			end.Raw = enc(d.Text, trailer)
			end.Metadata["grpc_message"] = "OK"
		}
		add(end)
		if d.Text {
			add(differentialRawChunk{Direction: side.dir, WireLevel: grpcWebWireLevelBase64, Metadata: map[string]string{"protocol": "grpc-web"}, Raw: d.Body, HasRaw: true})
		}
		for _, f := range d.H2Data {
			add(differentialRawChunk{Direction: side.dir, WireLevel: grpcWireLevelH2Frame, Metadata: map[string]string{"protocol": "http"}, Raw: f, HasRaw: true})
		}
	}
	return rows
}

// diffGRPCWebUnitCase is a faithful observation of one call over either
// transport, with the recording and its expectation.
type diffGRPCWebUnitCase struct {
	h1   *differentialGRPCWebH1Observation
	h2   *differentialGRPCWebH2Observation
	rec  differentialGRPCRecording
	want grpcWebRecordingWant
}

func diffGRPCWebUnitH1Case(t *testing.T, text bool) diffGRPCWebUnitCase {
	t.Helper()
	req := diffGRPCWebUnitH1Request(text, diffGRPCWebUnitBody(text, diffGRPCWebUnitRequestFrames()))
	resp := diffGRPCWebUnitH1Response(text, diffGRPCWebUnitBody(text, diffGRPCWebUnitResponseFrames()))
	if err := validateDifferentialGRPCWebH1Spec(req, resp); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	direct := applyForwardTransforms(req)
	want, err := grpcWebH1RecordingWant(req, resp)
	if err != nil {
		t.Fatalf("grpcWebH1RecordingWant: %v", err)
	}
	return diffGRPCWebUnitCase{
		h1: &differentialGRPCWebH1Observation{
			Response: resp,
			Result: DifferentialGRPCWebH1Result{
				ProxyRequest: req, DirectRequest: direct,
				UpstreamViaDirect: direct, UpstreamViaProxy: direct,
				ClientViaDirect: resp, ClientViaProxy: resp,
			},
		},
		rec:  differentialGRPCRecording{Protocol: "grpc-web", Scheme: "http", State: "complete", Rows: diffGRPCWebUnitRows(t, want)},
		want: want,
	}
}

// diffGRPCWebUnitH2Case cuts the source DATA inside frame prefixes (and,
// for -text, inside base64 quanta); the proxy legs carry the body
// re-framed as one DATA frame, the buffered gRPC-Web Layer's shape.
func diffGRPCWebUnitH2Case(t *testing.T, text bool) diffGRPCWebUnitCase {
	t.Helper()
	reqBody := diffGRPCWebUnitBody(text, diffGRPCWebUnitRequestFrames())
	respBody := diffGRPCWebUnitBody(text, diffGRPCWebUnitResponseFrames())
	req := diffGRPCWebUnitH2Request(text, diffGRPCWebUnitSplit(reqBody, 3, 6)...)
	resp := diffGRPCWebUnitH2Response(text, diffGRPCWebUnitSplit(respBody, 1, 9, len(respBody)-2)...)
	if err := validateDifferentialGRPCWebH2Spec(req, resp); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	want := grpcWebH2RecordingWant(req, resp)
	return diffGRPCWebUnitCase{
		h2: &differentialGRPCWebH2Observation{
			Response: resp,
			Result: DifferentialGRPCWebH2Result{
				Request:           req,
				UpstreamViaDirect: req, UpstreamViaProxy: coalesceH2Data(req),
				ClientViaDirect: resp, ClientViaProxy: coalesceH2Data(resp),
			},
		},
		rec:  differentialGRPCRecording{Protocol: "grpc-web", Scheme: "https", State: "complete", Rows: diffGRPCWebUnitRows(t, want)},
		want: want,
	}
}

func diffGRPCWebUnitNewCase(t *testing.T, transport string, text bool) diffGRPCWebUnitCase {
	t.Helper()
	if transport == "h2" {
		return diffGRPCWebUnitH2Case(t, text)
	}
	return diffGRPCWebUnitH1Case(t, text)
}

// compare runs every pure comparator of the oracle on c.
func (c diffGRPCWebUnitCase) compare() (reqFrames, respFrames []GRPCLPM, out []DifferentialMismatch) {
	if c.h1 != nil {
		out = append(out, compareDifferentialGRPCWebH1Legs(*c.h1)...)
	} else {
		out = append(out, compareDifferentialGRPCWebH2Legs(*c.h2)...)
	}
	reqFrames, respFrames, ms := compareDifferentialGRPCWebRecording(c.rec, c.want)
	out = append(out, ms...)
	out = append(out, compareGRPCWebControlHeaders(c.rec.Rows, c.want)...)
	return reqFrames, respFrames, append(out, compareGRPCWebBase64Overlay(c.rec.Rows, c.want)...)
}

func TestCompareDifferentialGRPCWeb_FaithfulPasses(t *testing.T) {
	for _, transport := range []string{"h1", "h2"} {
		for _, text := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_text=%v", transport, text), func(t *testing.T) {
				c := diffGRPCWebUnitNewCase(t, transport, text)
				req, resp, ms := c.compare()
				if len(ms) != 0 {
					t.Fatalf("faithful observation reported mismatches: %+v", ms)
				}
				if len(req) != 2 || len(resp) != 3 || resp[2].Flag != 0x80 {
					t.Errorf("rebuilt %d request / %d response frames, want 2 and 3 ending with the trailer frame", len(req), len(resp))
				}
			})
		}
	}
}

// diffGRPCWebUnitH1Body replaces the body of an HTTP/1.1 message and
// fixes its Content-Length.
func diffGRPCWebUnitH1Body(t *testing.T, msg, body []byte) []byte {
	t.Helper()
	m, err := splitHTTP1Message(msg)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	head := string(msg[:len(msg)-len(m.Body)])
	cl := "Content-Length: " + strconv.Itoa(len(m.Body)) + "\r\n"
	if !strings.Contains(head, cl) {
		t.Fatalf("no %q in %q", cl, head)
	}
	return append([]byte(strings.Replace(head, cl, "Content-Length: "+strconv.Itoa(len(body))+"\r\n", 1)), body...)
}

// diffGRPCWebUnitFlipTrailer changes one byte near the end of b, in a
// copy, so it lands inside the trailer frame's payload: the last byte of
// a binary body, or for base64 text a character one full quantum before
// the end (two quanta clear of the padding, so the result still decodes
// strictly, to a different payload byte).
func diffGRPCWebUnitFlipTrailer(b []byte, text bool) []byte {
	out := append([]byte(nil), b...)
	i := len(out) - 1
	if text {
		i = len(out) - 8
	}
	if out[i] == 'A' {
		out[i] = 'B'
	} else {
		out[i] = 'A'
	}
	return out
}

func isGRPCWebOverlay(dir, level string) func(differentialRawChunk) bool {
	return func(r differentialRawChunk) bool { return r.Direction == dir && r.WireLevel == level }
}

func TestCompareDifferentialGRPCWeb_MutationsAreReported(t *testing.T) {
	drop := func(*differentialRawChunk) bool { return false }
	set := func(k, v string) func(*differentialRawChunk) bool {
		return func(r *differentialRawChunk) bool { r.Metadata[k] = v; return true }
	}
	// firstData picks dir's first GRPCData row in rows.
	firstData := func(rows []differentialRawChunk, dir string) func(differentialRawChunk) bool {
		seq := firstGRPCDataSeq(rows, dir)
		return func(r differentialRawChunk) bool {
			return isGRPCRow(dir, "data", 0)(r) && r.Sequence == seq
		}
	}
	tests := []struct {
		name      string
		transport string
		text      bool
		mutate    func(t *testing.T, c *diffGRPCWebUnitCase)
		wantInv   string
		want      string
	}{
		// (i) / (ii) on the legs.
		{"(i) h1 request frame dropped via proxy", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			r := &c.h1.Result
			r.UpstreamViaProxy = diffGRPCWebUnitH1Body(t, r.UpstreamViaProxy, diffGRPCWebUnitRequestFrames()[0])
		}, "(i)", "1 LPMs, want 2"},
		{"(ii) h1 text response frame dropped via proxy", "h1", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			fs := diffGRPCWebUnitResponseFrames()
			r := &c.h1.Result
			r.ClientViaProxy = diffGRPCWebUnitH1Body(t, r.ClientViaProxy, diffGRPCWebUnitBody(true, [][]byte{fs[0], fs[2]}))
		}, "(ii)", "2 LPMs, want 3"},
		{"(ii) h1 trailer frame byte flipped via proxy", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			r := &c.h1.Result
			r.ClientViaProxy = diffGRPCWebUnitFlipTrailer(r.ClientViaProxy, false)
		}, "(ii)", "LPM 2 payload"},
		{"(i) h1 direct leg keeps no allowance", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.h1.Result.UpstreamViaDirect = c.h1.Result.ProxyRequest
		}, "(i)", "direct leg: upstream received"},
		{"(i) h2 request frame dropped via proxy", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.h2.Result.UpstreamViaProxy.Data = [][]byte{diffGRPCWebUnitRequestFrames()[1]}
		}, "(i)", "1 LPMs, want 2"},
		{"(ii) h2 text trailer frame byte flipped via proxy", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			d := c.h2.Result.ClientViaProxy.Data
			c.h2.Result.ClientViaProxy.Data = [][]byte{diffGRPCWebUnitFlipTrailer(d[0], true)}
		}, "(ii)", "body"},
		{"(ii) h2 response header changed via proxy", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.h2.Result.ClientViaProxy.Headers = append([]H2Field(nil), c.h2.Result.ClientViaProxy.Headers...)
			c.h2.Result.ClientViaProxy.Headers[2].Value = "r2"
		}, "(ii)", "DATA coalesced"},

		// (iii) on the recording.
		{"(iii) GRPCData row dropped", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, firstData(c.rec.Rows, "receive"), drop)
		}, "(iii)", "frames rebuilt from the GRPCData / GRPCEnd raw bytes"},
		{"(iii) text GRPCData row not base64", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, firstData(c.rec.Rows, "send"),
				func(r *differentialRawChunk) bool { r.Raw = []byte("!!!!"); return true })
		}, "(iii)", "is not canonical base64"},
		{"(iii) trailer frame byte flipped in End raw", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "end", 0),
				func(r *differentialRawChunk) bool { r.Raw = diffGRPCWebUnitFlipTrailer(r.Raw, false); return true })
		}, "(iii)", "frames rebuilt from the GRPCData / GRPCEnd raw bytes"},
		{"(iii) text trailer frame byte flipped in End raw", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "end", 0),
				func(r *differentialRawChunk) bool { r.Raw = diffGRPCWebUnitFlipTrailer(r.Raw, true); return true })
		}, "(iii)", "recorded receive frames (got) vs frames sent (want): LPM 2 payload"},
		{"(iii) grpcweb-base64 row byte flipped", "h1", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCWebOverlay("receive", grpcWebWireLevelBase64),
				func(r *differentialRawChunk) bool { r.Raw = diffGRPCWebUnitFlipTrailer(r.Raw, true); return true })
		}, "(iii)", "grpcweb-base64 row raw_bytes (got) vs wire body"},
		{"(iii) grpcweb-base64 row dropped", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCWebOverlay("send", grpcWebWireLevelBase64), drop)
		}, "(iii)", "recorded send: 0 grpcweb-base64 rows, want 1"},
		{"(iii) grpcweb-base64 row on a binary body", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = append(c.rec.Rows, differentialRawChunk{Direction: "send", WireLevel: grpcWebWireLevelBase64, HasRaw: true})
		}, "(iii)", "unexpected grpcweb-base64 overlay row"},
		{"(iii) h2-frame row on HTTP/1.1", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = append(c.rec.Rows, differentialRawChunk{Direction: "receive", WireLevel: grpcWireLevelH2Frame, HasRaw: true})
		}, "(iii)", "unexpected h2-frame overlay row"},
		{"(iii) h2-frame row dropped", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			n := 0
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCWebOverlay("send", grpcWireLevelH2Frame),
				func(*differentialRawChunk) bool { n++; return n != 2 })
		}, "(iii)", "2 h2-frame rows, want 3"},
		{"(iii) second send End", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = append(c.rec.Rows, differentialRawChunk{Direction: "send", Sequence: 99,
				Metadata: map[string]string{"grpc_event": "end", "grpc_status": "0"}})
		}, "(iii)", "recorded send: 2 GRPCEnd rows, want 1"},
		{"(iii) send End status", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "end", 0), set("grpc_status", "2"))
		}, "(iii)", `grpc_status = "2", want "0" (the synthesized flush sentinel)`},
		{"(iii) send End carries raw", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "end", 0),
				func(r *differentialRawChunk) bool { r.Raw = []byte{0x80, 0, 0, 0, 0}; return true })
		}, "(iii)", "flush sentinel carries 5 raw bytes"},
		{"(iii) receive End grpc_status", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "end", 0), set("grpc_status", "13"))
		}, "(iii)", `grpc_status = "13", want "0"`},
		{"(iii) receive End grpc_message", "h1", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "end", 0), set("grpc_message", "KO"))
		}, "(iii)", `grpc_message = "KO", want "OK"`},
		{"(iii) Start status_code", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "start", 0),
				func(r *differentialRawChunk) bool { r.StatusCode = 500; return true })
		}, "(iii)", "status_code = 500, want 200"},
		{"(iii) Start method", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Method = "GET"; return true })
		}, "(iii)", `method = "GET", want "POST"`},
		{"(iii) Start url", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.URL = "http://elsewhere/pkg.Svc/Call"; return true })
		}, "(iii)", `url = "http://elsewhere/pkg.Svc/Call"`},
		{"(iii) Start grpc_content_type", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "start", 0),
				set("grpc_content_type", "application/grpc-web+proto"))
		}, "(iii)", `grpc_content_type = "application/grpc-web+proto"`},
		{"(iii) Start grpc_timeout re-rendered", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0), set("grpc_timeout", "9999000u"))
		}, "(iii)", `grpc_timeout = "9999000u" (present true), want "9999m"`},
		{"(iii) Start grpc_timeout dropped", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { delete(r.Metadata, "grpc_timeout"); return true })
		}, "(iii)", `grpc_timeout = "" (present false), want "9999m"`},
		{"(iii) Start grpc_accept_encoding fabricated", "h2", true, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("receive", "start", 0), set("grpc_accept_encoding", "gzip"))
		}, "(iii)", `grpc_accept_encoding = "gzip", but the source sent no such header`},
		{"(iii) Start headers", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Headers = map[string][]string{"Host": {"x"}}; return true })
		}, "(iii)", "headers ="},
		{"(iii) anomaly metadata", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0), set("grpc_anomaly_truncated", "true"))
		}, "(iii)", "carries anomaly grpc_anomaly_truncated"},
		{"(iii) variant row", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Rows = diffGRPCTestRowsMutate(c.rec.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Variant = "modified"; return true })
		}, "(iii)", `carries variant "modified"`},
		{"(iii) flow protocol", "h1", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Protocol = "http"
		}, "(iii)", `flow protocol = "http", want grpc-web`},
		{"(iii) flow scheme", "h2", false, func(t *testing.T, c *diffGRPCWebUnitCase) {
			c.rec.Scheme = "http"
		}, "(iii)", `flow scheme = "http", want https`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := diffGRPCWebUnitNewCase(t, tt.transport, tt.text)
			tt.mutate(t, &c)
			_, _, ms := c.compare()
			for _, m := range ms {
				if m.Invariant == tt.wantInv && strings.Contains(m.Detail, tt.want) {
					return
				}
			}
			t.Errorf("no %s mismatch containing %q; got %+v", tt.wantInv, tt.want, ms)
		})
	}
}

func TestCompareGRPCWebOverlayStreamRows(t *testing.T) {
	b64 := func(dir string, seq int) differentialRawChunk {
		return differentialRawChunk{Sequence: seq, Direction: dir, WireLevel: grpcWebWireLevelBase64}
	}
	if ms := compareGRPCWebOverlayStreamRows("c/client", []differentialRawChunk{b64("send", 0), b64("receive", 0)}); len(ms) != 0 {
		t.Errorf("overlay-only stream reported mismatches: %+v", ms)
	}
	variant := b64("send", 0)
	variant.Variant = "modified"
	for name, row := range map[string]differentialRawChunk{
		"semantic row": {Direction: "send", Metadata: map[string]string{"grpc_event": "data"}},
		"h2-frame row": {Direction: "receive", WireLevel: grpcWireLevelH2Frame},
		"variant row":  variant,
	} {
		t.Run(name, func(t *testing.T) {
			ms := compareGRPCWebOverlayStreamRows("c/client", []differentialRawChunk{b64("receive", 0), row})
			if len(ms) != 1 || ms[0].Invariant != "(iii)" || !strings.Contains(ms[0].Detail, "want grpcweb-base64 overlay rows only") {
				t.Errorf("got %+v, want one (iii) mismatch for the %s", ms, name)
			}
		})
	}
	if n := countGRPCWebBase64Rows([]differentialRawChunk{b64("send", 0), {Direction: "send"}, b64("receive", 0)}); n != 2 {
		t.Errorf("countGRPCWebBase64Rows = %d, want 2", n)
	}
}

func TestValidateDifferentialGRPCWebSpec(t *testing.T) {
	t.Run("SkipRecording needs the prefix", func(t *testing.T) {
		if err := skipNotYetImplemented("SkipRecording", "USK-1"); err == nil {
			t.Errorf("accepted a SkipRecording without \"not yet implemented: \"")
		}
		if err := skipNotYetImplemented("SkipRecording", "not yet implemented: USK-1"); err != nil {
			t.Errorf("rejected a well-formed SkipRecording: %v", err)
		}
	})
	body := diffGRPCWebUnitBody(false, diffGRPCWebUnitRequestFrames())
	respBody := diffGRPCWebUnitBody(false, diffGRPCWebUnitResponseFrames())
	h1 := []struct {
		name      string
		req, resp []byte
		want      string
	}{
		{"h1 not gRPC-Web", bytes.Replace(diffGRPCWebUnitH1Request(false, body), []byte("application/grpc-web+proto"), []byte("application/json"), 1),
			diffGRPCWebUnitH1Response(false, respBody), "is not gRPC-Web"},
		{"h1 body not frames", diffGRPCWebUnitH1Request(false, []byte{0, 0, 0}), diffGRPCWebUnitH1Response(false, respBody), "request"},
		{"h1 response without trailer frame", diffGRPCWebUnitH1Request(false, body), diffGRPCWebUnitH1Response(false, body), "response"},
	}
	for _, tt := range h1 {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDifferentialGRPCWebH1Spec(tt.req, tt.resp)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
	big := make([][]byte, 5)
	for i := range big {
		big[i] = make([]byte, 16000)
	}
	h2 := []struct {
		name      string
		req, resp H2Message
		want      string
	}{
		{"h2 body over the flow-control window", diffGRPCWebUnitH2Request(false, big...), diffGRPCWebUnitH2Response(false, respBody), "65535"},
		{"h2 not gRPC-Web", func() H2Message {
			m := diffGRPCWebUnitH2Request(false, body)
			m.Headers[4].Value = "application/grpc+proto"
			return m
		}(), diffGRPCWebUnitH2Response(false, respBody), "is not gRPC-Web"},
		{"h2 body not frames", diffGRPCWebUnitH2Request(true, []byte("!!!!")), diffGRPCWebUnitH2Response(false, respBody), "spec.Request"},
		{"h2 trailers", diffGRPCWebUnitH2Request(false, body), func() H2Message {
			m := diffGRPCWebUnitH2Response(false, respBody)
			m.Trailers = []H2Field{{Name: "grpc-status", Value: "0"}}
			return m
		}(), "trailers"},
	}
	for _, tt := range h2 {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDifferentialGRPCWebH2Spec(tt.req, tt.resp)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// TestDecodeGRPCWebBody_Shapes (USK-1450): the oracle decodes every
// base64 shape a gRPC-Web peer may send — canonical, unpadded,
// CRLF-wrapped, non-zero pad bits, and separately padded pieces — and
// still rejects bodies that are not base64.
func TestDecodeGRPCWebBody_Shapes(t *testing.T) {
	// 22 bytes: not a multiple of 3, so the canonical form ends in "==".
	frames := bytes.Join([][]byte{diffGRPCWebUnitFrame(0, "\x0a\x04hell"), diffGRPCWebUnitFrame(0, "\x0a\x04abcd")}, nil)
	canonical := base64.StdEncoding.EncodeToString(frames)
	trimmed := strings.TrimRight(canonical, "=")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, trimmed[len(trimmed)-1])
	nonzero := trimmed[:len(trimmed)-1] + string(alphabet[last|1]) + canonical[len(trimmed):]
	var perMessage string
	for _, f := range diffGRPCWebUnitRequestFrames() {
		perMessage += base64.StdEncoding.EncodeToString(f)
	}
	perMessageBin := bytes.Join(diffGRPCWebUnitRequestFrames(), nil)

	ok := []struct {
		name, body string
		want       []byte
	}{
		{"canonical", canonical, frames},
		{"unpadded", base64.RawStdEncoding.EncodeToString(frames), frames},
		{"crlf_wrapped", canonical[:8] + "\r\n" + canonical[8:16] + "\n" + canonical[16:], frames},
		{"nonzero_pad_bits", nonzero, frames},
		{"per-message padded", perMessage, perMessageBin},
		{"empty", "", []byte{}},
	}
	for _, tt := range ok {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeGRPCWebBody([]byte(tt.body), true)
			if err != nil {
				t.Fatalf("decodeGRPCWebBody(%q) error: %v", tt.body, err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("decodeGRPCWebBody(%q) = %x, want %x", tt.body, got, tt.want)
			}
		})
	}
	bad := []struct{ name, body string }{
		{"invalid character", canonical[:4] + "!!!!" + canonical[8:]},
		{"one dangling character", canonical[:len(trimmed)-len(trimmed)%4] + "A"},
		{"padding in the wrong place", "A=AA"},
		{"text after padding inside a quantum", "AA=A"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := decodeGRPCWebBody([]byte(tt.body), true); err == nil {
				t.Errorf("decodeGRPCWebBody(%q) = %x, want an error", tt.body, got)
			}
		})
	}
}
