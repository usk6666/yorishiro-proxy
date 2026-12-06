package mcptest

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// Unit self-checks for the gRPC differential oracle (USK-1436): a
// faithful observation passes, DATA re-framing on the proxy legs is
// allowed, and every mutation — a dropped LPM, a tampered length, a
// changed grpc-status, on a leg or in the recording — is reported with
// the right invariant tag.

func diffGRPCTestLPM(s string) []byte { return GRPCLPMBytes(0, []byte(s)) }

// diffGRPCTestRequest is a client-streaming request: two LPMs, the
// second cut across DATA frames inside its prefix, then END_STREAM on an
// empty DATA frame (grpc-go's CloseSend shape).
func diffGRPCTestRequest() H2Message {
	body := append(diffGRPCTestLPM("first"), diffGRPCTestLPM("second")...)
	cut := len(diffGRPCTestLPM("first")) + 2
	return H2Message{
		Headers: []H2Field{
			{":method", "POST"}, {":path", "/pkg.Svc/Method"},
			{":authority", "127.0.0.1:18443"}, {":scheme", "https"},
			{"content-type", "application/grpc"}, {"te", "trailers"}, {"grpc-timeout", "1000m"}, {"x-up", "a"},
		},
		Data: [][]byte{body[:cut], body[cut:], {}},
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

// diffGRPCTestResponse has two LPMs packed in one DATA frame, a third in
// its own, and a trailer block that repeats a head field, so the
// encoder references its dynamic table and the recorded trailer block
// decodes only with the head block's decoder.
func diffGRPCTestResponse() H2Message {
	return H2Message{
		Headers: []H2Field{{":status", "200"}, {"content-type", "application/grpc"}, {"x-up", "resp"}},
		Data: [][]byte{
			append(diffGRPCTestLPM("r1"), GRPCLPMBytes(1, []byte("r2-flagged"))...),
			diffGRPCTestLPM(""),
		},
		Trailers: []H2Field{{"grpc-status", "13"}, {"grpc-message", "bad thing"}, {"x-up", "resp"}},
		End:      H2StreamEnd{Kind: H2EndStream},
	}
}

func diffGRPCTestTrailersOnly() H2Message {
	return H2Message{
		Headers: []H2Field{{":status", "200"}, {"content-type", "application/grpc"}, {"grpc-status", "12"}},
		End:     H2StreamEnd{Kind: H2EndStream},
	}
}

// diffGRPCTestPerLPM re-frames m the way the gRPC Layer forwards it: one
// DATA frame per LPM, plus an empty END_STREAM frame when m ends with one.
func diffGRPCTestPerLPM(t *testing.T, m H2Message) H2Message {
	t.Helper()
	lpms, err := parseGRPCLPMs(bytes.Join(m.Data, nil))
	if err != nil {
		t.Fatalf("parseGRPCLPMs: %v", err)
	}
	marker := grpcEndsWithEmptyData(m)
	m.Data = nil
	for _, l := range lpms {
		m.Data = append(m.Data, GRPCLPMBytes(l.Flag, l.Payload))
	}
	if marker {
		m.Data = append(m.Data, []byte{})
	}
	return m
}

// diffGRPCTestRows records req and resp the way the proxy does (see
// internal/layer/grpc/channel.go absorbHeaders / absorbData /
// absorbTrailers and pipeline/record_step.go projectGRPC*): per direction
// a GRPCStart row whose raw bytes are the header block, one h2-frame row
// per DATA frame, one grpc-lpm-frame and one GRPCData row per LPM, an
// end-marker GRPCData row for a final empty DATA frame, and on the
// response a GRPCEnd row carrying the trailer block (none of its own when
// trailers-only). Each direction's blocks share one HPACK encoder, as on
// the source connection.
func diffGRPCTestRows(t *testing.T, req, resp H2Message) []differentialRawChunk {
	t.Helper()
	var rows []differentialRawChunk
	semSeq := 0
	semantic := func(dir string, raw, body []byte, md map[string]string) {
		md["protocol"] = "grpc"
		rows = append(rows, differentialRawChunk{
			ID: dir + "-sem-" + strconv.Itoa(semSeq), Sequence: semSeq, Direction: dir,
			Metadata: md, Body: body, Raw: raw, HasRaw: true,
		})
		semSeq++
	}
	for _, d := range []struct {
		dir string
		m   H2Message
	}{{"send", req}, {"receive", resp}} {
		var hb bytes.Buffer
		enc := hpack.NewEncoder(&hb)
		block := func(fs []H2Field) []byte {
			hb.Reset()
			for _, f := range fs {
				if err := enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value}); err != nil {
					t.Fatalf("hpack: %v", err)
				}
			}
			return append([]byte{}, hb.Bytes()...)
		}
		startMD := map[string]string{"grpc_event": "start"}
		if v := h2FieldLastValue(d.m.Headers, "grpc-timeout"); v != "" {
			startMD["grpc_timeout"] = v
		}
		if v := h2FieldLastValue(d.m.Headers, "grpc-accept-encoding"); v != "" {
			startMD["grpc_accept_encoding"] = v
		}
		semantic(d.dir, block(d.m.Headers), nil, startMD)
		for i, f := range d.m.Data {
			rows = append(rows, differentialRawChunk{
				ID: d.dir + "-h2-" + strconv.Itoa(i), Sequence: i, Direction: d.dir, WireLevel: "h2-frame",
				Metadata: map[string]string{"protocol": "http"}, Raw: f, HasRaw: true,
			})
		}
		lpms, err := parseGRPCLPMs(bytes.Join(d.m.Data, nil))
		if err != nil {
			t.Fatalf("parseGRPCLPMs: %v", err)
		}
		for i, l := range lpms {
			raw := GRPCLPMBytes(l.Flag, l.Payload)
			rows = append(rows, differentialRawChunk{
				ID: d.dir + "-lpm-" + strconv.Itoa(i), Sequence: i, Direction: d.dir, WireLevel: "grpc-lpm-frame",
				Metadata: map[string]string{"protocol": "grpc"}, Raw: raw, HasRaw: true,
			})
			semantic(d.dir, raw, l.Payload, map[string]string{
				"grpc_event": "data", "grpc_compressed": strconv.FormatBool(l.Flag != 0),
				"grpc_wire_length": strconv.Itoa(int(l.Length)), "grpc_end_stream": "false",
			})
		}
		if grpcEndsWithEmptyData(d.m) {
			semantic(d.dir, nil, nil, map[string]string{
				"grpc_event": "data", "grpc_compressed": "false", "grpc_wire_length": "0", "grpc_end_stream": "true",
			})
		}
		if d.dir == "receive" {
			st := grpcStatusField(d.m)
			var raw []byte
			if len(d.m.Trailers) > 0 {
				raw = block(d.m.Trailers)
			}
			semantic(d.dir, raw, nil, map[string]string{"grpc_event": "end", "grpc_status": st.value})
		}
	}
	return rows
}

// diffGRPCTestObservation is a faithful observation of req / resp: the
// direct legs carry the source framing, the proxy legs the gRPC Layer's
// per-LPM framing, and the recording is diffGRPCTestRows.
func diffGRPCTestObservation(t *testing.T, req, resp H2Message) differentialGRPCObservation {
	t.Helper()
	return differentialGRPCObservation{
		Response: resp,
		Result: DifferentialGRPCResult{
			Request:           req,
			UpstreamViaDirect: req,
			UpstreamViaProxy:  diffGRPCTestPerLPM(t, req),
			ClientViaDirect:   resp,
			ClientViaProxy:    diffGRPCTestPerLPM(t, resp),
		},
		Recorded: differentialGRPCRecording{
			Protocol: "grpc", Scheme: "https", State: "complete",
			Rows: diffGRPCTestRows(t, req, resp),
		},
	}
}

func TestCompareDifferentialGRPC_FaithfulPasses(t *testing.T) {
	for name, resp := range map[string]H2Message{
		"trailers":      diffGRPCTestResponse(),
		"trailers-only": diffGRPCTestTrailersOnly(),
	} {
		t.Run(name, func(t *testing.T) {
			req := diffGRPCTestRequest()
			obs := diffGRPCTestObservation(t, req, resp)
			if len(compareH2Message("", "", obs.Result.UpstreamViaProxy, req)) == 0 {
				t.Fatalf("fixture: the proxy leg must be re-framed (allowed difference), got the source framing")
			}
			rb, ms := compareDifferentialGRPC(obs)
			for _, m := range ms {
				t.Errorf("unexpected mismatch: %s %s", m.Invariant, m.Detail)
			}
			if d := compareH2Message("", "rebuilt request", rb.Request, req); len(d) != 0 {
				t.Errorf("rebuilt request differs from the source: %+v", d)
			}
			if d := compareH2Message("", "rebuilt response", rb.Response, resp); len(d) != 0 {
				t.Errorf("rebuilt response differs from the source: %+v", d)
			}
			wantReq, _ := parseGRPCLPMs(bytes.Join(req.Data, nil))
			wantResp, _ := parseGRPCLPMs(bytes.Join(resp.Data, nil))
			if len(rb.RequestLPMs) != len(wantReq) || len(rb.ResponseLPMs) != len(wantResp) {
				t.Errorf("rebuilt %d / %d LPMs, want %d / %d", len(rb.RequestLPMs), len(rb.ResponseLPMs), len(wantReq), len(wantResp))
			}
		})
	}
}

// TestCompareDifferentialGRPC_TrailerBlockNeedsSharedDecoder guards the
// fixture: the recorded response trailer block references the head
// block's dynamic-table entries, so a rebuild with a fresh decoder for it
// would fail.
func TestCompareDifferentialGRPC_TrailerBlockNeedsSharedDecoder(t *testing.T) {
	for _, r := range diffGRPCTestRows(t, diffGRPCTestRequest(), diffGRPCTestResponse()) {
		if r.Direction == "receive" && r.Metadata["grpc_event"] == "end" {
			if _, err := decodeH2Block(r.Raw); err == nil {
				t.Fatalf("the fixture's trailer block decodes with a fresh decoder; it must reference the head block's table")
			}
			return
		}
	}
	t.Fatalf("no GRPCEnd row in the fixture")
}

// diffGRPCTestDropLPM removes LPM i from m's DATA (re-framed per LPM).
func diffGRPCTestDropLPM(t *testing.T, m H2Message, i int) H2Message {
	t.Helper()
	m = diffGRPCTestPerLPM(t, m)
	m.Data = append(append([][]byte{}, m.Data[:i]...), m.Data[i+1:]...)
	return m
}

// diffGRPCTestBumpLength adds one to the declared length of the first
// LPM of m's coalesced DATA.
func diffGRPCTestBumpLength(m H2Message) H2Message {
	b := bytes.Join(m.Data, nil)
	b[4]++
	m.Data = [][]byte{b}
	return m
}

func diffGRPCTestSetField(fs []H2Field, name, value string) []H2Field {
	out := append([]H2Field{}, fs...)
	for i := range out {
		if out[i].Name == name {
			out[i].Value = value
		}
	}
	return out
}

// diffGRPCTestRowsMutate returns rows with every row matching pick
// replaced by mutate's result (dropped when it returns false).
func diffGRPCTestRowsMutate(rows []differentialRawChunk, pick func(differentialRawChunk) bool, mutate func(*differentialRawChunk) bool) []differentialRawChunk {
	var out []differentialRawChunk
	for _, r := range rows {
		r.Metadata = cloneStringMap(r.Metadata)
		r.Raw = append([]byte(nil), r.Raw...)
		if pick(r) && !mutate(&r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func isGRPCRow(dir, event string, seqFrom int) func(differentialRawChunk) bool {
	return func(r differentialRawChunk) bool {
		return r.Direction == dir && r.WireLevel == "" && r.Metadata["grpc_event"] == event && r.Sequence >= seqFrom
	}
}

func isOverlayRow(dir, level string, seq int) func(differentialRawChunk) bool {
	return func(r differentialRawChunk) bool {
		return r.Direction == dir && r.WireLevel == level && r.Sequence == seq
	}
}

// firstGRPCDataSeq is the sequence of dir's first GRPCData row.
func firstGRPCDataSeq(rows []differentialRawChunk, dir string) int {
	for _, r := range sortDifferentialRawChunks(rows) {
		if r.Direction == dir && r.WireLevel == "" && r.Metadata["grpc_event"] == "data" {
			return r.Sequence
		}
	}
	return -1
}

func TestCompareDifferentialGRPC_MutationsAreReported(t *testing.T) {
	drop := func(*differentialRawChunk) bool { return false }
	tests := []struct {
		name    string
		mutate  func(t *testing.T, obs *differentialGRPCObservation)
		wantInv string
		want    string
	}{
		{"(i) request LPM dropped via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.UpstreamViaProxy = diffGRPCTestDropLPM(t, o.Result.Request, 1)
		}, "(i)", "1 LPMs, want 2"},
		{"(i) request LPM length tampered via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.UpstreamViaProxy = diffGRPCTestBumpLength(o.Result.UpstreamViaProxy)
		}, "(i)", "LPM 0 length 6, want 5"},
		{"(i) direct leg keeps no frame allowance", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.UpstreamViaDirect = diffGRPCTestPerLPM(t, o.Result.Request)
		}, "(i)", "direct leg: upstream decoded (got) vs client sent (want): DATA frame 0"},
		{"(ii) response LPM dropped via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.ClientViaProxy = diffGRPCTestDropLPM(t, o.Response, 0)
		}, "(ii)", "2 LPMs, want 3"},
		{"(ii) response LPM length tampered via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.ClientViaProxy = diffGRPCTestBumpLength(o.Result.ClientViaProxy)
		}, "(ii)", "LPM 0 length 3, want 2"},
		{"(ii) grpc-status changed via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			o.Result.ClientViaProxy.Trailers = diffGRPCTestSetField(o.Result.ClientViaProxy.Trailers, "grpc-status", "0")
		}, "(ii)", `"grpc-status: 0"`},
		{"(ii) trailers re-ordered via proxy", func(t *testing.T, o *differentialGRPCObservation) {
			tr := o.Result.ClientViaProxy.Trailers
			o.Result.ClientViaProxy.Trailers = []H2Field{tr[2], tr[0], tr[1]}
		}, "(ii)", "trailers differ at field 0"},
		{"(iii) GRPCStart grpc_timeout re-rendered", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Metadata["grpc_timeout"] = "1S"; return true })
		}, "(iii)", `grpc_timeout = "1S" (present true), want "1000m"`},
		{"(iii) GRPCStart grpc_timeout dropped", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { delete(r.Metadata, "grpc_timeout"); return true })
		}, "(iii)", `grpc_timeout = "" (present false), want "1000m"`},
		{"(iii) GRPCData row dropped", func(t *testing.T, o *differentialGRPCObservation) {
			seq := firstGRPCDataSeq(o.Recorded.Rows, "receive")
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return isGRPCRow("receive", "data", 0)(r) && r.Sequence == seq
			}, drop)
		}, "(iii)", "GRPCData rows (got) vs LPMs sent (want): 2 LPMs, want 3"},
		{"(iii) GRPCData row length tampered", func(t *testing.T, o *differentialGRPCObservation) {
			seq := firstGRPCDataSeq(o.Recorded.Rows, "send")
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return isGRPCRow("send", "data", 0)(r) && r.Sequence == seq
			}, func(r *differentialRawChunk) bool { r.Raw[4]--; return true })
		}, "(iii)", "is not exactly one LPM"},
		{"(iii) grpc_wire_length metadata wrong", func(t *testing.T, o *differentialGRPCObservation) {
			seq := firstGRPCDataSeq(o.Recorded.Rows, "send")
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return isGRPCRow("send", "data", 0)(r) && r.Sequence == seq
			}, func(r *differentialRawChunk) bool { r.Metadata["grpc_wire_length"] = "4"; return true })
		}, "(iii)", "grpc_wire_length"},
		{"(iii) GRPCData body differs from the payload", func(t *testing.T, o *differentialGRPCObservation) {
			seq := firstGRPCDataSeq(o.Recorded.Rows, "send")
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return isGRPCRow("send", "data", 0)(r) && r.Sequence == seq
			}, func(r *differentialRawChunk) bool { r.Body = []byte("tampered"); return true })
		}, "(iii)", "body (got) vs LPM payload"},
		{"(iii) end-marker row missing", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return isGRPCRow("send", "data", 0)(r) && len(r.Raw) == 0
			}, drop)
		}, "(iii)", "0 end-marker GRPCData rows"},
		{"(iii) grpc-lpm-frame row dropped", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isOverlayRow("receive", "grpc-lpm-frame", 2), drop)
		}, "(iii)", "grpc-lpm-frame rows (got) vs LPMs sent (want): 2 LPMs, want 3"},
		{"(iii) h2-frame row dropped", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isOverlayRow("send", "h2-frame", 2), drop)
		}, "(iii)", "recorded request (got) vs client sent (want): 2 DATA frames, want 3"},
		{"(iii) h2-frame rows keep no frame allowance", func(t *testing.T, o *differentialGRPCObservation) {
			joined := bytes.Join(o.Response.Data, nil)
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, func(r differentialRawChunk) bool {
				return r.Direction == "receive" && r.WireLevel == "h2-frame"
			}, func(r *differentialRawChunk) bool {
				if r.Sequence != 0 {
					return false
				}
				r.Raw = joined
				return true
			})
		}, "(iii)", "recorded response (got) vs upstream sent (want): 1 DATA frames, want 2"},
		{"(iii) GRPCEnd grpc_status changed", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("receive", "end", 0),
				func(r *differentialRawChunk) bool { r.Metadata["grpc_status"] = "0"; return true })
		}, "(iii)", `GRPCEnd grpc_status = "0", want "13"`},
		{"(iii) GRPCEnd trailer block carries another grpc-status", func(t *testing.T, o *differentialGRPCObservation) {
			resp := o.Response
			resp.Trailers = diffGRPCTestSetField(resp.Trailers, "grpc-status", "0")
			var end differentialRawChunk
			for _, r := range diffGRPCTestRows(t, o.Result.Request, resp) {
				if isGRPCRow("receive", "end", 0)(r) {
					end = r
				}
			}
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("receive", "end", 0),
				func(r *differentialRawChunk) bool { r.Raw = end.Raw; return true })
		}, "(iii)", `trailers differ at field 0`},
		{"(iii) GRPCEnd row missing", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("receive", "end", 0), drop)
		}, "(iii)", "0 GRPCEnd rows, want 1"},
		{"(iii) GRPCStart raw block corrupt", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Raw = r.Raw[:len(r.Raw)-1]; return true })
		}, "(iii)", "GRPCStart raw header block"},
		{"(iii) variant row", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = diffGRPCTestRowsMutate(o.Recorded.Rows, isGRPCRow("send", "start", 0),
				func(r *differentialRawChunk) bool { r.Variant = "modified"; return true })
		}, "(iii)", `carries variant "modified"`},
		{"(iii) flow protocol", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Protocol = "http"
		}, "(iii)", `flow protocol = "http", want grpc`},
		{"(iii) flow state", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.State = "error"
		}, "(iii)", `flow state = "error", want complete`},
		{"(iii) unexpected overlay", func(t *testing.T, o *differentialGRPCObservation) {
			o.Recorded.Rows = append(o.Recorded.Rows, differentialRawChunk{Direction: "send", WireLevel: "h1-chunk", HasRaw: true})
		}, "(iii)", "unexpected h1-chunk overlay row"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffGRPCTestObservation(t, diffGRPCTestRequest(), diffGRPCTestResponse())
			tt.mutate(t, &obs)
			_, ms := compareDifferentialGRPC(obs)
			for _, m := range ms {
				if m.Invariant == tt.wantInv && strings.Contains(m.Detail, tt.want) {
					return
				}
			}
			t.Errorf("no %s mismatch containing %q; got %+v", tt.wantInv, tt.want, ms)
		})
	}
}

func TestParseGRPCLPMs(t *testing.T) {
	tests := []struct {
		name    string
		in      []byte
		want    []GRPCLPM
		wantErr string
	}{
		{name: "empty", in: nil},
		{name: "one empty LPM", in: GRPCLPMBytes(0, nil), want: []GRPCLPM{{Flag: 0, Length: 0, Payload: []byte{}}}},
		{
			name: "two LPMs, flag byte kept verbatim",
			in:   append(GRPCLPMBytes(0, []byte("ab")), GRPCLPMBytes(0x7f, []byte("c"))...),
			want: []GRPCLPM{{Flag: 0, Length: 2, Payload: []byte("ab")}, {Flag: 0x7f, Length: 1, Payload: []byte("c")}},
		},
		{name: "cut inside a prefix", in: append(GRPCLPMBytes(0, []byte("ab")), 0, 0), wantErr: "shorter than an LPM prefix"},
		{name: "cut inside a payload", in: GRPCLPMBytes(0, []byte("abc"))[:7], wantErr: "declares 3 payload bytes, only 2 follow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseGRPCLPMs(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if ms := compareGRPCLPMs("", "", got, tt.want); len(ms) != 0 {
				t.Errorf("parseGRPCLPMs = %+v, want %+v (%+v)", got, tt.want, ms)
			}
		})
	}
}

func TestValidateDifferentialGRPCSpec(t *testing.T) {
	notGRPC := diffGRPCTestRequest()
	notGRPC.Headers = diffGRPCTestSetField(notGRPC.Headers, "content-type", "application/json")
	cutReq := diffGRPCTestRequest()
	cutReq.Data = cutReq.Data[:1]
	noStatus := diffGRPCTestResponse()
	noStatus.Trailers = []H2Field{{"x-up", "resp"}}
	tests := []struct {
		name      string
		req, resp H2Message
		wantErr   string
	}{
		{"valid", diffGRPCTestRequest(), diffGRPCTestResponse(), ""},
		{"valid trailers-only", diffGRPCTestRequest(), diffGRPCTestTrailersOnly(), ""},
		{"not gRPC", notGRPC, diffGRPCTestResponse(), "content-type"},
		{"partial LPM", cutReq, diffGRPCTestResponse(), "not a whole number of LPMs"},
		{"no grpc-status", diffGRPCTestRequest(), noStatus, "no grpc-status"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDifferentialGRPCSpec(tt.req, tt.resp)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
