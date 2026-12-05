package mcptest

import (
	"compress/flate"
	"strings"
	"testing"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// TestCompareDifferentialWS_EachMutationUnderItsOwnInvariant mutates one
// thing of a faithful exchange at a time and requires at least one
// mismatch, every mismatch under the expected invariant, and one of
// them naming the mutated property.
func TestCompareDifferentialWS_EachMutationUnderItsOwnInvariant(t *testing.T) {
	type obs = differentialWSObservation
	up := func(o *obs, i int) *differentialWSWireFrame { return &o.UpstreamReceived[i] }
	cl := func(o *obs, i int) *differentialWSWireFrame { return &o.ClientReceived[i] }
	flip := func(b []byte, i int) []byte {
		b = append([]byte(nil), b...)
		b[i] ^= 0x01
		return b
	}
	// wsRow returns the k-th WS row of dir.
	wsRow := func(o *obs, dir string, k int) *differentialRawChunk {
		for i := range o.Recorded.Rows {
			r := &o.Recorded.Rows[i]
			if _, ok := r.Metadata["ws_opcode"]; ok && r.Direction == dir {
				if k == 0 {
					return r
				}
				k--
			}
		}
		t.Fatalf("no %s WS row %d", dir, k)
		return nil
	}
	// reencode replaces the received frames of one direction with the
	// encoding of a script whose message msgFrame has one plaintext byte
	// changed: the compressed bytes stay valid, the plaintext differs.
	reencode := func(o *obs, toUpstream bool, msgFrame int) {
		script := o.UpstreamScript
		if toUpstream {
			script = o.ClientScript
		}
		script = append([]DifferentialWSFrame(nil), script...)
		script[msgFrame].Payload = flip(script[msgFrame].Payload, 3)
		if toUpstream {
			o.UpstreamReceived = diffWSTestParse(t, diffWSTestEncode(t, script, true, flate.BestSpeed, 0x11))
		} else {
			o.ClientReceived = diffWSTestParse(t, diffWSTestEncode(t, script, false, flate.BestSpeed, 0))
		}
	}
	tests := []struct {
		name   string
		mutate func(*obs)
		want   string
		substr string
	}{
		// (h) handshake
		{"upstream read another extension offer", func(o *obs) {
			o.UpstreamGotExtensions = []string{"permessage-deflate; client_max_window_bits"}
		}, "(h)", "upstream read Sec-WebSocket-Extensions"},
		{"client read no extension", func(o *obs) { o.ClientGotExtensions = nil }, "(h)", "client read Sec-WebSocket-Extensions"},
		{"client read the extension twice", func(o *obs) {
			o.ClientGotExtensions = []string{diffWSTestExt, diffWSTestExt}
		}, "(h)", "client read Sec-WebSocket-Extensions"},
		// (i) upstream received
		{"upstream: opcode changed", func(o *obs) { up(o, 0).Opcode = wslayer.OpcodeBinary }, "(i)", "frame 0 opcode"},
		{"upstream: FIN flipped", func(o *obs) { up(o, 3).Fin = true }, "(i)", "frame 3 FIN"},
		{"upstream: RSV1 set on an uncompressed frame", func(o *obs) { up(o, 0).RSV1 = true }, "(i)", "frame 0 RSV1"},
		{"upstream: RSV1 cleared on a compressed frame", func(o *obs) { up(o, 1).RSV1 = false }, "(i)", "frame 1 RSV1"},
		{"upstream: RSV2 set", func(o *obs) { up(o, 0).RSV2 = true }, "(i)", "RSV2/RSV3"},
		{"upstream: RSV3 set", func(o *obs) { up(o, 4).RSV3 = true }, "(i)", "RSV2/RSV3"},
		{"upstream: MASK clear", func(o *obs) { up(o, 2).Masked = false }, "(i)", "frame 2 MASK"},
		{"upstream: 1 plain payload byte changed", func(o *obs) { up(o, 0).Payload = flip(up(o, 0).Payload, 1) }, "(i)", "frame 0 unmasked payload"},
		{"upstream: 1 control payload byte changed", func(o *obs) { up(o, 4).Payload = flip(up(o, 4).Payload, 0) }, "(i)", "frame 4 unmasked payload"},
		{"upstream: 1 decompressed byte changed", func(o *obs) { reencode(o, true, 2) }, "(i)", "decompressed message 2"},
		{"upstream: compressed bytes corrupted", func(o *obs) { up(o, 1).Payload = flip(up(o, 1).Payload, len(up(o, 1).Payload)/2) }, "(i)", "decompressed message 1"},
		{"upstream: frame dropped", func(o *obs) {
			o.UpstreamReceived = append(o.UpstreamReceived[:4:4], o.UpstreamReceived[5:]...)
		}, "(i)", "frames, want"},
		{"upstream: extra frame", func(o *obs) {
			o.UpstreamReceived = append(o.UpstreamReceived, o.UpstreamReceived[0])
		}, "(i)", "frames, want"},
		{"upstream: frames reordered", func(o *obs) {
			o.UpstreamReceived[0], o.UpstreamReceived[8] = o.UpstreamReceived[8], o.UpstreamReceived[0]
		}, "(i)", "frame 0 opcode"},
		{"upstream: non-minimal length", func(o *obs) {
			f := up(o, 0)
			f.Raw = append([]byte{f.Raw[0], 0x80 | 126, 0, byte(len(f.Payload))}, f.Raw[2:]...)
		}, "(i)", "not minimally encoded"},
		{"upstream leg stalled", func(o *obs) { o.UpstreamErr = "step 2: i/o timeout" }, "(i)", "did not finish"},
		{"upstream accepted two connections", func(o *obs) { o.UpstreamConns = 2 }, "(i)", "2 connections"},
		// (ii) client received
		{"client: opcode changed", func(o *obs) { cl(o, 0).Opcode = wslayer.OpcodeBinary }, "(ii)", "frame 0 opcode"},
		{"client: FIN flipped", func(o *obs) { cl(o, 5).Fin = true }, "(ii)", "frame 5 FIN"},
		{"client: RSV1 cleared on a compressed frame", func(o *obs) { cl(o, 4).RSV1 = false }, "(ii)", "frame 4 RSV1"},
		{"client: RSV2 set", func(o *obs) { cl(o, 3).RSV2 = true }, "(ii)", "RSV2/RSV3"},
		{"client: MASK set", func(o *obs) { cl(o, 0).Masked = true }, "(ii)", "frame 0 MASK"},
		{"client: 1 plain payload byte changed", func(o *obs) { cl(o, 5).Payload = flip(cl(o, 5).Payload, 1) }, "(ii)", "frame 5 unmasked payload"},
		{"client: 1 decompressed byte changed", func(o *obs) { reencode(o, false, 4) }, "(ii)", "decompressed message"},
		{"client: frame dropped", func(o *obs) { o.ClientReceived = o.ClientReceived[:len(o.ClientReceived)-1] }, "(ii)", "frames, want"},
		{"client: extra frame", func(o *obs) { o.ClientReceived = append(o.ClientReceived, o.ClientReceived[3]) }, "(ii)", "frames, want"},
		{"client: frames reordered", func(o *obs) {
			o.ClientReceived[1], o.ClientReceived[2] = o.ClientReceived[2], o.ClientReceived[1]
		}, "(ii)", "decompressed message"},
		{"client leg stalled", func(o *obs) { o.ClientErr = "step 0: EOF" }, "(ii)", "did not finish"},
		// (iii) recording
		{"recorded ws_opcode changed", func(o *obs) { wsRow(o, "send", 0).Metadata["ws_opcode"] = "2" }, "(iii)", "ws_opcode"},
		{"recorded ws_fin changed", func(o *obs) { wsRow(o, "send", 3).Metadata["ws_fin"] = "true" }, "(iii)", "ws_fin"},
		{"recorded ws_compressed changed", func(o *obs) { wsRow(o, "receive", 1).Metadata["ws_compressed"] = "false" }, "(iii)", "ws_compressed"},
		{"recorded body 1 byte changed", func(o *obs) {
			r := wsRow(o, "send", 1)
			r.Body = flip(r.Body, 7)
		}, "(iii)", "body"},
		{"recorded raw_bytes 1 byte changed", func(o *obs) {
			r := wsRow(o, "receive", 0)
			r.Raw = flip(r.Raw, len(r.Raw)-1)
		}, "(iii)", "raw_bytes"},
		{"recorded raw_bytes missing", func(o *obs) {
			r := wsRow(o, "send", 2)
			r.Raw, r.HasRaw = nil, false
		}, "(iii)", "no exported raw_bytes"},
		{"recorded close code changed", func(o *obs) { wsRow(o, "send", 9).Metadata["ws_close_code"] = "1001" }, "(iii)", "ws_close_code"},
		{"recorded close reason changed", func(o *obs) { wsRow(o, "receive", 7).Metadata["ws_close_reason"] = "by" }, "(iii)", "ws_close_reason"},
		{"recorded WS row dropped", func(o *obs) {
			r := wsRow(o, "receive", 2)
			delete(r.Metadata, "ws_opcode")
		}, "(iii)", "receive WS rows, want"},
		{"recorded WS rows share a sequence", func(o *obs) { wsRow(o, "send", 1).Sequence = wsRow(o, "send", 0).Sequence }, "(iii)", "share sequence"},
		{"stream protocol not ws", func(o *obs) { o.Recorded.Protocol = "http" }, "(iii)", "protocol"},
		{"stream state not complete", func(o *obs) { o.Recorded.State = "error" }, "(iii)", "state"},
		{"extra stream", func(o *obs) { o.Recorded.NewFlows = 2 }, "(iii)", "2 streams"},
		{"original_request present", func(o *obs) { o.Recorded.HasOriginalRequest = true }, "(iii)", "original_request"},
		{"variant row", func(o *obs) {
			r := *wsRow(o, "send", 0)
			r.Variant, r.Sequence = "original", 99
			o.Recorded.Rows = append(o.Recorded.Rows, r)
		}, "(iii)", "variant"},
		{"overlay row", func(o *obs) {
			o.Recorded.Rows = append(o.Recorded.Rows, differentialRawChunk{Sequence: 98, Direction: "send", WireLevel: "h1-chunk"})
		}, "(iii)", "h1-chunk"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := diffWSGoodObservation(t)
			tt.mutate(&o)
			ms := compareDifferentialWS(o)
			if len(ms) == 0 {
				t.Fatalf("no mismatch reported")
			}
			found := false
			for _, m := range ms {
				if m.Invariant != tt.want {
					t.Errorf("mismatch under %s, want only %s: %s", m.Invariant, tt.want, m.Detail)
				}
				if strings.Contains(m.Detail, tt.substr) {
					found = true
				}
			}
			if !found {
				t.Errorf("no mismatch detail contains %q: %+v", tt.substr, ms)
			}
		})
	}
}
