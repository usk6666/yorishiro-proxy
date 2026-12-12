package mcptest

import (
	"bytes"
	"fmt"
	"slices"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// differentialWSObservation is the input of compareDifferentialWS.
type differentialWSObservation struct {
	// Extensions is the spec's negotiated Sec-WebSocket-Extensions.
	Extensions string

	// ClientScript / UpstreamScript are each peer's frames over all steps.
	ClientScript   []DifferentialWSFrame
	UpstreamScript []DifferentialWSFrame
	// ClientWrote / UpstreamWrote are the wire bytes of each frame the
	// peer wrote (its own mask key and compressed bytes included).
	ClientWrote   [][]byte
	UpstreamWrote [][]byte

	// UpstreamReceived / ClientReceived are the frames each peer read.
	UpstreamReceived []differentialWSWireFrame
	ClientReceived   []differentialWSWireFrame
	// UpstreamErr / ClientErr describe a leg that did not finish.
	UpstreamErr string
	ClientErr   string
	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int

	// UpstreamGotExtensions / ClientGotExtensions are every
	// Sec-WebSocket-Extensions value in the upgrade request the upstream
	// read and in the 101 the client read.
	UpstreamGotExtensions []string
	ClientGotExtensions   []string

	Recorded differentialWSRecording
}

// differentialWSRecording is what the proxy recorded for the exchange.
type differentialWSRecording struct {
	Protocol            string
	State               string
	HasOriginalRequest  bool
	HasOriginalResponse bool
	NewFlows            int
	// Rows are every query(messages, wire_level=all) row of the stream,
	// the HTTP upgrade rows included, with Raw from the export.
	Rows []differentialRawChunk
}

// compareDifferentialWS returns every violated invariant of a WebSocket
// exchange: (h) handshake, (i) upstream-received, (ii) client-received,
// (iii) recording. The allowed differences are exactly the mask key
// (so masked bytes) and the compressed bytes of a compressed message;
// both legs compare unmasked payloads and decompressed messages. It is
// pure so the unit tests can prove each check fires.
func compareDifferentialWS(obs differentialWSObservation) []DifferentialMismatch {
	out := compareDifferentialWSLegs(obs)
	return append(out, compareDifferentialWSRecording(obs)...)
}

// compareDifferentialWSLegs checks (h), (i) and (ii).
func compareDifferentialWSLegs(obs differentialWSObservation) []DifferentialMismatch {
	var out []DifferentialMismatch
	add := func(inv, format string, args ...any) {
		out = append(out, DifferentialMismatch{Invariant: inv, Detail: fmt.Sprintf(format, args...)})
	}
	var want []string
	if obs.Extensions != "" {
		want = []string{obs.Extensions}
	}
	if !slices.Equal(obs.UpstreamGotExtensions, want) {
		add("(h)", "upstream read Sec-WebSocket-Extensions %q, client offered %q", obs.UpstreamGotExtensions, want)
	}
	if !slices.Equal(obs.ClientGotExtensions, want) {
		add("(h)", "client read Sec-WebSocket-Extensions %q, upstream answered %q", obs.ClientGotExtensions, want)
	}
	_, clientTakeover, serverTakeover, err := differentialWSDeflate(obs.Extensions)
	if err != nil {
		add("(h)", "%v", err)
	}
	if obs.UpstreamErr != "" {
		add("(i)", "upstream leg did not finish its script: %s", obs.UpstreamErr)
	}
	if obs.UpstreamConns != 1 {
		add("(i)", "upstream accepted %d connections, want 1", obs.UpstreamConns)
	}
	for _, d := range compareDifferentialWSLeg(obs.ClientScript, obs.UpstreamReceived, true, clientTakeover) {
		add("(i)", "upstream received: %s", d)
	}
	if obs.ClientErr != "" {
		add("(ii)", "client leg did not finish its script: %s", obs.ClientErr)
	}
	for _, d := range compareDifferentialWSLeg(obs.UpstreamScript, obs.ClientReceived, false, serverTakeover) {
		add("(ii)", "client received: %s", d)
	}
	return out
}

// compareDifferentialWSLeg compares the frames one peer read with the
// frames the other peer's script sent, frame by frame (opcode, FIN,
// RSV1-3, MASK, minimal length, unmasked payload outside compressed
// messages) and message by message (plaintext, compressed messages
// inflated with the receiver's own inflater).
func compareDifferentialWSLeg(script []DifferentialWSFrame, got []differentialWSWireFrame, wantMasked, takeover bool) []string {
	var out []string
	if len(got) != len(script) {
		out = append(out, fmt.Sprintf("%d frames, want %d", len(got), len(script)))
	}
	inCompressed := differentialWSCompressedFrames(script)
	for i := 0; i < len(got) && i < len(script); i++ {
		out = append(out, compareDifferentialWSFrame(i, script[i], got[i], wantMasked, inCompressed[i])...)
	}
	return append(out, compareDifferentialWSMessages(script, got, takeover)...)
}

// compareDifferentialWSFrame compares received frame i with the frame
// sent; the payload only outside a compressed message.
func compareDifferentialWSFrame(i int, w DifferentialWSFrame, g differentialWSWireFrame, wantMasked, inCompressed bool) []string {
	var out []string
	add := func(bad bool, format string, args ...any) {
		if bad {
			out = append(out, fmt.Sprintf("frame %d ", i)+fmt.Sprintf(format, args...))
		}
	}
	add(g.Opcode != w.Opcode, "opcode = %s, want %s", wslayer.OpcodeString(g.Opcode), wslayer.OpcodeString(w.Opcode))
	add(g.Fin != w.Fin, "FIN = %v, want %v", g.Fin, w.Fin)
	add(g.RSV1 != w.Compressed, "RSV1 = %v, want %v", g.RSV1, w.Compressed)
	add(g.RSV2 || g.RSV3, "RSV2/RSV3 = %v/%v, want false/false", g.RSV2, g.RSV3)
	add(g.Masked != wantMasked, "MASK = %v, want %v (RFC 6455 §5.1)", g.Masked, wantMasked)
	l, minimal := differentialWSMinimalLength(g.Raw, len(g.Payload))
	add(!minimal, "payload length %d not minimally encoded (7-bit length %d)", len(g.Payload), l)
	add(!inCompressed && !bytes.Equal(g.Payload, w.Payload), "unmasked payload (got) vs sent (want): %s", diffBytes(g.Payload, w.Payload))
	return out
}

// compareDifferentialWSMessages compares the data messages the peer
// read - reassembled by their own bits, compressed ones inflated with
// the receiver's own inflater - with the script's plaintext messages.
func compareDifferentialWSMessages(script []DifferentialWSFrame, got []differentialWSWireFrame, takeover bool) []string {
	wantMsgs := differentialWSScriptMessages(script)
	gotMsgs, out := differentialWSReceivedMessages(got, &differentialWSInflater{takeover: takeover})
	if len(gotMsgs) != len(wantMsgs) {
		out = append(out, fmt.Sprintf("%d data messages, want %d", len(gotMsgs), len(wantMsgs)))
	}
	for k := 0; k < len(gotMsgs) && k < len(wantMsgs); k++ {
		what := "message"
		if wantMsgs[k].compressed {
			what = "decompressed message"
		}
		if !bytes.Equal(gotMsgs[k].plain, wantMsgs[k].plain) {
			out = append(out, fmt.Sprintf("%s %d (got) vs sent plaintext (want): %s", what, k, diffBytes(gotMsgs[k].plain, wantMsgs[k].plain)))
		}
	}
	return out
}

// differentialWSCompressedFrames reports, per script frame, whether it
// belongs to a compressed data message.
func differentialWSCompressedFrames(script []DifferentialWSFrame) []bool {
	out := make([]bool, len(script))
	on := false
	for i, f := range script {
		if isDifferentialWSControl(f.Opcode) {
			continue
		}
		if f.Opcode != wslayer.OpcodeContinuation {
			on = f.Compressed
		}
		out[i] = on
	}
	return out
}

type differentialWSMessage struct {
	plain      []byte
	compressed bool
}

// differentialWSScriptMessages is the script's data messages in order.
func differentialWSScriptMessages(script []DifferentialWSFrame) []differentialWSMessage {
	var out []differentialWSMessage
	var cur *differentialWSMessage
	for _, f := range script {
		if isDifferentialWSControl(f.Opcode) {
			continue
		}
		if cur == nil {
			cur = &differentialWSMessage{plain: []byte{}, compressed: f.Compressed}
		}
		cur.plain = append(cur.plain, f.Payload...)
		if f.Fin {
			out = append(out, *cur)
			cur = nil
		}
	}
	return out
}

// differentialWSReceivedMessages reassembles the data messages a peer
// read by their own FIN / opcode / RSV1 bits, inflating each compressed
// one, and describes every structural problem it met.
func differentialWSReceivedMessages(frames []differentialWSWireFrame, in *differentialWSInflater) ([]differentialWSMessage, []string) {
	var out []differentialWSMessage
	var problems []string
	var cur *differentialWSMessage
	for i, f := range frames {
		if isDifferentialWSControl(f.Opcode) {
			continue
		}
		switch {
		case f.Opcode == wslayer.OpcodeContinuation && cur == nil:
			problems = append(problems, fmt.Sprintf("frame %d: continuation outside a message", i))
			continue
		case f.Opcode != wslayer.OpcodeContinuation && cur != nil:
			problems = append(problems, fmt.Sprintf("frame %d: new message inside a fragmented one", i))
			out = append(out, *cur)
			cur = nil
		}
		if cur == nil {
			cur = &differentialWSMessage{plain: []byte{}, compressed: f.RSV1}
		}
		cur.plain = append(cur.plain, f.Payload...)
		if !f.Fin {
			continue
		}
		if cur.compressed {
			p, err := in.inflate(cur.plain)
			if err != nil {
				problems = append(problems, fmt.Sprintf("frame %d: compressed message: %v", i, err))
			}
			cur.plain = p
		}
		out = append(out, *cur)
		cur = nil
	}
	if cur != nil {
		problems = append(problems, "the frames end inside a fragmented message")
	}
	return out, problems
}

// differentialWSMinimalLength reports the 7-bit length field of a raw
// frame and whether it is the minimal encoding for n payload bytes.
func differentialWSMinimalLength(raw []byte, n int) (byte, bool) {
	if len(raw) < 2 {
		return 0, false
	}
	l := raw[1] & 0x7f
	switch {
	case n <= 125:
		return l, int(l) == n
	case n <= 0xffff:
		return l, l == 126
	default:
		return l, l == 127
	}
}
