package mcptest

import (
	"encoding/binary"
	"fmt"
	"strings"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// DifferentialWSFrame is one scripted WebSocket frame.
type DifferentialWSFrame struct {
	Opcode byte
	Fin    bool
	// Compressed marks a permessage-deflate message. It is set on the
	// first frame of a data message only and applies to the whole
	// message: the sender compresses the message and sets RSV1 on that
	// first frame alone (RFC 7692 §6.1).
	Compressed bool
	// Payload is the frame's plaintext (for a compressed message, the
	// plaintext of this fragment; the sender compresses it).
	Payload []byte
}

// DifferentialWSStep is one lockstep round: the client writes
// ClientSends, the upstream reads that many frames and writes
// UpstreamSends, and the client reads that many frames.
type DifferentialWSStep struct {
	ClientSends   []DifferentialWSFrame
	UpstreamSends []DifferentialWSFrame
}

// DifferentialWSSpec describes one WebSocket exchange for
// AssertDifferentialWS.
type DifferentialWSSpec struct {
	Steps []DifferentialWSStep
	// Extensions is the Sec-WebSocket-Extensions value the client offers
	// and the upstream echoes verbatim in its 101; empty negotiates no
	// extension. Only permessage-deflate with optional
	// client_no_context_takeover / server_no_context_takeover is
	// supported.
	Extensions string
}

// WSText is one single-frame text message.
func WSText(s string) []DifferentialWSFrame {
	return []DifferentialWSFrame{{Opcode: wslayer.OpcodeText, Fin: true, Payload: []byte(s)}}
}

// WSBinary is one single-frame binary message.
func WSBinary(b []byte) []DifferentialWSFrame {
	return []DifferentialWSFrame{{Opcode: wslayer.OpcodeBinary, Fin: true, Payload: b}}
}

// WSFragments is one message of opcode split into one frame per part:
// the first frame carries opcode, the rest are continuations, the last
// has FIN set.
func WSFragments(opcode byte, parts ...[]byte) []DifferentialWSFrame {
	out := make([]DifferentialWSFrame, len(parts))
	for i, p := range parts {
		out[i] = DifferentialWSFrame{Opcode: wslayer.OpcodeContinuation, Fin: i == len(parts)-1, Payload: p}
	}
	if len(out) > 0 {
		out[0].Opcode = opcode
	}
	return out
}

// WSPing is one Ping frame.
func WSPing(p []byte) []DifferentialWSFrame {
	return []DifferentialWSFrame{{Opcode: wslayer.OpcodePing, Fin: true, Payload: p}}
}

// WSPong is one Pong frame.
func WSPong(p []byte) []DifferentialWSFrame {
	return []DifferentialWSFrame{{Opcode: wslayer.OpcodePong, Fin: true, Payload: p}}
}

// WSClose is one Close frame carrying code and reason; code 0 with an
// empty reason is a Close without a payload.
func WSClose(code uint16, reason string) []DifferentialWSFrame {
	var p []byte
	if code != 0 || reason != "" {
		p = binary.BigEndian.AppendUint16(nil, code)
		p = append(p, reason...)
	}
	return []DifferentialWSFrame{{Opcode: wslayer.OpcodeClose, Fin: true, Payload: p}}
}

// WSCompressed returns a copy of the message frames marked compressed.
func WSCompressed(frames []DifferentialWSFrame) []DifferentialWSFrame {
	out := append([]DifferentialWSFrame(nil), frames...)
	if len(out) > 0 {
		out[0].Compressed = true
	}
	return out
}

// WSFrames concatenates frame groups, e.g. to put a Ping between the
// fragments of a message.
func WSFrames(groups ...[]DifferentialWSFrame) []DifferentialWSFrame {
	var out []DifferentialWSFrame
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// differentialWSDeflate parses Extensions: whether permessage-deflate is
// negotiated and whether each direction keeps its compression context
// (client→server is governed by client_no_context_takeover,
// server→client by server_no_context_takeover).
func differentialWSDeflate(ext string) (deflate, clientTakeover, serverTakeover bool, err error) {
	if strings.TrimSpace(ext) == "" {
		return false, false, false, nil
	}
	if strings.Contains(ext, ",") {
		return false, false, false, fmt.Errorf("extensions %q: more than one offer", ext)
	}
	params := strings.Split(ext, ";")
	if strings.TrimSpace(params[0]) != "permessage-deflate" {
		return false, false, false, fmt.Errorf("extensions %q: only permessage-deflate is supported", ext)
	}
	clientTakeover, serverTakeover = true, true
	for _, p := range params[1:] {
		switch strings.TrimSpace(p) {
		case "client_no_context_takeover":
			clientTakeover = false
		case "server_no_context_takeover":
			serverTakeover = false
		default:
			return false, false, false, fmt.Errorf("extensions %q: unsupported parameter %q", ext, strings.TrimSpace(p))
		}
	}
	return true, clientTakeover, serverTakeover, nil
}

// validateDifferentialWSSpec rejects scripts the peers cannot play or
// the oracle cannot judge: empty steps, malformed fragmentation, control
// frames that RFC 6455 §5.5 forbids, and compression without
// permessage-deflate.
func validateDifferentialWSSpec(spec DifferentialWSSpec) error {
	deflate, _, _, err := differentialWSDeflate(spec.Extensions)
	if err != nil {
		return err
	}
	if len(spec.Steps) == 0 {
		return fmt.Errorf("no steps")
	}
	var client, upstream []DifferentialWSFrame
	for i, s := range spec.Steps {
		if len(s.ClientSends) == 0 && len(s.UpstreamSends) == 0 {
			return fmt.Errorf("step %d sends nothing on either side", i)
		}
		client = append(client, s.ClientSends...)
		upstream = append(upstream, s.UpstreamSends...)
	}
	if err := validateDifferentialWSFrames("client", client, deflate); err != nil {
		return err
	}
	return validateDifferentialWSFrames("upstream", upstream, deflate)
}

// validateDifferentialWSFrames checks one peer's frames over all steps.
func validateDifferentialWSFrames(name string, frames []DifferentialWSFrame, deflate bool) error {
	open := false
	for i, f := range frames {
		if isDifferentialWSControl(f.Opcode) {
			if !f.Fin || len(f.Payload) > 125 || f.Compressed {
				return fmt.Errorf("%s frame %d: control frame must be FIN, <= 125 bytes, uncompressed", name, i)
			}
			continue
		}
		if err := validateDifferentialWSDataFrame(f, open, deflate); err != nil {
			return fmt.Errorf("%s frame %d: %w", name, i, err)
		}
		open = !f.Fin
	}
	if open {
		return fmt.Errorf("%s script ends inside a fragmented message", name)
	}
	return nil
}

// validateDifferentialWSDataFrame checks one data frame, given whether a
// fragmented message is open before it.
func validateDifferentialWSDataFrame(f DifferentialWSFrame, open, deflate bool) error {
	cont := f.Opcode == wslayer.OpcodeContinuation
	switch {
	case cont && !open:
		return fmt.Errorf("continuation outside a message")
	case !cont && open:
		return fmt.Errorf("new message inside a fragmented one")
	case !cont && f.Opcode != wslayer.OpcodeText && f.Opcode != wslayer.OpcodeBinary:
		return fmt.Errorf("reserved opcode %#x", f.Opcode)
	case f.Compressed && (cont || !deflate):
		return fmt.Errorf("compressed needs a message's first frame and permessage-deflate")
	}
	return nil
}
