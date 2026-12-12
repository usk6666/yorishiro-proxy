package ws

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// USK-1272: a permessage-deflate message split over several frames (RSV1
// on the first frame only, RFC 7692 §6.1) relayed through the Message
// path. The non-final fragments carry their compressed bytes as Payload
// and must be written as-is (no second compression, RSV1 only on the
// first frame); the FIN fragment carries the whole inflated message and
// is forwarded as the received frame, or refused when it cannot be.

// fragDir is one relay direction: rd reads frames written by wireRole on
// the wire, wr writes them on toward the peer (peerRole reads them).
type fragDir struct {
	name     string
	rdRole   Role
	wireRole Role // who wrote the frames rd reads
	wrRole   Role
	peerRole Role
	opt      func(deflateParams) Option
}

var fragDirs = []fragDir{
	{name: "server-to-client", rdRole: RoleClient, wireRole: RoleServer, wrRole: RoleServer, peerRole: RoleClient, opt: WithServerDeflate},
	{name: "client-to-server", rdRole: RoleServer, wireRole: RoleClient, wrRole: RoleClient, peerRole: RoleServer, opt: WithClientDeflate},
}

// newFragRelay builds the receiving and sending Layer of one relay
// direction. inflateCap <= 0 keeps the Layer's default cap.
func newFragRelay(t *testing.T, d fragDir, wire []byte, p deflateParams, inflateCap int64) (rd, wr layer.Channel, out *bytes.Buffer) {
	t.Helper()
	opts := []Option{WithDeflateEnabled(true), d.opt(p)}
	if inflateCap > 0 {
		opts = append(opts, withInflateCap(inflateCap))
	}
	rdRWC := newFakeRWC(wire)
	rdL := New(rdRWC, rdRWC, rdRWC, "s-frag", d.rdRole, opts...)
	t.Cleanup(func() { _ = rdL.Close() })
	wrRWC := newFakeRWC(nil)
	wrL := New(wrRWC, wrRWC, wrRWC, "s-frag", d.wrRole, opts...)
	t.Cleanup(func() { _ = wrL.Close() })
	return <-rdL.Channels(), <-wrL.Channels(), wrRWC.writer
}

// peerMessages reads wire with an independent Layer in peerRole (the
// relay's peer, one long-lived inflater per direction) and returns the
// payload of every data message's FIN envelope.
func peerMessages(t *testing.T, d fragDir, wire []byte, p deflateParams) [][]byte {
	t.Helper()
	peer := newFakeRWC(append([]byte(nil), wire...))
	pl := New(peer, peer, peer, "s-peer", d.peerRole, WithDeflateEnabled(true), d.opt(p))
	defer pl.Close()
	pch := <-pl.Channels()
	var out [][]byte
	for {
		env, err := pch.Next(context.Background())
		if err != nil {
			var se *layer.StreamError
			if errors.As(err, &se) {
				t.Fatalf("peer: Next: %v", err)
			}
			return out
		}
		m := env.Message.(*envelope.WSMessage)
		if m.Fin && m.Opcode != envelope.WSPing && m.Opcode != envelope.WSPong && m.Opcode != envelope.WSClose {
			out = append(out, m.Payload)
		}
	}
}

// frameRSV1s returns the RSV1 bit of every frame in wire.
func frameRSV1s(t *testing.T, wire []byte) []bool {
	t.Helper()
	r := bytes.NewReader(wire)
	var out []bool
	for r.Len() > 0 {
		f, err := ReadFrame(r)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		out = append(out, f.RSV1)
	}
	return out
}

func wantMessages(t *testing.T, got, want [][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("peer decoded %d messages, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("peer message %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func wantAborted(t *testing.T, err error) {
	t.Helper()
	var se *layer.StreamError
	if !errors.As(err, &se) || se.Code != layer.ErrorAborted {
		t.Fatalf("Send err = %v, want *layer.StreamError{ErrorAborted}", err)
	}
}

// Fixture messages: fragM is split over three frames; fragAfter
// back-references fragM under context takeover.
var (
	fragBefore = []byte("before the fragmented message: the quick brown fox jumps over the lazy dog")
	fragM      = bytes.Repeat([]byte("fragmented message body, the quick brown fox. "), 12)
	fragAfter  = []byte("after: fragmented message body, the quick brown fox. and the lazy dog")
)

// compressFrag returns the compressed form of each message as the peer's
// compressor writes it (shared writer under context takeover).
func compressFrag(t *testing.T, takeover bool, msgs ...[]byte) [][]byte {
	t.Helper()
	return compressMessages(t, takeover, msgs...)
}

// split3 cuts b into three non-empty parts.
func split3(b []byte) [][]byte {
	a, c := len(b)/3, 2*len(b)/3
	return [][]byte{b[:a], b[a:c], b[c:]}
}

// fragmentedFrames returns the wire frames of a compressed message whose
// compressed bytes are parts: RSV1 on the first frame only. ping, when
// non-nil, is inserted after the first frame.
func fragmentedFrames(role Role, op byte, parts [][]byte, ping []byte) [][]byte {
	var out [][]byte
	for i, p := range parts {
		var b0 byte
		if i == 0 {
			b0 = 0x40 | op
		} else {
			b0 = OpcodeContinuation
		}
		if i == len(parts)-1 {
			b0 |= 0x80
		}
		out = append(out, wireFrame(role, b0, p))
		if i == 0 && ping != nil {
			out = append(out, wireFrame(role, 0x80|OpcodePing, ping))
		}
	}
	return out
}

func joinFrames(frames ...[][]byte) []byte {
	var out []byte
	for _, fs := range frames {
		for _, f := range fs {
			out = append(out, f...)
		}
	}
	return out
}

// relayAll moves every envelope rd yields to wr.Send until rd is drained.
func relayAll(t *testing.T, rd, wr layer.Channel, n int) []*envelope.Envelope {
	t.Helper()
	var envs []*envelope.Envelope
	for i := 0; i < n; i++ {
		env, _ := mustNextWS(t, rd)
		if err := wr.Send(context.Background(), env); err != nil {
			t.Fatalf("Send envelope %d: %v", i, err)
		}
		envs = append(envs, env)
	}
	return envs
}

// TestFragmentedDeflate_RelayDecodesAtPeer: a fragmented compressed
// message (with a Ping between its fragments) relayed between two Layers
// reaches the peer's inflater intact, RSV1 is set on its first frame
// only, and the single-frame compressed message after it still decodes.
func TestFragmentedDeflate_RelayDecodesAtPeer(t *testing.T) {
	for _, d := range fragDirs {
		for _, takeover := range []bool{true, false} {
			t.Run(d.name+"/contextTakeover="+strconv.FormatBool(takeover), func(t *testing.T) {
				p := oversizeParams(takeover)
				comp := compressFrag(t, takeover, fragBefore, fragM, fragAfter)
				wire := joinFrames(
					[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[0])},
					fragmentedFrames(d.wireRole, OpcodeText, split3(comp[1]), []byte("mid")),
					[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[2])},
				)
				rd, wr, out := newFragRelay(t, d, wire, p, 0)

				envs := relayAll(t, rd, wr, 6)
				// The recording view is unchanged: the FIN envelope carries
				// the whole inflated message.
				if fin := envs[4].Message.(*envelope.WSMessage); !bytes.Equal(fin.Payload, fragM) {
					t.Errorf("FIN envelope Payload = %q, want the inflated message", fin.Payload)
				}

				wantRSV1 := []bool{true, true, false, false, false, true}
				if got := frameRSV1s(t, out.Bytes()); !equalBools(got, wantRSV1) {
					t.Errorf("written RSV1 bits = %v, want %v", got, wantRSV1)
				}
				wantMessages(t, peerMessages(t, d, out.Bytes(), p), [][]byte{fragBefore, fragM, fragAfter})
			})
		}
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestFragmentedDeflate_ModifiedFinRefused: the FIN fragment cannot be
// re-compressed (the peer's inflater already consumed the earlier
// fragments), so a FIN whose message was modified — or whose Layer
// snapshot was dropped by Envelope.Clone — is refused and nothing of it
// is written.
func TestFragmentedDeflate_ModifiedFinRefused(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(env *envelope.Envelope) *envelope.Envelope
	}{
		{"payload", func(env *envelope.Envelope) *envelope.Envelope {
			m := env.Message.(*envelope.WSMessage)
			m.Payload = []byte("rewritten by a transform")
			return env
		}},
		{"payload in place", func(env *envelope.Envelope) *envelope.Envelope {
			env.Message.(*envelope.WSMessage).Payload[0] ^= 0xFF
			return env
		}},
		{"compressed cleared", func(env *envelope.Envelope) *envelope.Envelope {
			env.Message.(*envelope.WSMessage).Compressed = false
			return env
		}},
		{"cloned", func(env *envelope.Envelope) *envelope.Envelope { return env.Clone() }},
	}
	for _, d := range fragDirs {
		for _, tc := range cases {
			t.Run(d.name+"/"+tc.name, func(t *testing.T) {
				p := oversizeParams(true)
				comp := compressFrag(t, true, fragM)
				wire := joinFrames(fragmentedFrames(d.wireRole, OpcodeText, split3(comp[0]), nil))
				rd, wr, out := newFragRelay(t, d, wire, p, 0)

				relayAll(t, rd, wr, 2)
				written := out.Len()
				env, _ := mustNextWS(t, rd)
				wantAborted(t, wr.Send(context.Background(), tc.mutate(env)))
				if out.Len() != written {
					t.Errorf("refused Send wrote %d bytes, want 0", out.Len()-written)
				}
				select {
				case <-wr.Closed():
				default:
					t.Error("Channel not terminated after a refused Send")
				}
			})
		}
	}
}

// TestFragmentedDeflate_WindowDivergenceRefused: under context takeover
// the FIN frame's back-references only resolve on the peer while both
// legs share the LZ77 window. A modified earlier message makes them
// diverge, so the fragmented message's FIN is refused.
func TestFragmentedDeflate_WindowDivergenceRefused(t *testing.T) {
	d := fragDirs[0]
	p := oversizeParams(true)
	comp := compressFrag(t, true, fragBefore, fragM)
	wire := joinFrames(
		[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[0])},
		fragmentedFrames(d.wireRole, OpcodeText, split3(comp[1]), nil),
	)
	rd, wr, out := newFragRelay(t, d, wire, p, 0)

	env1, m1 := mustNextWS(t, rd)
	m1.Payload = []byte("rewritten by a transform")
	if err := wr.Send(context.Background(), env1); err != nil {
		t.Fatalf("Send modified message: %v", err)
	}
	relayAll(t, rd, wr, 2)
	written := out.Len()
	env, _ := mustNextWS(t, rd)
	wantAborted(t, wr.Send(context.Background(), env))
	if out.Len() != written {
		t.Errorf("refused Send wrote %d bytes, want 0", out.Len()-written)
	}
}

// TestFragmentedDeflate_OverCapUnmodifiedReachesPeer: a fragmented
// message that decompresses past the cap is relayed intact (its FIN as
// the received frame) and the message after it still decodes.
func TestFragmentedDeflate_OverCapUnmodifiedReachesPeer(t *testing.T) {
	for _, takeover := range []bool{true, false} {
		t.Run("contextTakeover="+strconv.FormatBool(takeover), func(t *testing.T) {
			d := fragDirs[0]
			p := oversizeParams(takeover)
			big, next := oversizeMessages()
			comp := compressFrag(t, takeover, big, next)
			wire := joinFrames(
				fragmentedFrames(d.wireRole, OpcodeText, split3(comp[0]), nil),
				[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[1])},
			)
			rd, wr, out := newFragRelay(t, d, wire, p, oversizeTestCap)

			envs := relayAll(t, rd, wr, 4)
			if wsAnomalyOf(envs[2].Message.(*envelope.WSMessage), envelope.AnomalyWSDecompressedTooLarge) == nil {
				t.Fatalf("FIN envelope has no %s anomaly", envelope.AnomalyWSDecompressedTooLarge)
			}
			wantMessages(t, peerMessages(t, d, out.Bytes(), p), [][]byte{big, next})
		})
	}
}

// TestFragmentedDeflate_RawWinsMixedWithMessagePath (USK-1238 D1): a
// fragmented compressed message whose fragments are written partly by a
// plugin's msg["raw"] (raw wins) and partly by the Message path keeps
// one send-side accumulator, so the message and the one after it decode
// at the peer.
func TestFragmentedDeflate_RawWinsMixedWithMessagePath(t *testing.T) {
	cases := []struct {
		name   string
		rawIdx int // index (among the fragmented message's frames) written raw-wins
	}{
		{"raw-wins first fragment", 0},
		{"raw-wins middle fragment", 1},
		// The FIN written raw-wins after Message-path fragments:
		// resyncSendDeflate inflates the accumulator the Message path built.
		{"raw-wins final fragment", 2},
	}
	for _, d := range fragDirs {
		for _, tc := range cases {
			t.Run(d.name+"/"+tc.name, func(t *testing.T) {
				p := oversizeParams(true)
				comp := compressFrag(t, true, fragBefore, fragM, fragAfter)
				frags := fragmentedFrames(d.wrRole, OpcodeText, split3(comp[1]), nil)
				wire := joinFrames(
					[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[0])},
					fragmentedFrames(d.wireRole, OpcodeText, split3(comp[1]), nil),
					[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[2])},
				)
				rd, wr, out := newFragRelay(t, d, wire, p, 0)

				for i := 0; i < 5; i++ {
					env, _ := mustNextWS(t, rd)
					if i-1 == tc.rawIdx {
						// The plugin forwards the fragment as this leg
						// writes it (mask shape of wrRole).
						env.Raw = frags[tc.rawIdx]
						env.RawAuthoritative = true
					}
					if err := wr.Send(context.Background(), env); err != nil {
						t.Fatalf("Send envelope %d: %v", i, err)
					}
				}
				wantMessages(t, peerMessages(t, d, out.Bytes(), p), [][]byte{fragBefore, fragM, fragAfter})
			})
		}
	}
}

// TestFragmentedDeflate_EditedMiddleFragmentForwarded: a non-final
// fragment's Payload is the compressed bytes, so an edit to it is written
// as edited. The unchanged FIN is still forwarded as the received frame
// (its window-before still matches: the send window does not advance
// within a message), and when the accumulated fragments then fail to
// inflate the send-side fragment state is reset and the window is left
// where it was before the message (doc.go, trackSentCompressedFrame).
func TestFragmentedDeflate_EditedMiddleFragmentForwarded(t *testing.T) {
	for _, d := range fragDirs {
		t.Run(d.name, func(t *testing.T) {
			p := oversizeParams(true)
			comp := compressFrag(t, true, fragBefore, fragM)
			wire := joinFrames(
				[][]byte{wireFrame(d.wireRole, 0xC0|OpcodeText, comp[0])},
				fragmentedFrames(d.wireRole, OpcodeText, split3(comp[1]), nil),
			)
			rd, wr, out := newFragRelay(t, d, wire, p, 0)
			wc := wr.(*wsChannel)
			wireDir := wc.sendDirection()
			ds := wc.deflateForDirection(wireDir)

			relayAll(t, rd, wr, 2) // fragBefore + the first fragment
			windowBefore := ds.window()

			// Not a valid continuation of the deflate stream: decoded from
			// the middle of the first fragment's block, these bytes reach a
			// corrupt code (checked by the window assertion below).
			edited := make([]byte, 512)
			for i := range edited {
				edited[i] = byte(i*167 + 13)
			}
			written := out.Len()
			env, m := mustNextWS(t, rd)
			m.Payload = edited
			if err := wr.Send(context.Background(), env); err != nil {
				t.Fatalf("Send edited middle fragment: %v", err)
			}
			mid, err := ReadFrame(bytes.NewReader(out.Bytes()[written:]))
			if err != nil {
				t.Fatalf("ReadFrame written middle fragment: %v", err)
			}
			if mid.Opcode != OpcodeContinuation || mid.Fin || mid.RSV1 || !bytes.Equal(mid.Payload, edited) {
				t.Errorf("written middle fragment = {op=%d fin=%v rsv1=%v payload=% x}, want an RSV1-clear continuation carrying the edit",
					mid.Opcode, mid.Fin, mid.RSV1, mid.Payload)
			}

			written = out.Len()
			fin, _ := mustNextWS(t, rd)
			if err := wr.Send(context.Background(), fin); err != nil {
				t.Fatalf("Send unchanged FIN: %v", err)
			}
			if !bytes.Equal(out.Bytes()[written:], fin.Raw) {
				t.Errorf("FIN written as % x, want the received frame % x", out.Bytes()[written:], fin.Raw)
			}
			select {
			case <-wr.Closed():
				t.Fatal("Channel terminated after forwarding the FIN")
			default:
			}

			bufPtr, onPtr := wc.fragStateForDirection(wireDir)
			if len(*bufPtr) != 0 || *onPtr {
				t.Errorf("send fragment state not reset: %d bytes buffered, on=%v", len(*bufPtr), *onPtr)
			}
			if got := ds.window(); !bytes.Equal(got, windowBefore) {
				t.Errorf("send window moved over a message that does not inflate (%d bytes, want the %d-byte window before it)", len(got), len(windowBefore))
			}
		})
	}
}

// TestDeflateState_AdvanceWindowMatchesInflate (USK-1272 S-1): the send
// side's window-only inflate ends with the same LZ77 window as a full
// inflate, for whole, over-cap and over-window messages, and rejects
// what inflate rejects without moving the window.
func TestDeflateState_AdvanceWindowMatchesInflate(t *testing.T) {
	big, next := oversizeMessages()
	long := bytes.Repeat([]byte("0123456789abcdef-long-message-"), 3000) // > maxDictSize
	comp := compressFrag(t, true, fragBefore, big, long, next)

	full := newDeflateState(oversizeParams(true))
	windowOnly := newDeflateState(oversizeParams(true))
	for i, c := range comp {
		if _, err := full.inflate(c, 0, oversizeTestCap); err != nil {
			t.Fatalf("inflate message %d: %v", i, err)
		}
		if err := windowOnly.advanceWindow(c, 0); err != nil {
			t.Fatalf("advanceWindow message %d: %v", i, err)
		}
		if got, want := windowOnly.window(), full.window(); !bytes.Equal(got, want) {
			t.Fatalf("window after message %d differs: advanceWindow %d bytes, inflate %d bytes", i, len(got), len(want))
		}
	}

	before := windowOnly.window()
	if err := windowOnly.advanceWindow(bytes.Repeat([]byte{0xFF}, 16), 0); err == nil {
		t.Error("advanceWindow accepted a payload that does not inflate")
	}
	if err := windowOnly.advanceWindow(comp[0], int64(len(comp[0])-1)); err == nil {
		t.Error("advanceWindow accepted a payload over inCap")
	}
	if !bytes.Equal(windowOnly.window(), before) {
		t.Error("advanceWindow moved the window on error")
	}
}
