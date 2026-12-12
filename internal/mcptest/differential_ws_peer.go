package mcptest

import (
	"bufio"
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	wslayer "github.com/usk6666/yorishiro-proxy/internal/layer/ws"
)

// Frame script driver and permessage-deflate codec shared by both peers
// of the WebSocket differential oracle (USK-1434). The deflate codec is
// a stdlib compress/flate implementation of RFC 7692, independent of the
// proxy's own (internal/layer/ws/deflate.go), so a bug there cannot hide
// behind a shared helper. The frame codec (ws.WriteFrame /
// ws.ReadFrameRawLimit) is shared with the proxy, so every frame a peer
// writes or reads is also decoded by decodeDifferentialWSHeader, an
// independent RFC 6455 §5.2 decoder, and must agree with it: a symmetric
// bug in that codec cannot then pass unseen.

// differentialWSTail is the RFC 7692 §7.2.1 trailer a sender strips from
// each compressed message and a receiver appends before inflating.
var differentialWSTail = []byte{0x00, 0x00, 0xff, 0xff}

// differentialWSMaxFrame caps each frame the peers read.
const differentialWSMaxFrame = 32 << 20

// differentialWSWindow is the LZ77 window (32 KiB) an inflater keeps as
// its dictionary under context takeover.
const differentialWSWindow = 32 << 10

// differentialWSDeflater compresses the messages of one direction. One
// flate.Writer lives across messages under context takeover; a fresh
// one starts every message under *_no_context_takeover.
type differentialWSDeflater struct {
	takeover bool
	level    int
	buf      bytes.Buffer
	w        *flate.Writer
}

// fragment compresses one frame's plaintext of a compressed message:
// Write, then Flush (never Close, which would end the DEFLATE stream).
// The message's final fragment has the trailer stripped.
func (d *differentialWSDeflater) fragment(plain []byte, final bool) ([]byte, error) {
	if d.w == nil {
		w, err := flate.NewWriter(&d.buf, d.level)
		if err != nil {
			return nil, fmt.Errorf("flate writer: %w", err)
		}
		d.w = w
	}
	d.buf.Reset()
	if _, err := d.w.Write(plain); err != nil {
		return nil, fmt.Errorf("flate write: %w", err)
	}
	if err := d.w.Flush(); err != nil {
		return nil, fmt.Errorf("flate flush: %w", err)
	}
	out := append([]byte(nil), d.buf.Bytes()...)
	if !final {
		return out, nil
	}
	if !bytes.HasSuffix(out, differentialWSTail) {
		return nil, fmt.Errorf("flushed message does not end in 00 00 ff ff: % x", out)
	}
	if !d.takeover {
		d.w = nil
	}
	return out[:len(out)-len(differentialWSTail)], nil
}

// differentialWSInflater decompresses the messages of one direction.
// Under context takeover the dictionary is the last 32 KiB of every
// earlier plaintext of that direction.
type differentialWSInflater struct {
	takeover bool
	dict     []byte
}

// inflate decompresses one message's concatenated frame payloads.
func (in *differentialWSInflater) inflate(compressed []byte) ([]byte, error) {
	src := append(append([]byte(nil), compressed...), differentialWSTail...)
	r := flate.NewReaderDict(bytes.NewReader(src), in.dict)
	defer r.Close()
	out, err := io.ReadAll(r)
	// The message ends on a sync-flush boundary, not a final block, so
	// the reader runs out of input looking for the next block header.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return out, fmt.Errorf("inflate: %w", err)
	}
	if in.takeover {
		in.dict = append(in.dict, out...)
		if len(in.dict) > differentialWSWindow {
			in.dict = append([]byte(nil), in.dict[len(in.dict)-differentialWSWindow:]...)
		}
	}
	return out, nil
}

// encodeDifferentialWSFrames encodes one direction's script into the
// wire bytes of each frame: compressed messages through a deflater at
// level, every frame masked with a fresh key derived from keySeed when
// masked is set.
func encodeDifferentialWSFrames(frames []DifferentialWSFrame, masked, takeover bool, level int, keySeed byte) ([][]byte, error) {
	d := &differentialWSDeflater{takeover: takeover, level: level}
	out := make([][]byte, 0, len(frames))
	inCompressed := false
	for i, f := range frames {
		wf := &wslayer.Frame{Fin: f.Fin, Opcode: f.Opcode, RSV1: f.Compressed, Payload: f.Payload}
		if f.Compressed {
			inCompressed = true
		}
		if inCompressed && !isDifferentialWSControl(f.Opcode) {
			p, err := d.fragment(f.Payload, f.Fin)
			if err != nil {
				return nil, fmt.Errorf("frame %d: %w", i, err)
			}
			wf.Payload = p
			inCompressed = !f.Fin
		}
		if masked {
			wf.Masked = true
			wf.MaskKey = [4]byte{keySeed ^ byte(i), 0x5a + byte(i>>8), 0xc3 ^ byte(i*7), 0x81}
		}
		var b bytes.Buffer
		if err := wslayer.WriteFrame(&b, wf); err != nil {
			return nil, fmt.Errorf("frame %d: %w", i, err)
		}
		if err := checkDifferentialWSFrameBytes(b.Bytes(), wf); err != nil {
			return nil, fmt.Errorf("frame %d: ws.WriteFrame output: %w", i, err)
		}
		out = append(out, b.Bytes())
	}
	return out, nil
}

func isDifferentialWSControl(opcode byte) bool { return opcode >= wslayer.OpcodeClose }

// differentialWSWireFrame is one frame as a peer read it off the wire.
type differentialWSWireFrame struct {
	Fin, RSV1, RSV2, RSV3, Masked bool
	Opcode                        byte
	// Payload is unmasked but, for a compressed message, still compressed.
	Payload []byte
	// Raw is the frame's wire bytes as read.
	Raw []byte
}

// parseDifferentialWSFrame reads one frame from r.
func parseDifferentialWSFrame(r io.Reader) (differentialWSWireFrame, error) {
	f, raw, err := wslayer.ReadFrameRawLimit(r, differentialWSMaxFrame)
	if err != nil {
		return differentialWSWireFrame{Raw: raw}, err
	}
	if err := checkDifferentialWSFrameBytes(raw, f); err != nil {
		return differentialWSWireFrame{Raw: raw}, fmt.Errorf("ws.ReadFrameRawLimit result: %w", err)
	}
	return differentialWSWireFrame{
		Fin: f.Fin, RSV1: f.RSV1, RSV2: f.RSV2, RSV3: f.RSV3, Masked: f.Masked,
		Opcode: f.Opcode, Payload: f.Payload, Raw: raw,
	}, nil
}

// decodeDifferentialWSHeader decodes one complete frame's wire bytes by
// RFC 6455 §5.2 directly - FIN, RSV1-3 and opcode from byte 0, MASK and
// the 7/16/64-bit payload length from byte 1 on, then the masking key -
// and unmasks the payload (§5.3). It shares no code with the proxy's
// frame codec.
func decodeDifferentialWSHeader(raw []byte) (wslayer.Frame, error) {
	var f wslayer.Frame
	if len(raw) < 2 {
		return f, fmt.Errorf("frame of %d bytes is shorter than its 2-byte header", len(raw))
	}
	b0, b1 := raw[0], raw[1]
	f.Fin = b0&0x80 != 0
	f.RSV1 = b0&0x40 != 0
	f.RSV2 = b0&0x20 != 0
	f.RSV3 = b0&0x10 != 0
	f.Opcode = b0 & 0x0f
	f.Masked = b1&0x80 != 0
	n, off := uint64(b1&0x7f), 2
	switch n {
	case 126:
		if len(raw) < 4 {
			return f, fmt.Errorf("frame of %d bytes ends inside its 16-bit length", len(raw))
		}
		n, off = uint64(raw[2])<<8|uint64(raw[3]), 4
	case 127:
		if len(raw) < 10 {
			return f, fmt.Errorf("frame of %d bytes ends inside its 64-bit length", len(raw))
		}
		n = 0
		for _, c := range raw[2:10] {
			n = n<<8 | uint64(c)
		}
		off = 10
	}
	if f.Masked {
		if len(raw) < off+4 {
			return f, fmt.Errorf("frame of %d bytes ends inside its masking key", len(raw))
		}
		copy(f.MaskKey[:], raw[off:off+4])
		off += 4
	}
	if uint64(len(raw)-off) != n {
		return f, fmt.Errorf("frame carries %d payload bytes after its header, length field says %d", len(raw)-off, n)
	}
	f.Payload = make([]byte, n)
	for i := range f.Payload {
		f.Payload[i] = raw[off+i]
		if f.Masked {
			f.Payload[i] ^= f.MaskKey[i%4]
		}
	}
	return f, nil
}

// checkDifferentialWSFrameBytes reports whether raw, decoded by
// decodeDifferentialWSHeader, is the frame f the proxy's codec wrote or
// read: every header bit, the masking key and the unmasked payload.
func checkDifferentialWSFrameBytes(raw []byte, f *wslayer.Frame) error {
	g, err := decodeDifferentialWSHeader(raw)
	if err != nil {
		return fmt.Errorf("independent RFC 6455 decode: %w", err)
	}
	var bad []string
	add := func(cond bool, format string, args ...any) {
		if cond {
			bad = append(bad, fmt.Sprintf(format, args...))
		}
	}
	add(g.Fin != f.Fin, "FIN %v vs %v", g.Fin, f.Fin)
	add(g.RSV1 != f.RSV1 || g.RSV2 != f.RSV2 || g.RSV3 != f.RSV3, "RSV1-3 %v/%v/%v vs %v/%v/%v", g.RSV1, g.RSV2, g.RSV3, f.RSV1, f.RSV2, f.RSV3)
	add(g.Opcode != f.Opcode, "opcode %#x vs %#x", g.Opcode, f.Opcode)
	add(g.Masked != f.Masked, "MASK %v vs %v", g.Masked, f.Masked)
	add(g.Masked && g.MaskKey != f.MaskKey, "masking key % x vs % x", g.MaskKey, f.MaskKey)
	add(!bytes.Equal(g.Payload, f.Payload), "unmasked payload: %s", diffBytes(g.Payload, f.Payload))
	if len(bad) > 0 {
		return fmt.Errorf("independent RFC 6455 decode (first) disagrees with the frame codec (second): %v", bad)
	}
	return nil
}

// playDifferentialWSPeer plays one peer's side of the lockstep script on
// c (frames read through br). Step i writes sends[i] and reads recv[i]
// frames - writing first when writeFirst (the client), reading first
// otherwise (the upstream). Peers count frames, not messages, so a
// changed FIN or opcode cannot make them wait for a message that never
// ends. After the last step the peer half-closes and keeps reading
// frames to EOF, so extra frames are kept too. Each step has deadline d.
// It returns every frame read and why it stopped early (nil when it
// finished).
func playDifferentialWSPeer(c net.Conn, br *bufio.Reader, writeFirst bool, sends [][][]byte, recv []int, d time.Duration) ([]differentialWSWireFrame, error) {
	var got []differentialWSWireFrame
	readN := func(n int) error {
		_ = c.SetReadDeadline(time.Now().Add(d))
		for k := 0; k < n; k++ {
			f, err := parseDifferentialWSFrame(br)
			if err != nil {
				return fmt.Errorf("read frame %d of %d: %w", k+1, n, err)
			}
			got = append(got, f)
		}
		return nil
	}
	write := func(frames [][]byte) error {
		_ = c.SetWriteDeadline(time.Now().Add(d))
		for _, b := range frames {
			if _, err := c.Write(b); err != nil {
				return fmt.Errorf("write: %w", err)
			}
		}
		return nil
	}
	first, second := func(i int) error { return write(sends[i]) }, func(i int) error { return readN(recv[i]) }
	if !writeFirst {
		first, second = second, first
	}
	for i := range sends {
		if err := first(i); err != nil {
			return got, fmt.Errorf("step %d: %w", i, err)
		}
		if err := second(i); err != nil {
			return got, fmt.Errorf("step %d: %w", i, err)
		}
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	return readDifferentialWSToEOF(c, br, got, d)
}

// readDifferentialWSToEOF appends every frame read from br to got until
// a clean EOF between frames, within deadline d.
func readDifferentialWSToEOF(c net.Conn, br *bufio.Reader, got []differentialWSWireFrame, d time.Duration) ([]differentialWSWireFrame, error) {
	_ = c.SetReadDeadline(time.Now().Add(d))
	for {
		f, err := parseDifferentialWSFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) && len(f.Raw) == 0 {
				return got, nil
			}
			return got, fmt.Errorf("after the last step: read to EOF: %w", err)
		}
		got = append(got, f)
	}
}
