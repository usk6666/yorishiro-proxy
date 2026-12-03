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
// behind a shared helper. Only the frame codec (ws.WriteFrame /
// ws.ReadFrameRawLimit) is shared with the proxy.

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
	return differentialWSWireFrame{
		Fin: f.Fin, RSV1: f.RSV1, RSV2: f.RSV2, RSV3: f.RSV3, Masked: f.Masked,
		Opcode: f.Opcode, Payload: f.Payload, Raw: raw,
	}, nil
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
