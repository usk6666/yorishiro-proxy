package mcptest

import (
	"bytes"
	"fmt"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The oracle's HTTP/2 codec is golang.org/x/net/http2 (Framer) and its
// hpack package, independent of the proxy's internal/layer/http2 codec,
// so a bug shared by the proxy's encoder and decoder cannot cancel out.

// h2MaxFrame is the default SETTINGS_MAX_FRAME_SIZE (RFC 9113 §6.5.2).
const h2MaxFrame = 16384

// writeH2Message writes m on stream id: the header block (split into
// CONTINUATION frames past h2MaxFrame), one DATA frame per m.Data entry,
// the trailer block, and END_STREAM on the last frame or a final
// RST_STREAM, as m.End says.
func writeH2Message(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, id uint32, m H2Message) error {
	endStream := m.End.Kind == H2EndStream
	if err := writeH2Block(fr, enc, hb, id, m.Headers, endStream && len(m.Data) == 0 && len(m.Trailers) == 0); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	for i, d := range m.Data {
		last := i == len(m.Data)-1
		if err := fr.WriteData(id, endStream && last && len(m.Trailers) == 0, d); err != nil {
			return fmt.Errorf("data frame %d: %w", i, err)
		}
	}
	if len(m.Trailers) > 0 {
		if err := writeH2Block(fr, enc, hb, id, m.Trailers, endStream); err != nil {
			return fmt.Errorf("trailers: %w", err)
		}
	}
	if m.End.Kind == H2EndReset {
		if err := fr.WriteRSTStream(id, http2.ErrCode(m.End.Code)); err != nil {
			return fmt.Errorf("rst_stream: %w", err)
		}
	}
	return nil
}

// writeH2Block HPACK-encodes fields and writes them as HEADERS plus
// CONTINUATION frames.
func writeH2Block(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, id uint32, fields []H2Field, endStream bool) error {
	hb.Reset()
	for _, f := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value}); err != nil {
			return err
		}
	}
	block := hb.Bytes()
	first := block[:min(len(block), h2MaxFrame)]
	block = block[len(first):]
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: first, EndStream: endStream, EndHeaders: len(block) == 0,
	}); err != nil {
		return err
	}
	for len(block) > 0 {
		frag := block[:min(len(block), h2MaxFrame)]
		block = block[len(frag):]
		if err := fr.WriteContinuation(id, len(block) == 0, frag); err != nil {
			return err
		}
	}
	return nil
}

// h2StreamDecoder folds the frames of one connection into an H2Message per
// stream. One HPACK decoder serves the whole connection, so blocks that
// reference the dynamic table of an earlier stream decode correctly.
type h2StreamDecoder struct {
	hdec    *hpack.Decoder
	streams map[uint32]*H2Message
	// block accumulates a header block until END_HEADERS.
	block       []byte
	blockStream uint32
	blockEnd    bool
}

func newH2StreamDecoder() *h2StreamDecoder {
	return &h2StreamDecoder{hdec: hpack.NewDecoder(4096, nil), streams: map[uint32]*H2Message{}}
}

// feed consumes one frame. done is true when f ended stream id (END_STREAM
// or RST_STREAM); the stream's message is then final.
func (d *h2StreamDecoder) feed(f http2.Frame) (id uint32, done bool, err error) {
	return 0, false, nil
}

// message returns the decoded message of stream id.
func (d *h2StreamDecoder) message(id uint32) H2Message {
	if m := d.streams[id]; m != nil {
		return *m
	}
	return H2Message{}
}

// decodeH2Block decodes one header block with a fresh HPACK decoder.
func decodeH2Block(block []byte) ([]H2Field, error) {
	return nil, nil
}
