package mcptest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"time"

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
// RST_STREAM, as m.End says. It is writeH2Unit for every unit in order.
func writeH2Message(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, id uint32, m H2Message) error {
	for i := range h2UnitCount(m) {
		if err := writeH2Unit(fr, enc, hb, id, m, i); err != nil {
			return err
		}
	}
	return nil
}

// h2UnitCount is how many units writeH2Unit splits m into: the header
// block, each DATA frame, and the trailer block when m has one.
func h2UnitCount(m H2Message) int {
	n := 1 + len(m.Data)
	if len(m.Trailers) > 0 {
		n++
	}
	return n
}

// writeH2Unit writes unit i of m on stream id (see h2UnitCount): unit 0
// is the header block, units 1..len(m.Data) the DATA frames, the last
// one the trailer block when m has one. END_STREAM goes on the last
// unit, or a RST_STREAM follows it, as m.End says.
func writeH2Unit(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, id uint32, m H2Message, i int) error {
	last := i == h2UnitCount(m)-1
	endStream := last && m.End.Kind == H2EndStream
	switch {
	case i == 0:
		if err := writeH2Block(fr, enc, hb, id, m.Headers, endStream); err != nil {
			return fmt.Errorf("headers: %w", err)
		}
	case i <= len(m.Data):
		if err := fr.WriteData(id, endStream, m.Data[i-1]); err != nil {
			return fmt.Errorf("data frame %d: %w", i-1, err)
		}
	default:
		if err := writeH2Block(fr, enc, hb, id, m.Trailers, endStream); err != nil {
			return fmt.Errorf("trailers: %w", err)
		}
	}
	if last && m.End.Kind == H2EndReset {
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
	id = f.Header().StreamID
	if d.block != nil {
		c, ok := f.(*http2.ContinuationFrame)
		if !ok || id != d.blockStream {
			return id, false, fmt.Errorf("%s on stream %d inside the header block of stream %d", f.Header().Type, id, d.blockStream)
		}
		d.block = append(d.block, c.HeaderBlockFragment()...)
		if !c.HeadersEnded() {
			return id, false, nil
		}
		return id, d.blockEnd, d.endBlock()
	}
	switch f := f.(type) {
	case *http2.HeadersFrame:
		d.block = append([]byte{}, f.HeaderBlockFragment()...)
		d.blockStream, d.blockEnd = id, f.StreamEnded()
		if !f.HeadersEnded() {
			return id, false, nil
		}
		return id, d.blockEnd, d.endBlock()
	case *http2.DataFrame:
		m := d.stream(id)
		m.Data = append(m.Data, append([]byte{}, f.Data()...))
		if f.StreamEnded() {
			m.End = H2StreamEnd{Kind: H2EndStream}
			return id, true, nil
		}
	case *http2.RSTStreamFrame:
		d.stream(id).End = H2StreamEnd{Kind: H2EndReset, Code: uint32(f.ErrCode)}
		return id, true, nil
	case *http2.ContinuationFrame:
		return id, false, fmt.Errorf("CONTINUATION on stream %d outside a header block", id)
	}
	return id, false, nil
}

// endBlock decodes the completed header block as the stream's headers, or
// as its trailers when the headers were already seen.
func (d *h2StreamDecoder) endBlock() error {
	block, id, end := d.block, d.blockStream, d.blockEnd
	d.block = nil
	fields, err := d.hdec.DecodeFull(block)
	if err != nil {
		return fmt.Errorf("hpack decode on stream %d: %w", id, err)
	}
	m := d.stream(id)
	if m.Headers == nil {
		m.Headers = toH2Fields(fields)
	} else {
		m.Trailers = toH2Fields(fields)
	}
	if end {
		m.End = H2StreamEnd{Kind: H2EndStream}
	}
	return nil
}

func (d *h2StreamDecoder) stream(id uint32) *H2Message {
	m := d.streams[id]
	if m == nil {
		m = &H2Message{}
		d.streams[id] = m
	}
	return m
}

func toH2Fields(fields []hpack.HeaderField) []H2Field {
	out := make([]H2Field, 0, len(fields))
	for _, f := range fields {
		out = append(out, H2Field{Name: f.Name, Value: f.Value})
	}
	return out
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
	fields, err := hpack.NewDecoder(4096, nil).DecodeFull(block)
	if err != nil {
		return nil, err
	}
	return toH2Fields(fields), nil
}

// differentialH2Dial opens a TLS connection with ALPN h2 to target:
// directly when proxyAddr is empty, otherwise through a CONNECT tunnel on
// proxyAddr (the proxy then terminates TLS with its MITM leaf). The
// server certificate is verified against roots: the upstream's
// self-signed leaf for the direct leg (differentialH2Upstream.roots), the
// proxy's CA for the proxy leg (Harness.differentialProxyCAPool).
func differentialH2Dial(roots *x509.CertPool, proxyAddr, target string) (net.Conn, error) {
	dialAddr := target
	if proxyAddr != "" {
		dialAddr = proxyAddr
	}
	raw, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", dialAddr, err)
	}
	_ = raw.SetDeadline(time.Now().Add(h2ConnDeadline))
	if proxyAddr != "" {
		if err := differentialCONNECT(raw, target); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	host, _, _ := net.SplitHostPort(target)
	conn := tls.Client(raw, &tls.Config{
		ServerName: host,
		RootCAs:    roots,
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12,
	})
	if err := conn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS handshake via %s: %w", dialAddr, err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		_ = conn.Close()
		return nil, fmt.Errorf("ALPN via %s = %q, want h2", dialAddr, got)
	}
	return conn, nil
}

// differentialCONNECT sends CONNECT target on c and consumes a 200
// response head. The client speaks first after it, so nothing else may
// be buffered.
func differentialCONNECT(c net.Conn, target string) error {
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	br := bufio.NewReader(c)
	var head bytes.Buffer
	if err := readHTTP1Head(br, &head); err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	if !bytes.HasPrefix(head.Bytes(), []byte("HTTP/1.1 200")) {
		return fmt.Errorf("CONNECT %s: %q", target, head.String())
	}
	if br.Buffered() > 0 {
		return fmt.Errorf("CONNECT %s: %d unexpected bytes after the response head", target, br.Buffered())
	}
	return nil
}

// differentialH2RoundTrip sends req on stream 1 of a fresh h2 connection
// and returns the decoded response stream. It closes conn.
func differentialH2RoundTrip(conn net.Conn, req H2Message) (H2Message, error) {
	defer conn.Close()
	c, err := newH2Client(conn)
	if err != nil {
		return H2Message{}, err
	}
	return c.roundTrip(req)
}

// h2Client is an oracle client connection. Its streams (1, 3, 5, ...)
// share one HPACK encoder and one stream decoder, as on a real client, so
// a later stream's header blocks may reference the dynamic table an
// earlier stream filled (USK-1446).
type h2Client struct {
	conn net.Conn
	fr   *http2.Framer
	hb   bytes.Buffer
	enc  *hpack.Encoder
	dec  *h2StreamDecoder
	next uint32
}

// newH2Client writes the client preface and SETTINGS on conn.
func newH2Client(conn net.Conn) (*h2Client, error) {
	_ = conn.SetDeadline(time.Now().Add(h2ConnDeadline))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return nil, fmt.Errorf("write preface: %w", err)
	}
	c := &h2Client{conn: conn, fr: http2.NewFramer(conn, conn), dec: newH2StreamDecoder(), next: 1}
	c.enc = hpack.NewEncoder(&c.hb)
	if err := c.fr.WriteSettings(); err != nil {
		return nil, fmt.Errorf("write settings: %w", err)
	}
	return c, nil
}

// roundTrip sends req on the next client stream and returns the decoded
// response once that stream ended. Streams run one at a time.
func (c *h2Client) roundTrip(req H2Message) (H2Message, error) {
	id := c.next
	c.next += 2
	_ = c.conn.SetDeadline(time.Now().Add(h2ConnDeadline))
	if err := writeH2Message(c.fr, c.enc, &c.hb, id, req); err != nil {
		return H2Message{}, fmt.Errorf("write request on stream %d: %w", id, err)
	}
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return c.dec.message(id), fmt.Errorf("read response frame on stream %d: %w", id, err)
		}
		if handled, ok := answerH2Control(c.fr, f); handled {
			if !ok {
				return c.dec.message(id), fmt.Errorf("connection ended (%s) before the response on stream %d did", f.Header().Type, id)
			}
			continue
		}
		got, done, err := c.dec.feed(f)
		if err != nil {
			return c.dec.message(id), err
		}
		if done && got == id {
			return c.dec.message(id), nil
		}
	}
}
