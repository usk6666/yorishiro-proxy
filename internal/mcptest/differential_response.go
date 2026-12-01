package mcptest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// notCovered marks response and request shapes the differential oracle
// does not frame or compare yet.
const notCovered = "not covered by the differential oracle yet (follow-up of USK-1023)"

// maxDifferentialChunk bounds one chunk so a malformed size line cannot
// make the reader allocate without limit.
const maxDifferentialChunk = 16 << 20

// readHTTP1Response reads one HTTP/1.1 response to a non-HEAD request and
// returns its exact wire bytes, leaving any following bytes unread. The
// body length follows RFC 9112 §6.3: 204 and 304 have none (a Content-Length
// on a 304 describes the selected representation, not this message),
// Transfer-Encoding: chunked as the only coding is read per §7.1 (size
// lines with extensions, chunk data, the terminal chunk, the trailer
// section and its closing CRLF), otherwise exactly Content-Length bytes.
// 1xx interim responses and EOF-delimited bodies are rejected.
//
// It is written from the RFC rather than on top of
// internal/layer/http1/parser, so a framing bug there shows up as a
// mismatch instead of being mirrored.
func readHTTP1Response(br *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	if err := readHTTP1Head(br, &buf); err != nil {
		return buf.Bytes(), err
	}
	m, err := splitHTTP1Message(buf.Bytes())
	if err != nil {
		return buf.Bytes(), err
	}
	status := strings.SplitN(m.StartLine, " ", 3)
	if len(status) < 2 {
		return buf.Bytes(), fmt.Errorf("status line %q is malformed", m.StartLine)
	}
	te := m.header("Transfer-Encoding")
	switch code := status[1]; {
	case strings.HasPrefix(code, "1"):
		return buf.Bytes(), fmt.Errorf("1xx interim response %s is %s", code, notCovered)
	case code == "204" || code == "304":
		return buf.Bytes(), nil
	case len(te) > 0:
		if len(te) != 1 || !strings.EqualFold(te[0], "chunked") {
			return buf.Bytes(), fmt.Errorf("response Transfer-Encoding %q other than one chunked is %s", te, notCovered)
		}
		if len(m.header("Content-Length")) > 0 {
			return buf.Bytes(), fmt.Errorf("response with both Transfer-Encoding and Content-Length is %s", notCovered)
		}
		err := readChunkedBody(br, &buf)
		return buf.Bytes(), err
	case len(m.header("Content-Length")) == 0:
		return buf.Bytes(), fmt.Errorf("a response without Content-Length (EOF-delimited body) is %s", notCovered)
	}
	n, err := m.declaredLength()
	if err != nil {
		return buf.Bytes(), err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return buf.Bytes(), fmt.Errorf("read %d body bytes: %w", n, err)
	}
	buf.Write(body)
	return buf.Bytes(), nil
}

// readHTTP1Head appends the start line and header section, up to and
// including the blank line, to buf.
func readHTTP1Head(br *bufio.Reader, buf *bytes.Buffer) error {
	for {
		line, err := br.ReadBytes('\n')
		buf.Write(line)
		if err != nil {
			return fmt.Errorf("read head: %w", err)
		}
		if bytes.Equal(line, []byte("\r\n")) {
			return nil
		}
	}
}

// readChunkedBody appends a chunked body (RFC 9112 §7.1) to buf.
func readChunkedBody(br *bufio.Reader, buf *bytes.Buffer) error {
	for {
		line, err := readCRLFLine(br, buf)
		if err != nil {
			return fmt.Errorf("read chunk size line: %w", err)
		}
		sizeField, _, _ := strings.Cut(line, ";")
		sizeField = strings.TrimRight(sizeField, " \t")
		size, err := strconv.ParseUint(sizeField, 16, 63)
		if err != nil || size > maxDifferentialChunk {
			return fmt.Errorf("invalid chunk size %q", line)
		}
		if size == 0 {
			return readTrailerSection(br, buf)
		}
		data := make([]byte, size+2)
		if _, err := io.ReadFull(br, data); err != nil {
			return fmt.Errorf("read %d-byte chunk: %w", size, err)
		}
		buf.Write(data)
		if !bytes.HasSuffix(data, []byte("\r\n")) {
			return fmt.Errorf("chunk data of %d bytes is not followed by CRLF", size)
		}
	}
}

// readTrailerSection appends the trailer fields after the terminal chunk
// and the CRLF that ends the chunked body.
func readTrailerSection(br *bufio.Reader, buf *bytes.Buffer) error {
	for {
		line, err := readCRLFLine(br, buf)
		if err != nil {
			return fmt.Errorf("read chunked trailer section: %w", err)
		}
		if line == "" {
			return nil
		}
	}
}

// readCRLFLine appends one CRLF-terminated line to buf and returns it
// without the CRLF. A bare LF is an error.
func readCRLFLine(br *bufio.Reader, buf *bytes.Buffer) (string, error) {
	b, err := br.ReadBytes('\n')
	buf.Write(b)
	if err != nil {
		return "", err
	}
	if !bytes.HasSuffix(b, []byte("\r\n")) {
		return "", errors.New("line not terminated by CRLF")
	}
	return string(b[:len(b)-2]), nil
}
