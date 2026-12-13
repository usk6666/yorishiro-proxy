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

// readHTTP1Response reads one HTTP/1.1 response to a reqMethod request,
// with any 1xx interim responses before it, and returns their exact wire
// bytes, leaving any following bytes unread. Each 1xx response other than
// 101 is a head without body (RFC 9110 §15.2) and is followed by another
// response; 101 is not covered. The final body length follows RFC 9112
// §6.3: the response to HEAD, 204 and 304 have none (a Content-Length there
// describes the selected representation, not this message);
// Transfer-Encoding: chunked as the only coding is read per §7.1 (size
// lines with extensions, chunk data, the terminal chunk, the trailer
// section and its closing CRLF) and overrides a Content-Length beside it;
// otherwise exactly Content-Length bytes (several fields with the
// identical value declare one length); with neither header the body runs
// until the connection closes.
//
// It is written from the RFC rather than on top of
// internal/layer/http1/parser, so a framing bug there shows up as a
// mismatch instead of being mirrored.
func readHTTP1Response(br *bufio.Reader, reqMethod string) ([]byte, error) {
	var buf bytes.Buffer
	for {
		start := buf.Len()
		if err := readHTTP1Head(br, &buf); err != nil {
			return buf.Bytes(), err
		}
		m, err := splitHTTP1Message(buf.Bytes()[start:])
		if err != nil {
			return buf.Bytes(), err
		}
		status := strings.SplitN(m.StartLine, " ", 3)
		if len(status) < 2 || len(status[1]) != 3 {
			return buf.Bytes(), fmt.Errorf("status line %q is malformed", m.StartLine)
		}
		code := status[1]
		if code == "101" {
			return buf.Bytes(), fmt.Errorf("101 Switching Protocols is %s", notCovered)
		}
		if code[0] == '1' {
			continue
		}
		err = readHTTP1ResponseBody(br, &buf, m, code, reqMethod)
		return buf.Bytes(), err
	}
}

// readHTTP1ResponseBody appends the body of the final response m (status
// code) to buf; see readHTTP1Response for the framing.
func readHTTP1ResponseBody(br *bufio.Reader, buf *bytes.Buffer, m http1Message, code, reqMethod string) error {
	te := m.header("Transfer-Encoding")
	switch {
	case reqMethod == "HEAD" || code == "204" || code == "304":
		return nil
	case len(te) > 0:
		if !singleChunked(te) {
			return fmt.Errorf("response Transfer-Encoding %q other than one chunked is %s", te, notCovered)
		}
		return readChunkedBody(br, buf)
	case len(m.header("Content-Length")) == 0:
		body, err := io.ReadAll(br)
		buf.Write(body)
		if err != nil {
			return fmt.Errorf("read close-delimited body (%d bytes so far): %w", len(body), err)
		}
		return nil
	}
	n, err := m.declaredLength()
	if err != nil {
		return err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return fmt.Errorf("read %d body bytes: %w", n, err)
	}
	buf.Write(body)
	return nil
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
