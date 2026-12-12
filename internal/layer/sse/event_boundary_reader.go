package sse

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// ErrEventTooLarge is returned by EventBoundaryReader.Next when a single
// event exceeds the configured maximum size. The returned partial buffer
// (when non-nil) is the bytes accumulated before the cap was crossed so
// the caller can surface the wire snapshot via an anomaly path.
//
// Match with errors.Is.
var ErrEventTooLarge = errors.New("sse: event exceeds maximum size")

// defaultBoundaryBufSize is the initial bufio.Reader buffer; matches the
// SSE parser's default.
const defaultBoundaryBufSize = 4096

// EventBoundaryReader splits a Server-Sent Events byte stream into one raw
// chunk per event boundary. The stream is read line by line (a line ends
// in LF, CR or CRLF — WHATWG HTML §9.2), and an event ends with the first
// blank line that follows at least one buffered line. The blank line may
// use any of the three endings whatever the previous line used, so
// "\n\n", "\r\n\r\n", "\r\r", "\n\r" and "\r\n\r" all end an event, and
// so do "\r\n\n", "\n\r\n" and "\r\r\n" (whose blank line is the CRLF).
// A blank line on an empty buffer is kept and folds into the next cut.
//
// A CR that ends the bytes read so far is held until the next byte (or
// EOF) shows whether it is half of a CRLF, so a CRLF split across reads
// is never taken for a CR blank line followed by an LF. Holding it keeps
// each cut's Raw exactly its own wire bytes (a following LF never starts
// the next cut). The cost is latency: an idle stream whose last bytes are
// a lone-CR blank line (e.g. "data: a\n\r") has that event delivered only
// when the next byte, EOF or a read error arrives, whereas a browser
// would dispatch it at the CR.
//
// EventBoundaryReader retains the wire-observed raw bytes for each event
// (including the terminating blank line) so a MITM proxy can re-emit them
// byte-for-byte downstream. This is the layer that lets runUpgradeSSE
// forward unchanged events verbatim while still routing each event through
// the Pipeline as a structured envelope.
//
// Concurrency: a single EventBoundaryReader is NOT safe for concurrent use.
// One goroutine must own all Next() calls.
type EventBoundaryReader struct {
	br      *bufio.Reader
	max     int
	buf     []byte
	eof     bool
	pending bool // true when buf carries a partial event awaiting a boundary
}

// NewEventBoundaryReader returns a reader that splits r on SSE event
// boundaries. maxBytes is the per-event cap; non-positive values fall back
// to DefaultMaxEventSize.
func NewEventBoundaryReader(r io.Reader, maxBytes int) *EventBoundaryReader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEventSize
	}
	return &EventBoundaryReader{
		br:  bufio.NewReaderSize(r, defaultBoundaryBufSize),
		max: maxBytes,
	}
}

// Next returns the next event's raw bytes, including the terminating blank
// line. On graceful end-of-stream it returns (nil, io.EOF). If a partial
// event is buffered when the underlying reader yields io.EOF, the partial
// bytes are returned with err == io.EOF on that call; the next call
// returns (nil, io.EOF).
//
// If an event would exceed the configured cap, Next returns (partial,
// ErrEventTooLarge) where partial holds the bytes accumulated up to the
// cap. Subsequent calls return (nil, io.EOF) — the reader is poisoned.
//
// On any other read error, Next returns (partial-or-nil, wrapped-err);
// subsequent calls return (nil, io.EOF).
func (e *EventBoundaryReader) Next() ([]byte, error) {
	if e.eof && !e.pending {
		return nil, io.EOF
	}
	for {
		line, err := readLineSegment(e.br, e.max-len(e.buf))
		if len(line) > 0 {
			if len(e.buf)+len(line) > e.max {
				return e.overflow(line)
			}
			// A blank line after at least one buffered line ends the
			// event. A blank line arriving on an empty buffer is kept
			// and folds into the next cut.
			endsEvent := err == nil && len(e.buf) > 0 && isBlankSegment(line)
			e.buf = append(e.buf, line...)
			e.pending = true
			if endsEvent {
				out := cloneBytesSnapshot(e.buf)
				e.buf = e.buf[:0]
				e.pending = false
				return out, nil
			}
		}
		if err != nil {
			return e.finish(err)
		}
	}
}

// overflow handles a segment that would push the buffered event past the
// cap: it appends what fits (so the partial snapshot is preserved for
// diagnostics), poisons the reader, and returns ErrEventTooLarge.
func (e *EventBoundaryReader) overflow(line []byte) ([]byte, error) {
	room := e.max - len(e.buf)
	if room > 0 {
		e.buf = append(e.buf, line[:room]...)
	}
	partial := cloneBytesSnapshot(e.buf)
	e.eof = true
	e.pending = false
	e.buf = nil
	return partial, fmt.Errorf("%w (cap=%d)", ErrEventTooLarge, e.max)
}

// finish ends the stream on a read error: io.EOF returns the buffered
// partial event (if any) with io.EOF; any other error surfaces the partial
// buffer (if any) so the caller can record what was captured before the
// wire failed.
func (e *EventBoundaryReader) finish(err error) ([]byte, error) {
	e.eof = true
	partial := cloneBytesSnapshot(e.buf)
	e.buf = nil
	e.pending = false
	if errors.Is(err, io.EOF) {
		return partial, io.EOF
	}
	return partial, fmt.Errorf("sse: event boundary read: %w", err)
}

// isBlankSegment reports whether a line segment from readLineSegment is a
// blank line: nothing but its line ending, which may be LF, CR or CRLF
// (WHATWG HTML §9.2).
func isBlankSegment(seg []byte) bool {
	switch string(seg) {
	case "\n", "\r", "\r\n":
		return true
	}
	return false
}

// cloneBytesSnapshot returns an independent copy of b, or nil for empty
// input. Callers retain ownership of the returned slice; the reader's
// internal buffer is reused on the next call.
func cloneBytesSnapshot(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// readLineSegment returns bytes up to and including the first '\r' or '\n'
// encountered in br. It mirrors bufio.ReadSlice('\n') semantics but recognises
// CR as an equally valid line terminator per WHATWG HTML §9.2 (Server-sent
// events).
//
// Returns:
//   - (line, nil) on a complete segment terminated by '\n', '\r' (followed
//     by a non-LF byte), or '\r\n'.
//   - (line, io.EOF) when underlying reader returns EOF before a terminator
//     is found; line holds the trailing bytes (may be empty). A line that
//     ends in a bare '\r' at EOF returns the '\r' as part of the segment
//     (CR alone at EOF is its own complete terminator).
//   - (line, otherErr) for other read errors; line holds bytes accumulated
//     before the error.
//   - (line, nil) with len(line) == limit+1 and no terminator when the
//     line outgrows limit (the room left under the per-event cap). The
//     caller's cap check then takes the over-limit path, so an
//     unterminated line never makes the reader buffer more than the cap
//     plus one byte.
//
// CRLF-spans-buffer safety: ReadByte sees the underlying byte stream one
// byte at a time, so a CRLF split across two reads is naturally
// reassembled — when '\r' is read and the next ReadByte yields '\n', both
// are appended to the same returned segment so CRLF stays atomic. This
// prevents a downstream consumer from interpreting a CRLF as
// `CR + empty-line + LF`.
//
// Note: this helper performs byte-at-a-time reads. The caller
// (EventBoundaryReader) wraps the upstream reader in a bufio.Reader so
// each ReadByte hits the bufio buffer, not a syscall.
func readLineSegment(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			return line, err
		}
		line = append(line, c)
		if c == '\n' {
			return line, nil
		}
		if c == '\r' {
			// CR terminator candidate. If the next byte is LF, treat
			// CRLF as one atomic terminator segment. Peek (not ReadByte)
			// so we don't consume the next byte if it isn't LF.
			next, perr := br.Peek(1)
			if perr == nil && len(next) == 1 && next[0] == '\n' {
				if _, dErr := br.ReadByte(); dErr == nil {
					line = append(line, '\n')
				}
			}
			// Whether or not LF followed, the CR (or CRLF) closes the
			// segment.
			return line, nil
		}
		if len(line) > limit {
			// Past the room left under the per-event cap: stop here so
			// the caller takes its over-limit path without this line
			// growing further.
			return line, nil
		}
	}
}
