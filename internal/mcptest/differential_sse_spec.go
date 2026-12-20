package mcptest

import (
	"bytes"
	"strconv"
)

// Reference model of a Server-Sent Events stream for the SSE
// differential oracle (USK-1433), written from the WHATWG HTML Living
// Standard, "Server-sent events" §9.2.6 "Interpreting an event stream",
// independently of internal/layer/sse (which it must not import: the
// oracle would otherwise agree with the code under test by
// construction).
//
// It deviates from the standard on purpose in exactly the ways the
// proxy's recording contract does, and the oracle states them as its
// expectations:
//
//   - A block is emitted (one recorded event row) iff it holds at least
//     one data field or at least one event / id / retry field. The
//     standard dispatches only blocks with data; the proxy also records a
//     directive-only block so a lastEventId / retry change is visible.
//   - Values are per block, last field wins. The id is that block's own
//     id, not the persistent last-event-ID buffer.
//   - A retry field whose value is not all ASCII digits is ignored, field
//     by field (the standard's rule). The last remaining value is kept
//     only when greater than zero, as a decimal millisecond string.
//   - An ignored id (contains U+0000) or retry field still counts as a
//     directive: the block is recorded, without that value.

// differentialSSEEvent is the structured value of one emitted block, in
// the form the recording exposes it: sse_event, the row body (data),
// sse_id and sse_retry_ms.
type differentialSSEEvent struct {
	Event string
	Data  string
	ID    string
	Retry string
}

// differentialSSEBlock is one block of a stream: the bytes from the
// block's first byte through the end of the blank line that ends it.
// Event is nil for a block that emits nothing (comment-only,
// unknown-field-only or an empty block of a stray blank line).
type differentialSSEBlock struct {
	Raw   []byte
	Event *differentialSSEEvent
}

// parseDifferentialSSE splits stream into blocks. rest holds the bytes
// after the last blank line, which the standard discards at end of
// stream (an incomplete block is never dispatched). One UTF-8 BOM at the
// start of the stream is skipped when interpreting the first line's
// field, but it stays in the first block's raw bytes: the recording keeps
// the wire bytes as observed (USK-1457).
func parseDifferentialSSE(stream []byte) (blocks []differentialSSEBlock, rest []byte) {
	start := 0
	var st differentialSSEBlockState
	for off := 0; off < len(stream); {
		line, next, ok := differentialSSELine(stream, off)
		if !ok {
			break
		}
		if off == 0 {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		off = next
		if len(line) == 0 {
			blocks = append(blocks, differentialSSEBlock{Raw: stream[start:off], Event: st.emit()})
			start = off
			st = differentialSSEBlockState{}
			continue
		}
		st.apply(line)
	}
	return blocks, stream[start:]
}

// differentialSSELine returns the line starting at off without its
// end-of-line, and the offset after the end-of-line. The end-of-line is
// CRLF, LF or CR (CRLF is one end-of-line, so "\r\r\n" is two). ok is
// false when no end-of-line follows off.
func differentialSSELine(b []byte, off int) (line []byte, next int, ok bool) {
	for i := off; i < len(b); i++ {
		switch b[i] {
		case '\n':
			return b[off:i], i + 1, true
		case '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				return b[off:i], i + 2, true
			}
			return b[off:i], i + 1, true
		}
	}
	return nil, len(b), false
}

// differentialSSEBlockState accumulates the fields of one block.
type differentialSSEBlockState struct {
	ev        differentialSSEEvent
	data      []string
	hasData   bool
	directive bool
	retry     string
}

// apply processes one non-empty line: a leading ':' is a comment;
// otherwise the first ':' splits name and value (one leading space of the
// value is dropped) and a line without ':' is a name with an empty value.
// Unknown names are ignored.
func (s *differentialSSEBlockState) apply(line []byte) {
	if line[0] == ':' {
		return
	}
	name, value := string(line), ""
	if i := bytes.IndexByte(line, ':'); i >= 0 {
		name, value = string(line[:i]), string(line[i+1:])
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:]
		}
	}
	switch name {
	case "data":
		s.data = append(s.data, value)
		s.hasData = true
	case "event":
		s.ev.Event = value
		s.directive = true
	case "id":
		// The standard ignores an id value containing U+0000.
		s.directive = true
		if bytes.IndexByte([]byte(value), 0) >= 0 {
			return
		}
		s.ev.ID = value
	case "retry":
		// The standard ignores a retry value that is not ASCII digits;
		// an earlier valid value in the block survives.
		s.directive = true
		if !differentialSSEDigits(value) {
			return
		}
		s.retry = value
	}
}

// emit returns the block's event, or nil when the block emits nothing.
func (s *differentialSSEBlockState) emit() *differentialSSEEvent {
	if !s.hasData && !s.directive {
		return nil
	}
	ev := s.ev
	for i, d := range s.data {
		if i > 0 {
			ev.Data += "\n"
		}
		ev.Data += d
	}
	ev.Retry = differentialSSERetry(s.retry)
	return &ev
}

// differentialSSERetry returns v as a decimal millisecond string when it
// is all ASCII digits and greater than zero, else "".
func differentialSSERetry(v string) string {
	if !differentialSSEDigits(v) {
		return ""
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// differentialSSEDigits reports whether v is one or more ASCII digits.
func differentialSSEDigits(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// differentialSSEEmissions returns the events of blocks in order, and the
// concatenated raw bytes of the emitting blocks.
func differentialSSEEmissions(blocks []differentialSSEBlock) (events []differentialSSEEvent, raw []byte) {
	for _, b := range blocks {
		if b.Event != nil {
			events = append(events, *b.Event)
			raw = append(raw, b.Raw...)
		}
	}
	return events, raw
}
