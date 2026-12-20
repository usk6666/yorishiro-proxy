package envelope

import "time"

// SSE-specific anomaly types. Detected by the SSE parser when an event
// emits with a recoverable protocol-level deviation (i.e. one that does
// NOT terminate the stream — see [SSEMessage.Anomalies]).
const (
	// AnomalySSEMissingData was historically attached to events that
	// reached the blank-line terminator with event:/id:/retry: set but no
	// data: line. The constant is retained for backward compatibility with
	// flows captured before USK-886 (the metadata projection in
	// internal/pipeline/record_step.go still routes it through
	// sse_anomaly_missing_data), but the parser no longer emits it.
	//
	// Rationale: per WHATWG HTML §9.2 a block without data: is a valid
	// client-state update (lastEventId / retry / event-type) and is not
	// dispatched as an event — flagging that pattern as an anomaly was a
	// 100% false-positive class of signal on real-world SSE wire (keep-
	// alive directive events, chunked-TE terminator leakage).
	AnomalySSEMissingData AnomalyType = "SSEMissingData"

	// AnomalySSETruncated marks the final event emitted when the underlying
	// reader returned a non-EOF error mid-event. The accumulated fields
	// are emitted as a best-effort final event so the analyst sees the
	// partial state.
	AnomalySSETruncated AnomalyType = "SSETruncated"

	// AnomalySSEDuplicateID marks an event that observed multiple id:
	// lines. Per RFC 8895 the last value wins, but the duplicate is
	// flagged for analyst visibility.
	AnomalySSEDuplicateID AnomalyType = "SSEDuplicateID"

	// AnomalySSEProxyEventTooLarge marks the proxy-synthesised "event:
	// error" payload emitted to the client when an upstream SSE event
	// exceeded the configured per-event byte cap (sse_max_event_size).
	// See USK-905: the upstream's too-large event physically cannot be
	// forwarded once the response headers have already been flushed, so
	// the proxy synthesises an explicit failure-notification event with
	// {"reason":"event-too-large","cap":N,"observed":M} and then closes
	// the stream gracefully (chunked terminator on h1, END_STREAM on h2).
	//
	// This anomaly distinguishes the synthetic event from a genuine
	// upstream-emitted "event: error" so analysts can tell proxy-
	// originated failure signals apart from real server events.
	AnomalySSEProxyEventTooLarge AnomalyType = "SSEProxyEventTooLarge"

	// AnomalySSEIgnoredID marks an event whose block carried an id: field
	// the WHATWG event-stream interpretation ignores: a value containing
	// U+0000 NULL (HTML §9.2.6). The field does not set the event's ID
	// (an earlier valid id: in the same block survives) and is not counted
	// toward AnomalySSEDuplicateID. The wire bytes are relayed unchanged.
	AnomalySSEIgnoredID AnomalyType = "SSEIgnoredID"

	// AnomalySSEInvalidRetry marks an event whose block carried a retry:
	// field the WHATWG interpretation ignores: a value that is not one or
	// more ASCII digits (e.g. "+5", "-1", "1e3", empty). The field does not
	// set the event's Retry (an earlier valid retry: in the same block
	// survives). The wire bytes are relayed unchanged.
	AnomalySSEInvalidRetry AnomalyType = "SSEInvalidRetry"
)

// SSEMessage represents one Server-Sent Event (RFC 8895). See RFC-001
// section 3.2.5.
type SSEMessage struct {
	// Event is the parsed event name (from the "event:" field).
	Event string

	// Data is the parsed event data (from one or more "data:" fields,
	// joined with newlines).
	Data string

	// ID is the parsed last event ID (from the "id:" field).
	ID string

	// Retry is the parsed reconnection interval (from the "retry:"
	// field). Zero when unset.
	Retry time.Duration

	// Anomalies records parser-detected deviations for this event. Stream-
	// terminating problems (oversize event, framing failure) surface as
	// *layer.StreamError instead and never reach this slice.
	Anomalies []Anomaly
}

// Protocol returns ProtocolSSE.
func (m *SSEMessage) Protocol() Protocol { return ProtocolSSE }

// CloneMessage returns a deep copy of the SSEMessage.
func (m *SSEMessage) CloneMessage() Message {
	return &SSEMessage{
		Event:     m.Event,
		Data:      m.Data,
		ID:        m.ID,
		Retry:     m.Retry,
		Anomalies: cloneAnomalies(m.Anomalies),
	}
}
