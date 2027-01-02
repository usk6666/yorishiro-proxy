// Package http2 implements the HTTP/2 Layer for RFC-001.
//
// One Layer corresponds to one TCP connection (or one TLS session over one
// TCP connection). One Channel corresponds to one HTTP/2 stream initiated
// by either endpoint.
//
// # Architecture
//
// The Layer owns a frame.Reader and a frame.Writer. A single reader goroutine
// reads frames sequentially and dispatches them to per-stream assembler state
// stored in a connection-scoped map. A single writer goroutine reads write
// requests from a queue and serializes them to the wire. This single-writer
// design satisfies the HPACK encoder's sequential-encoding requirement (RFC
// 7541 §4.1) and avoids mid-frame interleaving.
//
// HPACK decoding happens in the reader goroutine; HPACK encoding happens in
// the writer goroutine. Neither codec is shared between goroutines.
//
// # Channel semantics
//
// A Channel does NOT assume request/response pairing. Sequence is event-order,
// numbered from 0. For client-initiated streams the typical event order is
// (Send request, Receive response).
//
// # Endpoints model
//
// The Layer treats each side as an independent endpoint. Settings sent by
// the peer are applied locally but never forwarded; settings we send to the
// peer reflect our local configuration only. PING/PRIORITY are handled
// locally — no upper layer sees these as control envelopes.
// PUSH_PROMISE is rejected at the reader as a connection-level
// PROTOCOL_ERROR per RFC 9113 §6.5.2: ClientRole layers advertise
// SETTINGS_ENABLE_PUSH=0 (USK-820), so any peer-sent PUSH_PROMISE
// violates the negotiated setting. ServerRole layers omit
// SETTINGS_ENABLE_PUSH from the initial SETTINGS frame entirely per
// RFC 9113 §7.2.2 ("Servers MUST NOT explicitly set this value"),
// which strict h2 clients otherwise reject with GOAWAY(PROTOCOL_ERROR)
// (USK-825). HTTP/2 server-push recording was retired in USK-823.
//
// # Wire fidelity
//
// All wire bytes are preserved in Envelope.Raw. Cookie headers are recorded
// as separate KeyValue entries (no folding). HTTP/1-only headers (Connection,
// Keep-Alive, Proxy-Connection, Transfer-Encoding, Upgrade, TE other than
// "te: trailers") are kept on the message with an H2ConnectionSpecificHeader
// anomaly attached. Uppercase header names are kept verbatim with an
// H2UppercaseHeaderName anomaly. Pseudo-header order anomalies and duplicates
// are flagged via H2PseudoHeaderAfterRegular and H2DuplicatePseudoHeader.
//
// # Body buffering
//
// DATA frames are fully aggregated into a reference-counted BodyBuffer
// before the envelope is yielded to the consumer (RFC-001 §9.1 OQ#1
// RESOLVED). The buffer starts in memory and promotes to a temp file once
// the cumulative body size crosses BodySpillThreshold (default 10 MiB).
// Total size is capped by MaxBodySize (default 254 MiB); exceeding the cap
// is surfaced as a *layer.StreamError with Code=ErrorInternalError and the
// reader emits RST_STREAM(INTERNAL_ERROR) for the offending stream.
//
// Trailers are preserved uniformly regardless of body size: the
// asmCollectingTrailers branch runs after the body has been drained into
// the BodyBuffer, so msg.Trailers is always populated when the peer sends
// a HEADERS-after-DATA block with END_STREAM.
//
// # Flow control
//
// Connection-level credit is counted for every DATA frame as it arrives,
// so no consumer can hold back the connection window (RFC-001 §9.1 point
// 2). When the connection-level WINDOW_UPDATE carrying it is written
// follows the browser the ClientRole fingerprint claims (USK-1417,
// connCreditPolicyFor): Firefox once 4 MiB is unacknowledged, chrome /
// edge and the historical default (none included) once more than half the
// connection window is unacknowledged or 5 s passed since the last one
// (Chromium's rule); a ServerRole Layer
// writes one for every arrival. Stream-level WINDOW_UPDATE follows consumer reads
// (point 3, USK-1399): each stream queues its events without ever
// blocking the frame reader, and its credit is returned as the consumer
// takes events (Channel.Next, or the detach drain once the detached
// reader has the bytes), batched at half the local InitialWindowSize. A
// stalled consumer therefore stalls only its own stream, and its queue is
// bounded by the advertised stream window: DATA beyond it resets the
// stream with FLOW_CONTROL_ERROR. Flow control bounds DATA by bytes, not
// by frame count, and does not bound header blocks, so an unread queue
// that reaches max(1024, window/1024) events (every event counts, small
// DATA frames included) or window bytes of header blocks is reset with
// ENHANCE_YOUR_CALM — a bound a compliant peer can reach when the
// stream's consumer is held. The writer raises the local receive window
// before writing the WINDOW_UPDATE that grants it.
package http2
