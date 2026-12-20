package grpcweb

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// This file mirrors the trailer-block half of
// internal/layer/grpc/header_layout.go (observedTrailers, trailerKVsFor,
// snapshotEnd, endTrailersEdited) and that Layer's decodeBinHeader /
// encodeBinHeader / parseGRPCStatus (USK-1460). The copies are deliberate:
// the wire forms differ (an HPACK trailer block versus a text trailer frame
// whose grpc-message gRPC-Web keeps as raw text) and there are only two
// users (Principle 2 / rule of three).

// observedTrailers is a trailer frame as the Layer received it, plus the
// End it parsed from it. refillFromHTTPMessage attaches it to the End's
// Opaque so the opposite-side Send and EncodeWireBytes can relay the
// observed frame, or project an End edit onto it in place, instead of
// rebuilding it from the parsed End.
type observedTrailers struct {
	// kvs is the frame's entries (ParseResult.TrailerKVs) in wire order,
	// with observed names, raw values and duplicates.
	kvs []envelope.KeyValue
	// baseline snapshots the End the Layer emitted for kvs, so an edit is
	// detected against it (snapshotEnd).
	baseline *envelope.GRPCEndMessage
}

// trailerKVsFor returns the outbound trailer entries for m, an End that
// carries this observed frame:
//
//   - untouched End: kvs exactly — names, values, order and duplicates.
//     Values the Layer could not parse (grpc-status "abc", undecodable
//     grpc-status-details-bin) reach the peer as observed.
//   - Status / Message / StatusDetails edited: withEndStatusInHeaders
//     rewrites only that field's entries in place (every duplicate), drops
//     them when the field was cleared, and appends a lowercase entry for a
//     value the wire never carried. Edits are detected against the parsed
//     baseline, so set_status 0 on an observed "abc" (parsed 0) relays
//     "abc".
//   - Trailers edited: no Step produces this today. The edit cannot be
//     anchored in kvs, so the frame is rebuilt from m (buildEndTrailerKVs),
//     minus the leading grpc-status when none was observed and Status was
//     not edited.
func (o *observedTrailers) trailerKVsFor(m *envelope.GRPCEndMessage) []envelope.KeyValue {
	if endTrailersEdited(m, o.baseline) {
		out := buildEndTrailerKVs(m)
		if m.Status == o.baseline.Status && !headerHas(o.kvs, "grpc-status") {
			out = out[1:] // buildEndTrailerKVs emits grpc-status first
		}
		return out
	}
	return withEndStatusInHeaders(slices.Clone(o.kvs), m, o.baseline)
}

// trailerPayloadFor returns the trailer frame payload for the End m on
// env: the observed frame (with any edit projected in place) when env still
// carries this Layer's Opaque from a parsed trailer frame, otherwise a
// payload rebuilt from m's fields. Only the End's own Opaque is consulted:
// an End without it (Envelope.Clone, a plugin RESPOND_GRPC, a Safety
// terminator) is rebuilt. The send path (trailerFrameBytes) and the
// modified-variant encoder (EncodeWireBytes) both use it, so the recorded
// variant equals the wire.
//
// Lines the Layer writes are "name: value\r\n": an edited frame loses an
// observed bare "\n" line ending or a missing space after the colon on its
// other lines too; an untouched frame is relayed from env.Raw instead.
func trailerPayloadFor(env *envelope.Envelope, m *envelope.GRPCEndMessage) []byte {
	if o, ok := env.Opaque.(*opaqueGRPCWeb); ok && o.trailers != nil {
		return encodeTrailerKVs(o.trailers.trailerKVsFor(m))
	}
	return encodeTrailerPayload(m)
}

// snapshotEnd copies the fields of m an edit can change, for the
// observedTrailers baseline.
func snapshotEnd(m *envelope.GRPCEndMessage) *envelope.GRPCEndMessage {
	return &envelope.GRPCEndMessage{
		Status:        m.Status,
		Message:       m.Message,
		StatusDetails: bytes.Clone(m.StatusDetails),
		Trailers:      slices.Clone(m.Trailers),
	}
}

// endTrailersEdited reports whether m's trailer metadata differs from the
// baseline the Layer emitted. nil and empty compare equal.
func endTrailersEdited(m, baseline *envelope.GRPCEndMessage) bool {
	if len(m.Trailers) == 0 && len(baseline.Trailers) == 0 {
		return false
	}
	return !slices.Equal(m.Trailers, baseline.Trailers)
}

// buildEndFromTrailerKVs parses a trailer frame's entries into a
// GRPCEndMessage: grpc-status / grpc-message / grpc-status-details-bin are
// extracted (the last occurrence of each wins), the rest stay on Trailers
// in wire order with duplicates. grpc-message is kept as raw text.
// StatusDetails is the decoded protobuf (decodeBinHeader). A grpc-status
// that is not a decimal uint32 leaves Status 0 and stamps
// AnomalyGRPCInvalidStatus.
func buildEndFromTrailerKVs(kvs []envelope.KeyValue) *envelope.GRPCEndMessage {
	end := &envelope.GRPCEndMessage{}
	statusValue, statusValid := "", true
	for _, kv := range kvs {
		switch strings.ToLower(kv.Name) {
		case "grpc-status":
			end.Status, statusValid = parseGRPCStatus(kv.Value)
			statusValue = kv.Value
		case "grpc-message":
			end.Message = kv.Value
		case "grpc-status-details-bin":
			end.StatusDetails = decodeBinHeader(kv.Value)
		default:
			end.Trailers = append(end.Trailers, kv)
		}
	}
	if !statusValid {
		end.Anomalies = append(end.Anomalies, envelope.GRPCInvalidStatusAnomaly(statusValue))
	}
	return end
}

// buildEndTrailerKVs renders m's fields as trailer entries in the
// conventional order: grpc-status, grpc-message, grpc-status-details-bin
// (base64), then the remaining trailers.
func buildEndTrailerKVs(m *envelope.GRPCEndMessage) []envelope.KeyValue {
	out := make([]envelope.KeyValue, 0, len(m.Trailers)+3)
	out = append(out, envelope.KeyValue{Name: "grpc-status", Value: strconv.FormatUint(uint64(m.Status), 10)})
	if m.Message != "" {
		out = append(out, envelope.KeyValue{Name: "grpc-message", Value: m.Message})
	}
	if len(m.StatusDetails) > 0 {
		out = append(out, envelope.KeyValue{Name: "grpc-status-details-bin", Value: encodeBinHeader(m.StatusDetails)})
	}
	for _, kv := range m.Trailers {
		if !isEndStripName(kv.Name) {
			out = append(out, kv)
		}
	}
	return out
}

// encodeTrailerPayload serializes m's fields into the embedded trailer
// frame text format, for an End that carries no observed frame.
func encodeTrailerPayload(m *envelope.GRPCEndMessage) []byte {
	return encodeTrailerKVs(buildEndTrailerKVs(m))
}

// encodeTrailerKVs serializes kvs as "name: value\r\n" lines.
func encodeTrailerKVs(kvs []envelope.KeyValue) []byte {
	var buf bytes.Buffer
	for _, kv := range kvs {
		buf.WriteString(kv.Name)
		buf.WriteString(": ")
		buf.WriteString(kv.Value)
		buf.WriteString("\r\n")
	}
	return buf.Bytes()
}

// parseGRPCStatus parses a decimal uint32 status code, ignoring
// surrounding whitespace. ok is false — and the code 0 — when v is empty
// or not a decimal uint32; the caller flags it rather than reading it as
// OK.
func parseGRPCStatus(v string) (code uint32, ok bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// binHeaderEncodings are the base64 forms decodeBinHeader accepts, tried
// in order: standard base64 padded or not, and the URL alphabet some peers
// send.
var binHeaderEncodings = []*base64.Encoding{
	base64.StdEncoding,
	base64.RawStdEncoding,
	base64.RawURLEncoding,
	base64.URLEncoding,
}

// decodeBinHeader decodes a grpc-status-details-bin value in any of
// binHeaderEncodings. Returns nil when no form decodes it (malformed
// peer); the observed value still reaches the wire through the relayed
// trailer frame or headers.
func decodeBinHeader(v string) []byte {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	for _, enc := range binHeaderEncodings {
		if out, err := enc.DecodeString(v); err == nil {
			return out
		}
	}
	return nil
}

// encodeBinHeader encodes bytes for grpc-status-details-bin as unpadded
// standard base64, the form grpc-go writes. Used only where the Layer
// writes a value of its own: an edited or rebuilt End.
func encodeBinHeader(b []byte) string {
	return base64.RawStdEncoding.EncodeToString(b)
}
