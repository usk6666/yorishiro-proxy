package grpcweb

import (
	"fmt"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// ParseTrailers parses the payload of a gRPC-Web embedded trailer frame.
// The payload is expected to contain key-value pairs in HTTP header format:
//
//	grpc-status: 0\r\n
//	grpc-message: OK\r\n
//
// Keys are preserved in their original casing. If duplicate keys exist,
// the last value wins. The ordered form, with duplicates kept, is
// ParseResult.TrailerKVs (parseTrailerKVs).
//
// Returns an error if the trailer payload is malformed (e.g., a line
// without a colon separator).
func ParseTrailers(payload []byte) (map[string]string, error) {
	kvs, err := parseTrailerKVs(payload)
	return trailerMap(kvs), err
}

// trailerMap folds kvs into ParseTrailers' map form (last value wins).
func trailerMap(kvs []envelope.KeyValue) map[string]string {
	trailers := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		trailers[kv.Name] = kv.Value
	}
	return trailers
}

// parseTrailerKVs parses a trailer frame payload into its entries in wire
// order, with observed name casing and duplicates kept (USK-1460). Lines
// end in "\r\n" or "\n"; empty lines are skipped; a value has its leading
// spaces trimmed. A line without a colon stops the parse with an error,
// returning the entries before it.
func parseTrailerKVs(payload []byte) ([]envelope.KeyValue, error) {
	text := string(payload)
	// Normalize line endings: trailers use \r\n but handle \n as well.
	text = strings.ReplaceAll(text, "\r\n", "\n")
	// Remove trailing newline to avoid empty split element.
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil, nil
	}

	lines := strings.Split(text, "\n")
	kvs := make([]envelope.KeyValue, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			return kvs, fmt.Errorf("malformed grpc-web trailer line: %q", line)
		}
		kvs = append(kvs, envelope.KeyValue{
			Name:  line[:idx],
			Value: strings.TrimLeft(line[idx+1:], " "),
		})
	}
	return kvs, nil
}
