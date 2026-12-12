package grpc

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
)

// dupControlHeaders is the duplicated control-header block shared
// verbatim with the gRPC-Web twin of this test
// (internal/layer/grpcweb/duplicate_control_headers_test.go): the same
// wire must produce the same Start fields and the same anomaly Detail on
// both paths. Ordinary metadata duplicates (x-md) are not flagged.
var dupControlHeaders = []envelope.KeyValue{
	{Name: "grpc-timeout", Value: "5S"},
	{Name: "grpc-encoding", Value: "identity"},
	{Name: "grpc-accept-encoding", Value: "deflate"},
	{Name: "x-md", Value: "a"},
	{Name: "Grpc-Timeout", Value: "7S"},
	{Name: "grpc-encoding", Value: "gzip"},
	{Name: "grpc-accept-encoding", Value: "gzip,identity"},
	{Name: "x-md", Value: "b"},
}

const dupControlDetail = `grpc-timeout=["5S","7S"]; grpc-encoding=["identity","gzip"]; grpc-accept-encoding=["deflate","gzip,identity"]`

// nextNative drives one HEADERS (+ optional DATA) event through a native
// gRPC Channel and returns the emitted envelopes.
func nextNative(t *testing.T, dir envelope.Direction, headers []envelope.KeyValue, data []byte) []*envelope.Envelope {
	t.Helper()
	stub := newStubInner("stream-1")
	role := RoleServer
	hdr := &http2.H2HeadersEvent{Headers: headers}
	if dir == envelope.Send {
		hdr.Method, hdr.Scheme, hdr.Authority, hdr.Path = "POST", "https", "api.example.com", "/svc.S/M"
	} else {
		role = RoleClient
		hdr.Status = 200
	}
	stub.pushHeaders(dir, []byte("HPACK"), hdr)
	n := 1
	if data != nil {
		stub.pushData(dir, data, false)
		n = 2
	}
	ch := Wrap(stub, nil, role)
	t.Cleanup(func() { ch.Close() })
	out := make([]*envelope.Envelope, 0, n)
	for i := 0; i < n; i++ {
		env, err := ch.Next(context.Background())
		if err != nil {
			t.Fatalf("Next[%d]: %v", i, err)
		}
		out = append(out, env)
	}
	return out
}

func dupAnomalies(sm *envelope.GRPCStartMessage) []envelope.Anomaly {
	var out []envelope.Anomaly
	for _, a := range sm.Anomalies {
		if a.Type == envelope.AnomalyGRPCDuplicateControlHeader {
			out = append(out, a)
		}
	}
	return out
}

// TestChannel_DuplicateControlHeaders: duplicated grpc-* control headers
// resolve to the LAST occurrence, a duplicated content-type to the FIRST
// (the value dispatch routed on), and the Start carries exactly one
// GRPCDuplicateControlHeader anomaly — on both directions.
func TestChannel_DuplicateControlHeaders(t *testing.T) {
	t.Parallel()
	ct := envelope.KeyValue{Name: "content-type", Value: "application/grpc"}
	tests := []struct {
		name            string
		dir             envelope.Direction
		headers         []envelope.KeyValue
		wantContentType string
		wantTimeout     time.Duration
		wantRawTimeout  string
		wantEncoding    string
		wantRawAccept   string
		wantAccept      []string
		wantDetail      string // "" = no anomaly
		wantMetadata    []envelope.KeyValue
	}{
		{
			name:            "request_grpc_headers_last_wins",
			dir:             envelope.Send,
			headers:         append([]envelope.KeyValue{ct}, dupControlHeaders...),
			wantContentType: "application/grpc",
			wantTimeout:     7 * time.Second,
			wantRawTimeout:  "7S",
			wantEncoding:    "gzip",
			wantRawAccept:   "gzip,identity",
			wantAccept:      []string{"gzip", "identity"},
			wantDetail:      dupControlDetail,
			wantMetadata:    []envelope.KeyValue{{Name: "x-md", Value: "a"}, {Name: "x-md", Value: "b"}},
		},
		{
			name:            "response_grpc_headers_last_wins",
			dir:             envelope.Receive,
			headers:         append([]envelope.KeyValue{ct}, dupControlHeaders...),
			wantContentType: "application/grpc",
			wantTimeout:     7 * time.Second,
			wantRawTimeout:  "7S",
			wantEncoding:    "gzip",
			wantRawAccept:   "gzip,identity",
			wantAccept:      []string{"gzip", "identity"},
			wantDetail:      dupControlDetail,
			wantMetadata:    []envelope.KeyValue{{Name: "x-md", Value: "a"}, {Name: "x-md", Value: "b"}},
		},
		{
			name: "request_content_type_first_wins",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "Content-Type", Value: "application/grpc+json"},
			},
			wantContentType: "application/grpc",
			wantDetail:      `content-type=["application/grpc","application/grpc+json"]`,
		},
		{
			name: "single_control_headers_no_anomaly",
			dir:  envelope.Send,
			headers: []envelope.KeyValue{
				ct,
				{Name: "grpc-timeout", Value: "5S"},
				{Name: "grpc-encoding", Value: "gzip"},
				{Name: "x-md", Value: "a"},
				{Name: "x-md", Value: "b"},
			},
			wantContentType: "application/grpc",
			wantTimeout:     5 * time.Second,
			wantRawTimeout:  "5S",
			wantEncoding:    "gzip",
			wantMetadata:    []envelope.KeyValue{{Name: "x-md", Value: "a"}, {Name: "x-md", Value: "b"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			envs := nextNative(t, tt.dir, tt.headers, nil)
			sm, ok := envs[0].Message.(*envelope.GRPCStartMessage)
			if !ok {
				t.Fatalf("Next = %T, want *GRPCStartMessage", envs[0].Message)
			}
			if sm.ContentType != tt.wantContentType {
				t.Errorf("ContentType = %q, want %q", sm.ContentType, tt.wantContentType)
			}
			if sm.Timeout != tt.wantTimeout || sm.RawTimeout != tt.wantRawTimeout {
				t.Errorf("Timeout/RawTimeout = %v/%q, want %v/%q", sm.Timeout, sm.RawTimeout, tt.wantTimeout, tt.wantRawTimeout)
			}
			if sm.Encoding != tt.wantEncoding {
				t.Errorf("Encoding = %q, want %q", sm.Encoding, tt.wantEncoding)
			}
			if sm.RawAcceptEncoding != tt.wantRawAccept || !reflect.DeepEqual(sm.AcceptEncoding, tt.wantAccept) {
				t.Errorf("AcceptEncoding/Raw = %v/%q, want %v/%q", sm.AcceptEncoding, sm.RawAcceptEncoding, tt.wantAccept, tt.wantRawAccept)
			}
			if !reflect.DeepEqual(sm.Metadata, tt.wantMetadata) {
				t.Errorf("Metadata = %v, want %v", sm.Metadata, tt.wantMetadata)
			}
			got := dupAnomalies(sm)
			if tt.wantDetail == "" {
				if len(got) != 0 {
					t.Errorf("duplicate anomalies = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("duplicate anomalies = %+v, want exactly one", got)
			}
			if got[0].Detail != tt.wantDetail {
				t.Errorf("Detail = %q, want %q", got[0].Detail, tt.wantDetail)
			}
		})
	}
}

// TestChannel_DuplicateGRPCEncodingDrivesDecompression: the decompression
// codec follows the same (last) grpc-encoding occurrence the Start shows,
// so a gzip LPM after "identity, gzip" decodes.
func TestChannel_DuplicateGRPCEncodingDrivesDecompression(t *testing.T) {
	t.Parallel()
	for _, dir := range []envelope.Direction{envelope.Send, envelope.Receive} {
		t.Run(dir.String(), func(t *testing.T) {
			t.Parallel()
			original := []byte("compressed body")
			headers := append([]envelope.KeyValue{{Name: "content-type", Value: "application/grpc"}}, dupControlHeaders...)
			envs := nextNative(t, dir, headers, makeLPM(true, gzipCompress(t, original)))
			dm, ok := envs[1].Message.(*envelope.GRPCDataMessage)
			if !ok {
				t.Fatalf("envs[1] = %T, want *GRPCDataMessage", envs[1].Message)
			}
			if string(dm.Payload) != string(original) {
				t.Errorf("Payload = %q, want %q (gzip-decoded)", dm.Payload, original)
			}
		})
	}
}

// TestChannel_GRPCEncodingKeptVerbatim: Start.Encoding is the grpc-encoding
// value exactly as observed (no whitespace trimming), matching the
// gRPC-Web Layer (internal/layer/grpcweb twin of this test), while the
// codec lookup still tolerates the surrounding whitespace.
func TestChannel_GRPCEncodingKeptVerbatim(t *testing.T) {
	t.Parallel()
	original := []byte("compressed body")
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc"},
		{Name: "grpc-encoding", Value: "gzip "},
	}
	envs := nextNative(t, envelope.Send, headers, makeLPM(true, gzipCompress(t, original)))
	sm, ok := envs[0].Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("envs[0] = %T, want *GRPCStartMessage", envs[0].Message)
	}
	if sm.Encoding != "gzip " {
		t.Errorf("Encoding = %q, want %q (wire value, untrimmed)", sm.Encoding, "gzip ")
	}
	dm, ok := envs[1].Message.(*envelope.GRPCDataMessage)
	if !ok {
		t.Fatalf("envs[1] = %T, want *GRPCDataMessage", envs[1].Message)
	}
	if string(dm.Payload) != string(original) {
		t.Errorf("Payload = %q, want %q (gzip-decoded)", dm.Payload, original)
	}
}
