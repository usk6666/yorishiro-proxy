package grpcweb

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// dupControlHeaders is the duplicated control-header block shared
// verbatim with the native gRPC twin of this test
// (internal/layer/grpc/duplicate_control_headers_test.go): the same wire
// must produce the same Start fields and the same anomaly Detail on both
// paths. refillFromHTTPMessage serves HTTP/1.x and HTTP/2, so the
// HTTPMessage-driven test covers both transports.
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

// drainGRPCWeb runs one HTTPMessage through a gRPC-Web Channel.
func drainGRPCWeb(t *testing.T, request bool, headers []envelope.KeyValue, body []byte) []*envelope.Envelope {
	t.Helper()
	var in *envelope.Envelope
	role := RoleClient
	if request {
		in = requestEnv(headers, body, "/svc.S/M", "")
		role = RoleServer
	} else {
		in = responseEnv(headers, body, 200, "OK")
	}
	ch := Wrap(newMockChannel(in.StreamID, in), role)
	t.Cleanup(func() { ch.Close() })
	return drainEnvelopes(t, ch, 16)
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
// (the value dispatch routed on and the one base64 detection uses), and
// the Start carries exactly one GRPCDuplicateControlHeader anomaly — on
// both directions.
func TestChannel_DuplicateControlHeaders(t *testing.T) {
	ct := envelope.KeyValue{Name: "content-type", Value: "application/grpc-web+proto"}
	reqBody := EncodeFrame(false, false, []byte("ping"))
	tests := []struct {
		name            string
		request         bool
		headers         []envelope.KeyValue
		body            []byte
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
			request:         true,
			headers:         append([]envelope.KeyValue{ct}, dupControlHeaders...),
			body:            reqBody,
			wantContentType: "application/grpc-web+proto",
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
			headers:         append([]envelope.KeyValue{ct}, dupControlHeaders...),
			body:            validResponseBody(),
			wantContentType: "application/grpc-web+proto",
			wantTimeout:     7 * time.Second,
			wantRawTimeout:  "7S",
			wantEncoding:    "gzip",
			wantRawAccept:   "gzip,identity",
			wantAccept:      []string{"gzip", "identity"},
			wantDetail:      dupControlDetail,
			wantMetadata:    []envelope.KeyValue{{Name: "x-md", Value: "a"}, {Name: "x-md", Value: "b"}},
		},
		{
			name:    "request_content_type_first_wins",
			request: true,
			headers: []envelope.KeyValue{
				{Name: "content-type", Value: "application/grpc-web+proto"},
				{Name: "Content-Type", Value: "application/grpc-web-text+proto"},
			},
			body:            reqBody,
			wantContentType: "application/grpc-web+proto",
			wantDetail:      `content-type=["application/grpc-web+proto","application/grpc-web-text+proto"]`,
		},
		{
			name:    "single_control_headers_no_anomaly",
			request: true,
			headers: []envelope.KeyValue{
				ct,
				{Name: "grpc-timeout", Value: "5S"},
				{Name: "grpc-encoding", Value: "gzip"},
				{Name: "x-md", Value: "a"},
				{Name: "x-md", Value: "b"},
			},
			body:            reqBody,
			wantContentType: "application/grpc-web+proto",
			wantTimeout:     5 * time.Second,
			wantRawTimeout:  "5S",
			wantEncoding:    "gzip",
			wantMetadata:    []envelope.KeyValue{{Name: "x-md", Value: "a"}, {Name: "x-md", Value: "b"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sm := startOf(t, drainGRPCWeb(t, tt.request, tt.headers, tt.body))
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
// so a gzip LPM after "identity, gzip" decodes — as on the native path.
func TestChannel_DuplicateGRPCEncodingDrivesDecompression(t *testing.T) {
	original := []byte("compressed body")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(original); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	headers := append([]envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web+proto"}}, dupControlHeaders...)
	for _, request := range []bool{true, false} {
		name := "response"
		body := append([]byte{}, EncodeFrame(false, true, gz.Bytes())...)
		if request {
			name = "request"
		} else {
			body = append(body, EncodeFrame(true, false, []byte("grpc-status: 0\r\n"))...)
		}
		t.Run(name, func(t *testing.T) {
			envs := drainGRPCWeb(t, request, headers, body)
			if len(envs) < 2 {
				t.Fatalf("got %d envelopes, want Start+Data", len(envs))
			}
			dm, ok := envs[1].Message.(*envelope.GRPCDataMessage)
			if !ok {
				t.Fatalf("envs[1] = %T, want *GRPCDataMessage", envs[1].Message)
			}
			if !bytes.Equal(dm.Payload, original) {
				t.Errorf("Payload = %q, want %q (gzip-decoded)", dm.Payload, original)
			}
		})
	}
}

// TestChannel_GRPCEncodingKeptVerbatim: Start.Encoding is the grpc-encoding
// value exactly as observed (no whitespace trimming), matching the native
// gRPC Layer (internal/layer/grpc twin of this test), while the codec
// lookup still tolerates the surrounding whitespace. An HTTP/2 carrier can
// deliver "gzip " untrimmed; HTTP/1.x already strips OWS at parse time.
func TestChannel_GRPCEncodingKeptVerbatim(t *testing.T) {
	original := []byte("compressed body")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(original); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "grpc-encoding", Value: "gzip "},
	}
	envs := drainGRPCWeb(t, true, headers, EncodeFrame(false, true, gz.Bytes()))
	if len(envs) < 2 {
		t.Fatalf("got %d envelopes, want Start+Data", len(envs))
	}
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
	if !bytes.Equal(dm.Payload, original) {
		t.Errorf("Payload = %q, want %q (gzip-decoded)", dm.Payload, original)
	}
}

// TestChannel_TrailersOnlyDuplicateEndFieldsResolveLast: on a
// trailers-only response, duplicated grpc-status / grpc-message /
// grpc-status-details-bin headers all resolve to their LAST occurrence,
// as the trailer-frame path and the native gRPC Layer do, so the recorded
// End never mixes fields from different occurrences (USK-1460 review
// F-2 / S-1).
func TestChannel_TrailersOnlyDuplicateEndFieldsResolveLast(t *testing.T) {
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "grpc-status", Value: "5"},
		{Name: "grpc-message", Value: "first"},
		{Name: "grpc-status-details-bin", Value: encodeBinHeader([]byte{0x01})},
		{Name: "Grpc-Status", Value: "7"},
		{Name: "Grpc-Message", Value: "last"},
		{Name: "Grpc-Status-Details-Bin", Value: encodeBinHeader([]byte{0x02})},
	}
	envs := drainGRPCWeb(t, false, headers, nil)
	var end *envelope.GRPCEndMessage
	for _, e := range envs {
		if m, ok := e.Message.(*envelope.GRPCEndMessage); ok {
			end = m
		}
	}
	if end == nil {
		t.Fatalf("no GRPCEndMessage among %d envelopes", len(envs))
	}
	if end.Status != 7 {
		t.Errorf("Status = %d, want 7 (last occurrence)", end.Status)
	}
	if end.Message != "last" {
		t.Errorf("Message = %q, want %q (last occurrence)", end.Message, "last")
	}
	if !bytes.Equal(end.StatusDetails, []byte{0x02}) {
		t.Errorf("StatusDetails = %x, want 02 (last occurrence)", end.StatusDetails)
	}
}
