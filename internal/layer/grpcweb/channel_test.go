package grpcweb

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/usk6666/yorishiro-proxy/internal/config"
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
)

// mockChannel is a programmable layer.Channel used to drive both the
// http1-style (single envelope, then EOF) and aggregator-style (multiple
// envelopes) inner Channels.
type mockChannel struct {
	streamID string

	mu      sync.Mutex
	queue   []*envelope.Envelope // envelopes Next will return in order
	queErr  []error              // optional terminal error after queue drains (one entry)
	sent    []*envelope.Envelope // captures Send calls
	sendErr error

	closed   bool
	doneCh   chan struct{}
	doneOnce sync.Once
}

func newMockChannel(streamID string, queue ...*envelope.Envelope) *mockChannel {
	return &mockChannel{
		streamID: streamID,
		queue:    queue,
		doneCh:   make(chan struct{}),
	}
}

func (m *mockChannel) StreamID() string { return m.streamID }
func (m *mockChannel) Next(ctx context.Context) (*envelope.Envelope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		if len(m.queErr) > 0 {
			err := m.queErr[0]
			m.queErr = m.queErr[1:]
			return nil, err
		}
		return nil, io.EOF
	}
	out := m.queue[0]
	m.queue = m.queue[1:]
	return out, nil
}

func (m *mockChannel) Send(ctx context.Context, env *envelope.Envelope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sendErr != nil {
		return m.sendErr
	}
	m.sent = append(m.sent, env)
	return nil
}

func (m *mockChannel) Close() error {
	m.doneOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.doneCh)
	})
	return nil
}

func (m *mockChannel) Closed() <-chan struct{} { return m.doneCh }

func (m *mockChannel) Err() error { return nil }

// --- Helpers ---

func mustHTTPRequestEnv(streamID string, headers []envelope.KeyValue, body []byte, path string) *envelope.Envelope {
	return &envelope.Envelope{
		StreamID:  streamID,
		Sequence:  0,
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method:  "POST",
			Path:    path,
			Headers: headers,
			Body:    body,
		},
	}
}

func mustHTTPResponseEnv(streamID string, headers []envelope.KeyValue, body []byte, status int) *envelope.Envelope {
	return &envelope.Envelope{
		StreamID:  streamID,
		Sequence:  0,
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Status:       status,
			StatusReason: "OK",
			Headers:      headers,
			Body:         body,
		},
	}
}

// drainEnvelopes pulls envelopes via Next until ctx-aware EOF is returned or
// max envelopes have been read.
func drainEnvelopes(t *testing.T, ch layer.Channel, max int) []*envelope.Envelope {
	t.Helper()
	out := []*envelope.Envelope{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < max; i++ {
		env, err := ch.Next(ctx)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("Next() error at i=%d: %v", i, err)
		}
		out = append(out, env)
	}
	return out
}

// --- Acceptance: round-trip over http1-style (single inbound HTTPMessage) ---

func TestRoundTrip_BinaryHTTP1Style(t *testing.T) {
	// Server-side: inner emits one Send-direction HTTPMessage (the request)
	// and then EOF. We verify Start + Data + End emission. The terminating
	// End is the synthesized D6 flush sentinel (USK-780): Status=0,
	// Trailers=nil, Raw=nil — gRPC-Web request bodies carry no trailer on
	// the wire, so the Layer manufactures the sentinel from the HTTPMessage
	// boundary so that the upstream-side RoleClient.Send receives the
	// flush signal.
	payload := []byte("hello-grpcweb")
	body := EncodeFrame(false, false, payload)

	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "x-custom-meta", Value: "abc"},
		{Name: ":authority", Value: "example.test"},
		{Name: "grpc-encoding", Value: "identity"},
		{Name: "grpc-accept-encoding", Value: "gzip, identity"},
		{Name: "grpc-timeout", Value: "5S"},
	}
	in := mustHTTPRequestEnv("s1", headers, body, "/pkg.Svc/Method")

	mock := newMockChannel("s1", in)
	ch := Wrap(mock, RoleServer)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 3 {
		t.Fatalf("got %d envelopes, want 3 (Start + 1 Data + Send-direction End)", len(envs))
	}

	start, ok := envs[0].Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("envs[0].Message = %T, want *GRPCStartMessage", envs[0].Message)
	}
	if start.Service != "pkg.Svc" || start.Method != "Method" {
		t.Errorf("Service/Method = %q/%q, want pkg.Svc/Method", start.Service, start.Method)
	}
	if start.ContentType != "application/grpc-web+proto" {
		t.Errorf("ContentType = %q", start.ContentType)
	}
	if start.Encoding != "identity" {
		t.Errorf("Encoding = %q", start.Encoding)
	}
	if got := strings.Join(start.AcceptEncoding, ","); got != "gzip,identity" {
		t.Errorf("AcceptEncoding = %v", start.AcceptEncoding)
	}
	if start.Timeout != 5*time.Second {
		t.Errorf("Timeout = %v, want 5s", start.Timeout)
	}
	// D7 strip: the four control headers + the pseudo-header should not be in Metadata
	if hasHeader(start.Metadata, "content-type") ||
		hasHeader(start.Metadata, "grpc-encoding") ||
		hasHeader(start.Metadata, "grpc-accept-encoding") ||
		hasHeader(start.Metadata, "grpc-timeout") ||
		hasHeader(start.Metadata, ":authority") {
		t.Errorf("Metadata leaked stripped header: %v", start.Metadata)
	}
	// Custom metadata preserved with original casing/order.
	if !hasHeader(start.Metadata, "x-custom-meta") {
		t.Errorf("Metadata missing x-custom-meta: %v", start.Metadata)
	}

	// D8: emitted envelope.Protocol == ProtocolGRPCWeb
	if envs[0].Protocol != envelope.ProtocolGRPCWeb {
		t.Errorf("envs[0].Protocol = %q, want %q", envs[0].Protocol, envelope.ProtocolGRPCWeb)
	}
	// Message.Protocol() returns ProtocolGRPC (intentional asymmetry)
	if start.Protocol() != envelope.ProtocolGRPC {
		t.Errorf("start.Protocol() = %q, want %q", start.Protocol(), envelope.ProtocolGRPC)
	}

	// Direction propagated.
	if envs[0].Direction != envelope.Send {
		t.Errorf("envs[0].Direction = %v", envs[0].Direction)
	}
	// FlowID is fresh, Sequence monotonic.
	if envs[0].Sequence != 0 || envs[1].Sequence != 1 {
		t.Errorf("Sequence = %d,%d; want 0,1", envs[0].Sequence, envs[1].Sequence)
	}
	if envs[0].FlowID == envs[1].FlowID {
		t.Errorf("FlowID not unique: %q", envs[0].FlowID)
	}
	if envs[0].StreamID != "s1" {
		t.Errorf("StreamID = %q", envs[0].StreamID)
	}

	data, ok := envs[1].Message.(*envelope.GRPCDataMessage)
	if !ok {
		t.Fatalf("envs[1].Message = %T", envs[1].Message)
	}
	if !bytes.Equal(data.Payload, payload) {
		t.Errorf("Payload = %q, want %q", data.Payload, payload)
	}
	if data.Compressed {
		t.Errorf("Compressed = true, want false")
	}
	if data.Service != "pkg.Svc" {
		t.Errorf("data.Service = %q", data.Service)
	}
	// Raw is binary 5-byte prefix + payload.
	if !bytes.Equal(envs[1].Raw, body) {
		t.Errorf("Data Raw = %x, want %x", envs[1].Raw, body)
	}
	// Start envelope has no Raw (belongs to inner HTTPMessage).
	if len(envs[0].Raw) != 0 {
		t.Errorf("Start envelope Raw should be nil/empty, got %d bytes", len(envs[0].Raw))
	}

	// USK-780: synthesized Send-direction End sentinel. No wire trailer
	// existed for this request, so the End must carry no anomaly and
	// no Raw bytes — it is a Layer-internal flush marker.
	end, ok := envs[2].Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("envs[2].Message = %T, want *GRPCEndMessage", envs[2].Message)
	}
	if envs[2].Direction != envelope.Send {
		t.Errorf("End envelope Direction = %v, want Send", envs[2].Direction)
	}
	if len(envs[2].Raw) != 0 {
		t.Errorf("End envelope Raw should be nil/empty, got %d bytes", len(envs[2].Raw))
	}
	if end.Status != 0 {
		t.Errorf("end.Status = %d, want 0", end.Status)
	}
	if len(end.Anomalies) != 0 {
		t.Errorf("end.Anomalies = %v, want empty (spec-conformant request)", end.Anomalies)
	}
	if len(end.Trailers) != 0 {
		t.Errorf("end.Trailers = %v, want empty", end.Trailers)
	}
	if envs[2].Sequence != 2 {
		t.Errorf("End envelope Sequence = %d, want 2", envs[2].Sequence)
	}
}

// --- Acceptance: aggregator-style inner producing response with embedded trailer ---

func TestRoundTrip_BinaryAggregatorStyleResponse(t *testing.T) {
	payload := []byte("response-msg")
	trailer := []byte("grpc-status: 0\r\ngrpc-message: OK\r\n")

	body := append([]byte{}, EncodeFrame(false, false, payload)...)
	body = append(body, EncodeFrame(true, false, trailer)...)

	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "x-trace", Value: "abc-123"},
	}
	in := mustHTTPResponseEnv("s2", headers, body, 200)

	mock := newMockChannel("s2", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 3 {
		t.Fatalf("got %d envelopes, want 3 (Start+Data+End)", len(envs))
	}

	if _, ok := envs[0].Message.(*envelope.GRPCStartMessage); !ok {
		t.Fatalf("envs[0] = %T", envs[0].Message)
	}
	if _, ok := envs[1].Message.(*envelope.GRPCDataMessage); !ok {
		t.Fatalf("envs[1] = %T", envs[1].Message)
	}
	end, ok := envs[2].Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("envs[2] = %T", envs[2].Message)
	}
	if end.Status != 0 {
		t.Errorf("end.Status = %d, want 0", end.Status)
	}
	if end.Message != "OK" {
		t.Errorf("end.Message = %q, want OK", end.Message)
	}
	// All envelopes carry Direction=Receive (response side).
	for i, env := range envs {
		if env.Direction != envelope.Receive {
			t.Errorf("envs[%d].Direction = %v, want Receive", i, env.Direction)
		}
		if env.Protocol != envelope.ProtocolGRPCWeb {
			t.Errorf("envs[%d].Protocol = %q", i, env.Protocol)
		}
	}
}

// --- Acceptance: base64 wire round-trip ---

func TestRoundTrip_Base64Response(t *testing.T) {
	payload := []byte("base64-response")
	trailer := []byte("grpc-status: 0\r\n")

	binary := append([]byte{}, EncodeFrame(false, false, payload)...)
	binary = append(binary, EncodeFrame(true, false, trailer)...)
	body := EncodeBase64Body(binary)

	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web-text+proto"},
	}
	in := mustHTTPResponseEnv("s3", headers, body, 200)

	mock := newMockChannel("s3", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 3 {
		t.Fatalf("got %d envelopes, want 3", len(envs))
	}

	data := envs[1].Message.(*envelope.GRPCDataMessage)
	if !bytes.Equal(data.Payload, payload) {
		t.Errorf("Payload = %q", data.Payload)
	}
	// For base64 wire, Envelope.Raw is kept in its base64-encoded form.
	if len(envs[1].Raw) == 0 {
		t.Fatalf("Data Raw should be non-empty")
	}
	// Re-decoding the per-frame base64 Raw should give the binary frame
	// bytes for that message.
	rawBinary, err := decodeBase64(envs[1].Raw)
	if err != nil {
		t.Fatalf("decode per-frame base64 Raw: %v", err)
	}
	wantBinary := EncodeFrame(false, false, payload)
	if !bytes.Equal(rawBinary, wantBinary) {
		t.Errorf("base64-decoded Data Raw = %x, want %x", rawBinary, wantBinary)
	}
	// The trailer envelope's Raw is also base64-encoded.
	rawTrailer, err := decodeBase64(envs[2].Raw)
	if err != nil {
		t.Fatalf("decode trailer base64 Raw: %v", err)
	}
	wantTrailer := EncodeFrame(true, false, trailer)
	if !bytes.Equal(rawTrailer, wantTrailer) {
		t.Errorf("base64-decoded Trailer Raw = %x, want %x", rawTrailer, wantTrailer)
	}
}

// --- Empty-body request → Start only ---

func TestEmptyRequestBody_StartAndEnd(t *testing.T) {
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
	}
	in := mustHTTPRequestEnv("s4", headers, nil, "/svc/m")
	mock := newMockChannel("s4", in)
	ch := Wrap(mock, RoleServer)

	// USK-780: even with no body bytes the Layer still synthesizes the
	// Send-direction End sentinel from the HTTPMessage boundary so the
	// upstream-side RoleClient.Send observes a complete (Start, End) pair
	// and flushes the assembled (empty-body) HTTP request to the wire.
	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 2 {
		t.Fatalf("got %d envelopes, want 2 (Start + Send-direction End)", len(envs))
	}
	if _, ok := envs[0].Message.(*envelope.GRPCStartMessage); !ok {
		t.Fatalf("envs[0] = %T", envs[0].Message)
	}
	end, ok := envs[1].Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("envs[1] = %T, want *GRPCEndMessage", envs[1].Message)
	}
	if envs[1].Direction != envelope.Send {
		t.Errorf("End Direction = %v, want Send", envs[1].Direction)
	}
	if end.Status != 0 || len(end.Anomalies) != 0 || len(end.Trailers) != 0 {
		t.Errorf("End not clean: status=%d anomalies=%v trailers=%v",
			end.Status, end.Anomalies, end.Trailers)
	}
}

// --- Trailers-only response: Start + End, no Data ---

func TestTrailersOnlyResponse(t *testing.T) {
	trailer := []byte("grpc-status: 13\r\ngrpc-message: internal\r\n")
	body := EncodeFrame(true, false, trailer)
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
	}
	in := mustHTTPResponseEnv("s5", headers, body, 200)
	mock := newMockChannel("s5", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 2 {
		t.Fatalf("got %d envelopes, want 2 (Start + End)", len(envs))
	}
	end := envs[1].Message.(*envelope.GRPCEndMessage)
	if end.Status != 13 || end.Message != "internal" {
		t.Errorf("end status/message = %d/%q", end.Status, end.Message)
	}
}

// --- Compressed (gzip) round-trip ---

func TestGzipRoundTrip(t *testing.T) {
	original := []byte("compressed payload data")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(original); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	gw.Close()
	// Body has data + trailer so the test stays focused on gzip behavior
	// and is unaffected by the USK-660 missing-trailer anomaly path.
	body := append([]byte{}, EncodeFrame(false, true, gz.Bytes())...)
	body = append(body, EncodeFrame(true, false, []byte("grpc-status: 0\r\n"))...)

	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "grpc-encoding", Value: "gzip"},
	}
	in := mustHTTPResponseEnv("s6", headers, body, 200)
	mock := newMockChannel("s6", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 3 {
		t.Fatalf("got %d envelopes, want 3 (Start+Data+End)", len(envs))
	}
	data := envs[1].Message.(*envelope.GRPCDataMessage)
	if !data.Compressed {
		t.Errorf("Compressed flag not propagated")
	}
	if !bytes.Equal(data.Payload, original) {
		t.Errorf("Payload = %q, want %q (decompressed)", data.Payload, original)
	}
	if data.WireLength != uint32(len(gz.Bytes())) {
		t.Errorf("WireLength = %d, want %d", data.WireLength, len(gz.Bytes()))
	}
}

// --- Unsupported grpc-encoding produces StreamError ---

func TestUnsupportedEncoding_StreamError(t *testing.T) {
	body := EncodeFrame(false, true, []byte("\x00\x01\x02"))
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "grpc-encoding", Value: "snappy"},
	}
	in := mustHTTPResponseEnv("s7", headers, body, 200)
	mock := newMockChannel("s7", in)
	ch := Wrap(mock, RoleClient)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	for {
		_, err := ch.Next(ctx)
		if err == nil {
			continue
		}
		var se *layer.StreamError
		if !errors.As(err, &se) {
			t.Fatalf("err = %v, want *layer.StreamError", err)
		}
		if se.Code != layer.ErrorInternalError {
			t.Errorf("Code = %v, want ErrorInternalError", se.Code)
		}
		if !strings.Contains(se.Reason, "unsupported grpc-encoding") {
			t.Errorf("Reason = %q", se.Reason)
		}
		return
	}
}

// --- Inner emits non-HTTPMessage → StreamError(Protocol) ---

func TestNonHTTPMessageInner_StreamError(t *testing.T) {
	bad := &envelope.Envelope{
		StreamID:  "s8",
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolRaw,
		Message:   &envelope.RawMessage{Bytes: []byte("not http")},
	}
	mock := newMockChannel("s8", bad)
	ch := Wrap(mock, RoleClient)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, err := ch.Next(ctx)
	if err == nil {
		t.Fatal("Next() should have errored")
	}
	var se *layer.StreamError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v", err)
	}
	if se.Code != layer.ErrorProtocol {
		t.Errorf("Code = %v, want ErrorProtocol", se.Code)
	}
}

// --- LPM cap exceeded propagates as StreamError ---

func TestLPMCapExceeded(t *testing.T) {
	// Forge an LPM header claiming a length larger than MaxGRPCMessageSize
	// (MaxGRPCMessageSize+1, packed in 4-byte big-endian).
	// MaxGRPCMessageSize = 254 << 20.
	hdr := []byte{0x00, 0xFE, 0x00, 0x00, 0x01} // flags=0x00, length=0xFE000001 (way over cap)
	body := hdr
	headers := []envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web"}}
	in := mustHTTPResponseEnv("s9", headers, body, 200)
	mock := newMockChannel("s9", in)
	ch := Wrap(mock, RoleClient)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	_, _ = ch.Next(ctx) // Start
	_, err := ch.Next(ctx)
	// We expect an error somewhere along the emit (Start was emitted from
	// the queue first, so the second Next pulls again and the parse fails).
	// However the implementation parses up-front in refillFromHTTPMessage,
	// so the FIRST Next may already fail. Accept either ordering.
	if err == nil {
		// Try one more.
		_, err = ch.Next(ctx)
	}
	if err == nil {
		t.Fatal("expected StreamError for LPM cap exceeded")
	}
	var se *layer.StreamError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v", err)
	}
}

// --- Send-side D6: GRPCEndMessage(Send) sentinel triggers HTTPMessage assembly ---

func TestSend_RequestFlushSentinel(t *testing.T) {
	mock := newMockChannel("s10")
	ch := Wrap(mock, RoleClient)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// Caller pushes Start + Data + End(Send).
	startEnv := &envelope.Envelope{
		StreamID:  "s10",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPCWeb,
		Message: &envelope.GRPCStartMessage{
			Service:     "pkg.Svc",
			Method:      "Do",
			ContentType: "application/grpc-web+proto",
			Metadata:    []envelope.KeyValue{{Name: "x-token", Value: "foo"}},
		},
	}
	dataEnv := &envelope.Envelope{
		StreamID:  "s10",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPCWeb,
		Message: &envelope.GRPCDataMessage{
			Payload: []byte("payload-1"),
		},
	}
	endEnv := &envelope.Envelope{
		StreamID:  "s10",
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolGRPCWeb,
		Message:   &envelope.GRPCEndMessage{},
	}

	if err := ch.Send(ctx, startEnv); err != nil {
		t.Fatalf("Send(Start): %v", err)
	}
	if err := ch.Send(ctx, dataEnv); err != nil {
		t.Fatalf("Send(Data): %v", err)
	}
	// At this point inner.Send should NOT have been called yet.
	if got := len(mock.sent); got != 0 {
		t.Errorf("inner.Send fired prematurely: %d", got)
	}
	if err := ch.Send(ctx, endEnv); err != nil {
		t.Fatalf("Send(End): %v", err)
	}

	if got := len(mock.sent); got != 1 {
		t.Fatalf("inner.Send fired %d times, want 1", got)
	}
	out := mock.sent[0]
	hm, ok := out.Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("inner.Send Message = %T", out.Message)
	}
	if hm.Method != "POST" {
		t.Errorf("Method = %q, want POST", hm.Method)
	}
	if hm.Path != "/pkg.Svc/Do" {
		t.Errorf("Path = %q", hm.Path)
	}
	// Body should be a single LPM frame (no embedded trailer for request).
	if len(hm.Body) == 0 {
		t.Fatalf("Body empty")
	}
	res, err := DecodeBody(hm.Body, false)
	if err != nil {
		t.Fatalf("DecodeBody: %v", err)
	}
	if len(res.DataFrames) != 1 {
		t.Errorf("DataFrames = %d, want 1", len(res.DataFrames))
	}
	if res.TrailerFrame != nil {
		t.Errorf("Trailer should NOT be present in request body (D6)")
	}
	if !bytes.Equal(res.DataFrames[0].Payload, []byte("payload-1")) {
		t.Errorf("payload mismatch: %q", res.DataFrames[0].Payload)
	}
	// Headers should reconstitute content-type.
	gotCT := ""
	for _, kv := range hm.Headers {
		if strings.EqualFold(kv.Name, "content-type") {
			gotCT = kv.Value
		}
	}
	if gotCT != "application/grpc-web+proto" {
		t.Errorf("content-type header = %q", gotCT)
	}
}

// --- Send-side response with embedded trailer (RoleServer) ---

func TestSend_ResponseWithEmbeddedTrailer(t *testing.T) {
	mock := newMockChannel("s11")
	ch := Wrap(mock, RoleServer)
	ctx := context.Background()

	startEnv := &envelope.Envelope{
		StreamID:  "s11",
		Direction: envelope.Receive,
		Message: &envelope.GRPCStartMessage{
			ContentType: "application/grpc-web+proto",
		},
	}
	dataEnv := &envelope.Envelope{
		StreamID:  "s11",
		Direction: envelope.Receive,
		Message: &envelope.GRPCDataMessage{
			Payload: []byte("response-data"),
		},
	}
	endEnv := &envelope.Envelope{
		StreamID:  "s11",
		Direction: envelope.Receive,
		Message: &envelope.GRPCEndMessage{
			Status:  0,
			Message: "OK",
		},
	}

	if err := ch.Send(ctx, startEnv); err != nil {
		t.Fatalf("Send(Start): %v", err)
	}
	if err := ch.Send(ctx, dataEnv); err != nil {
		t.Fatalf("Send(Data): %v", err)
	}
	if err := ch.Send(ctx, endEnv); err != nil {
		t.Fatalf("Send(End): %v", err)
	}

	if got := len(mock.sent); got != 1 {
		t.Fatalf("inner.Send fired %d times, want 1", got)
	}
	hm := mock.sent[0].Message.(*envelope.HTTPMessage)
	res, err := DecodeBody(hm.Body, false)
	if err != nil {
		t.Fatalf("DecodeBody: %v", err)
	}
	if len(res.DataFrames) != 1 {
		t.Fatalf("DataFrames = %d", len(res.DataFrames))
	}
	if res.TrailerFrame == nil {
		t.Fatal("response body should contain embedded trailer")
	}
	if res.Trailers["grpc-status"] != "0" {
		t.Errorf("grpc-status = %q", res.Trailers["grpc-status"])
	}
	if res.Trailers["grpc-message"] != "OK" {
		t.Errorf("grpc-message = %q", res.Trailers["grpc-message"])
	}
}

// --- Send-side response in base64 wire form ---

func TestSend_ResponseBase64WireForm(t *testing.T) {
	mock := newMockChannel("s12")
	ch := Wrap(mock, RoleServer)
	ctx := context.Background()

	if err := ch.Send(ctx, &envelope.Envelope{
		StreamID:  "s12",
		Direction: envelope.Receive,
		Message: &envelope.GRPCStartMessage{
			ContentType: "application/grpc-web-text+proto",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ch.Send(ctx, &envelope.Envelope{
		StreamID:  "s12",
		Direction: envelope.Receive,
		Message:   &envelope.GRPCDataMessage{Payload: []byte("base64-data")},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ch.Send(ctx, &envelope.Envelope{
		StreamID:  "s12",
		Direction: envelope.Receive,
		Message:   &envelope.GRPCEndMessage{Status: 0},
	}); err != nil {
		t.Fatal(err)
	}

	hm := mock.sent[0].Message.(*envelope.HTTPMessage)
	// Body should be base64-encoded; DecodeBody with isBase64=true should
	// return a single data frame and a trailer.
	res, err := DecodeBody(hm.Body, true)
	if err != nil {
		t.Fatalf("DecodeBody base64: %v", err)
	}
	if len(res.DataFrames) != 1 {
		t.Fatalf("DataFrames = %d", len(res.DataFrames))
	}
	if !bytes.Equal(res.DataFrames[0].Payload, []byte("base64-data")) {
		t.Errorf("payload = %q", res.DataFrames[0].Payload)
	}
	if res.TrailerFrame == nil {
		t.Fatal("expected trailer frame")
	}
}

// --- Service/Method extraction including malformed paths ---

func TestServiceMethodExtraction(t *testing.T) {
	tests := []struct {
		path string
		ok   bool
		svc  string
		mth  string
	}{
		{"/pkg.Service/Method", true, "pkg.Service", "Method"},
		{"/foo/bar", true, "foo", "bar"},
		{"", false, "", ""},
		{"/", false, "", ""},
		{"/onlyone", false, "", ""},
		{"/svc/", false, "", ""},
		// USK-1069: strict like internal/layer/grpc.parseGRPCPath — a
		// :path without a leading "/" is not parseable, so pathForStart
		// forwards it verbatim instead of normalizing it to "/svc/M".
		{"svc/M", false, "", ""},
		{"//Do", false, "", ""},
		{"//pkg/Do", true, "/pkg", "Do"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			s, m, ok := parseServiceMethod(tt.path)
			if ok != tt.ok || s != tt.svc || m != tt.mth {
				t.Errorf("parseServiceMethod(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.path, s, m, ok, tt.svc, tt.mth, tt.ok)
			}
		})
	}
}

func TestMalformedPath_EmitsEmptyServiceMethod(t *testing.T) {
	headers := []envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web"}}
	in := mustHTTPRequestEnv("s13", headers, nil, "/onlyone-no-slash")
	mock := newMockChannel("s13", in)
	ch := Wrap(mock, RoleServer)
	// USK-780: Start + Send-direction End sentinel even with empty body.
	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 2 {
		t.Fatalf("got %d envs, want 2 (Start + Send-direction End)", len(envs))
	}
	start := envs[0].Message.(*envelope.GRPCStartMessage)
	if start.Service != "" || start.Method != "" {
		t.Errorf("Service/Method should be empty for malformed path; got %q/%q", start.Service, start.Method)
	}
}

// --- Channel.Close cascade ---

func TestClose_Cascades(t *testing.T) {
	mock := newMockChannel("s14")
	ch := Wrap(mock, RoleClient)

	if err := ch.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mock.mu.Lock()
	closed := mock.closed
	mock.mu.Unlock()
	if !closed {
		t.Error("inner.Close not invoked")
	}

	// Idempotent.
	if err := ch.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// --- StreamID delegation ---

func TestStreamID_Delegated(t *testing.T) {
	mock := newMockChannel("super-id")
	ch := Wrap(mock, RoleClient)
	if got := ch.StreamID(); got != "super-id" {
		t.Errorf("StreamID = %q", got)
	}
}

// --- Closed signal fires on layer-internal terminal error ---

func TestClosed_FiresOnLayerInternalError(t *testing.T) {
	bad := &envelope.Envelope{
		StreamID:  "s-closed",
		Direction: envelope.Receive,
		Protocol:  envelope.ProtocolRaw,
		Message:   &envelope.RawMessage{Bytes: []byte("not http")},
	}
	mock := newMockChannel("s-closed", bad)
	ch := Wrap(mock, RoleClient)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, err := ch.Next(ctx)
	if err == nil {
		t.Fatal("expected error from non-HTTPMessage inner")
	}
	// Closed must fire after the layer terminated, even though inner is
	// still alive (we never closed it). Per Channel contract, Err() must be
	// populated before Closed fires.
	select {
	case <-ch.Closed():
	case <-time.After(time.Second):
		t.Fatal("Closed() did not fire after layer-internal terminal error")
	}
	if ch.Err() == nil {
		t.Error("Err() should return the cached terminal error after Closed fires")
	}
}

// --- Closed signal fires on explicit Close ---

func TestClosed_FiresOnExplicitClose(t *testing.T) {
	mock := newMockChannel("s-closed-2")
	ch := Wrap(mock, RoleClient)
	if err := ch.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-ch.Closed():
	case <-time.After(time.Second):
		t.Fatal("Closed() did not fire after Close()")
	}
}

// --- Gzip decompression is bounded by the per-Channel max message size ---

func TestGzipDecompressionCap(t *testing.T) {
	// Build a gzip LPM payload whose decompressed size exceeds the
	// per-Channel message cap. A small cap keeps the fixture cheap: 64 KiB
	// of zeros compresses to ~100 bytes, far below the 4096-byte wire-length
	// cap (so the LPM frame itself parses), while its decompressed size is
	// 16x the cap (so the decompression bound must reject it).
	const msgCap = 4096
	zeros := make([]byte, 64<<10)
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(zeros); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if gz.Len() >= msgCap {
		t.Fatalf("precondition: compressed size %d must be < cap %d so the wire-length cap does not fire first", gz.Len(), msgCap)
	}
	// Wrap as an LPM frame with compressed=true.
	frame := EncodeFrame(false, true, gz.Bytes())
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "grpc-encoding", Value: "gzip"},
	}
	in := mustHTTPResponseEnv("s-bomb", headers, frame, 200)
	mock := newMockChannel("s-bomb", in)
	ch := Wrap(mock, RoleClient, WithMaxMessageSize(msgCap))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Drain until error.
	for i := 0; i < 5; i++ {
		_, err := ch.Next(ctx)
		if err == nil {
			continue
		}
		var se *layer.StreamError
		if !errors.As(err, &se) {
			t.Fatalf("err = %v, want *layer.StreamError", err)
		}
		if se.Code != layer.ErrorInternalError {
			t.Errorf("Code = %v, want ErrorInternalError", se.Code)
		}
		// The literal cap value proves the per-Channel WithMaxMessageSize is
		// threaded into the decompression bound (not the package default),
		// and that this is the decompressed-size limit rather than an
		// unrelated gzip read error.
		if want := "gzip decompressed size exceeds cap 4096"; !strings.Contains(se.Reason, want) {
			t.Errorf("Reason = %q, want it to contain %q", se.Reason, want)
		}
		return
	}
	t.Fatal("expected StreamError from gzip cap, got none after 5 Next calls")
}

// --- Helpers ---

func hasHeader(kvs []envelope.KeyValue, name string) bool {
	for _, kv := range kvs {
		if strings.EqualFold(kv.Name, name) {
			return true
		}
	}
	return false
}

// TestWithMaxMessageSize_ConfiguredCapRejectsSmallerLPMs verifies that
// a tightened cap supplied via WithMaxMessageSize rejects an LPM that
// the package default would accept. A 200-byte LPM passes the default
// 254 MiB cap but exceeds a configured 100-byte cap.
func TestWithMaxMessageSize_ConfiguredCapRejectsSmallerLPMs(t *testing.T) {
	// 5-byte LPM header declaring 200-byte payload, followed by 200 bytes.
	hdr := []byte{0x00, 0x00, 0x00, 0x00, 200}
	body := append(hdr, make([]byte, 200)...)

	headers := []envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web"}}
	in := mustHTTPResponseEnv("s-cap", headers, body, 200)
	mock := newMockChannel("s-cap", in)
	ch := Wrap(mock, RoleClient, WithMaxMessageSize(100))

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// First Next may emit the Start envelope (which is built from headers,
	// before body parsing). Drain up to 3 calls until we see the error.
	var sawErr error
	for i := 0; i < 3 && sawErr == nil; i++ {
		_, err := ch.Next(ctx)
		if err != nil {
			sawErr = err
		}
	}
	if sawErr == nil {
		t.Fatal("expected StreamError for cap exceeded")
	}
	var se *layer.StreamError
	if !errors.As(sawErr, &se) {
		t.Fatalf("err = %v, want *layer.StreamError", sawErr)
	}
}

// --- Anomaly emission (USK-659) ---

// TestClassifyParseError verifies that classifyParseError maps each
// recoverable parser sentinel to the correct envelope.AnomalyType and
// returns false for security-cap errors (which must continue to surface
// as *layer.StreamError).
func TestClassifyParseError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantType envelope.AnomalyType
		wantOK   bool
	}{
		{
			name:     "base64 sentinel",
			err:      ErrMalformedBase64,
			wantType: envelope.AnomalyMalformedGRPCWebBase64,
			wantOK:   true,
		},
		{
			name:     "LPM sentinel",
			err:      ErrMalformedLPM,
			wantType: envelope.AnomalyMalformedGRPCWebLPM,
			wantOK:   true,
		},
		{
			name:     "trailer sentinel",
			err:      ErrMalformedTrailer,
			wantType: envelope.AnomalyMalformedGRPCWebTrailer,
			wantOK:   true,
		},
		{
			name:     "trailer takes precedence over LPM (wrapped both)",
			err:      newWrappedSentinels(ErrMalformedTrailer, ErrMalformedLPM),
			wantType: envelope.AnomalyMalformedGRPCWebTrailer,
			wantOK:   true,
		},
		{
			name:     "security cap (no sentinel)",
			err:      errors.New("grpc-web message too large: 4294967295 > 268435455"),
			wantType: "",
			wantOK:   false,
		},
		{
			name:     "nil error",
			err:      nil,
			wantType: "",
			wantOK:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotOK := classifyParseError(tt.err)
			if gotType != tt.wantType || gotOK != tt.wantOK {
				t.Errorf("classifyParseError(%v) = (%q, %v), want (%q, %v)",
					tt.err, gotType, gotOK, tt.wantType, tt.wantOK)
			}
		})
	}
}

// newWrappedSentinels returns an error whose chain Is-matches both sentinels.
// Used to verify classifyParseError's switch order is intentional, not
// accidental (trailer must win over LPM since trailer parsing is the more
// specific failure shape).
func newWrappedSentinels(outer, inner error) error {
	return wrappedTwo{outer: outer, inner: inner}
}

type wrappedTwo struct {
	outer error
	inner error
}

func (w wrappedTwo) Error() string { return w.outer.Error() + ": " + w.inner.Error() }
func (w wrappedTwo) Is(target error) bool {
	return errors.Is(w.outer, target) || errors.Is(w.inner, target)
}

// TestEmitAnomalyStart_QueueDrainsThenEOF verifies that after
// emitAnomalyStart latches terminal EOF, Next returns the queued Anomaly
// envelope first and only then surfaces io.EOF. This is the load-bearing
// ordering guarantee for the session: RecordStep must observe the
// envelope before OnComplete sees termination.
func TestEmitAnomalyStart_QueueDrainsThenEOF(t *testing.T) {
	headers := []envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web-text"}}
	in := mustHTTPRequestEnv("s-anom", headers, []byte("!!!not-base64!!!"), "/pkg.Echo/Say")
	mock := newMockChannel("s-anom", in)
	ch := Wrap(mock, RoleServer)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// First Next: must return the Anomaly Start envelope, NOT an error.
	env1, err1 := ch.Next(ctx)
	if err1 != nil {
		t.Fatalf("first Next() returned err=%v, want envelope", err1)
	}
	if env1 == nil {
		t.Fatal("first Next() returned nil envelope")
	}
	start, ok := env1.Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("first envelope Message type = %T, want *envelope.GRPCStartMessage", env1.Message)
	}
	if len(start.Anomalies) != 1 {
		t.Fatalf("Start.Anomalies len = %d, want 1", len(start.Anomalies))
	}
	if got := start.Anomalies[0].Type; got != envelope.AnomalyMalformedGRPCWebBase64 {
		t.Errorf("Start.Anomalies[0].Type = %q, want %q", got, envelope.AnomalyMalformedGRPCWebBase64)
	}
	// Envelope.Raw carries the malformed body verbatim — wire fidelity.
	if !bytes.Equal(env1.Raw, []byte("!!!not-base64!!!")) {
		t.Errorf("Envelope.Raw = %q, want the malformed body bytes", env1.Raw)
	}

	// Second Next: USK-1203 — a sentinel End (Raw nil) follows the anomaly
	// Start so the opposite-side Send flushes the passthrough body to the
	// wire. It carries the Start's anomaly type so the recorded End reads
	// as "no trailer observed", not a clean grpc_status=0 (review F-2).
	env2, err2 := ch.Next(ctx)
	if err2 != nil {
		t.Fatalf("second Next() err = %v, want sentinel End envelope", err2)
	}
	end, ok := env2.Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("second envelope Message type = %T, want *envelope.GRPCEndMessage", env2.Message)
	}
	if len(env2.Raw) != 0 {
		t.Errorf("sentinel End Raw = %q, want empty", env2.Raw)
	}
	if len(end.Anomalies) != 1 || end.Anomalies[0].Type != envelope.AnomalyMalformedGRPCWebBase64 {
		t.Errorf("sentinel End Anomalies = %v, want one %q", end.Anomalies, envelope.AnomalyMalformedGRPCWebBase64)
	}

	// Third Next: must return io.EOF (clean termination).
	env3, err3 := ch.Next(ctx)
	if !errors.Is(err3, io.EOF) {
		t.Errorf("third Next() err = %v, want io.EOF; envelope=%v", err3, env3)
	}
}

// TestEmitAnomalyStart_ReceiveDirectionQueuesSentinelEnd — USK-1203: the
// response side gets the same Start(Raw=body) + sentinel End pair, so a
// malformed upstream response is flushed to the client by the RoleServer
// Send path instead of stalling at sendStartLocked.
func TestEmitAnomalyStart_ReceiveDirectionQueuesSentinelEnd(t *testing.T) {
	headers := []envelope.KeyValue{{Name: "content-type", Value: "application/grpc-web+proto"}}
	body := []byte{0x00, 0x00, 0x00, 0x03, 0xe8, 'a', 'b', 'c', 'd'}
	in := mustHTTPResponseEnv("s-anom-recv", headers, body, 200)
	mock := newMockChannel("s-anom-recv", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) != 2 {
		t.Fatalf("got %d envelopes, want 2 (Start + sentinel End)", len(envs))
	}
	start, ok := envs[0].Message.(*envelope.GRPCStartMessage)
	if !ok || len(start.Anomalies) != 1 || start.Anomalies[0].Type != envelope.AnomalyMalformedGRPCWebLPM {
		t.Fatalf("first envelope = %T %+v, want Start with MalformedGRPCWebLPM", envs[0].Message, envs[0].Message)
	}
	if !bytes.Equal(envs[0].Raw, body) {
		t.Errorf("Start Raw = %q, want %q", envs[0].Raw, body)
	}
	if envs[1].Direction != envelope.Receive {
		t.Errorf("End Direction = %v, want Receive", envs[1].Direction)
	}
	end, ok := envs[1].Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("second envelope Message = %T, want *GRPCEndMessage", envs[1].Message)
	}
	if len(envs[1].Raw) != 0 {
		t.Errorf("sentinel End Raw = %q, want empty", envs[1].Raw)
	}
	// Review F-2: the upstream sent no parseable trailer, so the recorded
	// End must not read as a clean grpc_status=0 — it carries the Start's
	// anomaly type.
	if len(end.Anomalies) != 1 || end.Anomalies[0].Type != envelope.AnomalyMalformedGRPCWebLPM {
		t.Errorf("sentinel End Anomalies = %v, want one %q", end.Anomalies, envelope.AnomalyMalformedGRPCWebLPM)
	}
}

// --- USK-1203: Send-side passthrough / trailer forwarding / framing ---

// headerValuesKV returns every value of name (case-insensitive) in order.
func headerValuesKV(kvs []envelope.KeyValue, name string) []string {
	var out []string
	for _, kv := range kvs {
		if strings.EqualFold(kv.Name, name) {
			out = append(out, kv.Value)
		}
	}
	return out
}

// sendAll pushes envs through ch.Send and returns the single HTTPMessage the
// inner Channel received.
func sendAll(t *testing.T, ch layer.Channel, mock *mockChannel, envs ...*envelope.Envelope) *envelope.HTTPMessage {
	t.Helper()
	ctx := context.Background()
	for i, env := range envs {
		if err := ch.Send(ctx, env); err != nil {
			t.Fatalf("Send[%d] (%T): %v", i, env.Message, err)
		}
	}
	if got := len(mock.sent); got != 1 {
		t.Fatalf("inner.Send fired %d times, want 1", got)
	}
	hm, ok := mock.sent[0].Message.(*envelope.HTTPMessage)
	if !ok {
		t.Fatalf("inner.Send Message = %T", mock.sent[0].Message)
	}
	return hm
}

// TestSend_PassthroughStartRaw — a Start carrying the malformed body on
// env.Raw followed by the sentinel End is flushed verbatim: no base64
// re-wrap (Raw is already wire form), no synthesized trailer, and the
// observed Content-Length is kept byte-identical.
func TestSend_PassthroughStartRaw(t *testing.T) {
	binaryBody := []byte{0x00, 0x00, 0x00, 0x03, 0xe8, 'a', 'b', 'c', 'd'}
	textBody := []byte("!!!definitely-not-base64!!!")
	tests := []struct {
		name string
		role Role
		dir  envelope.Direction
		ct   string
		raw  []byte
		// cleanEnd sends an End without the malformed-body anomaly, so the
		// "passthrough" branch of shouldEmbedTrailer alone must keep the
		// Receive side from appending a re-encoded trailer frame.
		cleanEnd bool
	}{
		{"request binary", RoleClient, envelope.Send, "application/grpc-web+proto", binaryBody, false},
		{"request text", RoleClient, envelope.Send, "application/grpc-web-text+proto", textBody, false},
		{"response binary", RoleServer, envelope.Receive, "application/grpc-web+proto", binaryBody, false},
		{"response text", RoleServer, envelope.Receive, "application/grpc-web-text+proto", textBody, false},
		{"response binary clean end", RoleServer, envelope.Receive, "application/grpc-web+proto", binaryBody, true},
		{"response text clean end", RoleServer, envelope.Receive, "application/grpc-web-text+proto", textBody, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := newMockChannel("s-pt")
			ch := Wrap(mock, tt.role)
			cl := strconv.Itoa(len(tt.raw))
			start := &envelope.Envelope{
				StreamID: "s-pt", Direction: tt.dir, Raw: tt.raw,
				Message: &envelope.GRPCStartMessage{
					Service: "pkg.Echo", Method: "Say", ContentType: tt.ct,
					Metadata:  []envelope.KeyValue{{Name: "Content-Length", Value: cl}},
					Anomalies: []envelope.Anomaly{{Type: envelope.AnomalyMalformedGRPCWebLPM}},
				},
			}
			endMsg := &envelope.GRPCEndMessage{
				Anomalies: []envelope.Anomaly{{Type: envelope.AnomalyMalformedGRPCWebLPM}},
			}
			if tt.cleanEnd {
				endMsg = &envelope.GRPCEndMessage{}
			}
			end := &envelope.Envelope{StreamID: "s-pt", Direction: tt.dir, Message: endMsg}
			hm := sendAll(t, ch, mock, start, end)
			if !bytes.Equal(hm.Body, tt.raw) {
				t.Errorf("Body = %q, want verbatim %q", hm.Body, tt.raw)
			}
			if got := headerValuesKV(hm.Headers, "Content-Length"); len(got) != 1 || got[0] != cl {
				t.Errorf("Content-Length = %q, want [%q]", got, cl)
			}
		})
	}
}

// TestSend_RequestTrailerForwarded — a Send-direction End that represents an
// observed request trailer frame is forwarded (Principle 1), while the clean
// synthetic End adds nothing.
func TestSend_RequestTrailerForwarded(t *testing.T) {
	dataFrame := EncodeFrame(false, false, []byte("ping"))
	trailerFrame := EncodeFrame(true, false, []byte("grpc-status: 0\r\n"))
	anomaly := []envelope.Anomaly{{Type: envelope.AnomalyUnexpectedGRPCWebRequestTrailer, Detail: "x"}}
	tests := []struct {
		name     string
		ct       string
		dataRaw  []byte
		endRaw   []byte
		end      *envelope.GRPCEndMessage
		wantBody []byte
	}{
		{
			name: "binary raw trailer", ct: "application/grpc-web+proto",
			dataRaw: dataFrame, endRaw: trailerFrame,
			end:      &envelope.GRPCEndMessage{Anomalies: anomaly},
			wantBody: append(append([]byte{}, dataFrame...), trailerFrame...),
		},
		{
			name: "text raw trailer", ct: "application/grpc-web-text+proto",
			dataRaw: EncodeBase64Body(dataFrame), endRaw: EncodeBase64Body(trailerFrame),
			end:      &envelope.GRPCEndMessage{Anomalies: anomaly},
			wantBody: EncodeBase64Body(append(append([]byte{}, dataFrame...), trailerFrame...)),
		},
		{
			name: "anomaly without raw re-encodes from fields", ct: "application/grpc-web+proto",
			dataRaw:  dataFrame,
			end:      &envelope.GRPCEndMessage{Status: 0, Anomalies: anomaly},
			wantBody: append(append([]byte{}, dataFrame...), trailerFrame...),
		},
		{
			name: "clean synthetic end adds nothing", ct: "application/grpc-web+proto",
			dataRaw:  dataFrame,
			end:      &envelope.GRPCEndMessage{},
			wantBody: dataFrame,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := newMockChannel("s-rt")
			ch := Wrap(mock, RoleClient)
			hm := sendAll(t, ch, mock,
				&envelope.Envelope{StreamID: "s-rt", Direction: envelope.Send,
					Message: &envelope.GRPCStartMessage{Service: "pkg.Echo", Method: "Say", ContentType: tt.ct}},
				&envelope.Envelope{StreamID: "s-rt", Direction: envelope.Send, Raw: tt.dataRaw,
					Message: &envelope.GRPCDataMessage{Payload: []byte("ping")}},
				&envelope.Envelope{StreamID: "s-rt", Direction: envelope.Send, Raw: tt.endRaw, Message: tt.end},
			)
			if !bytes.Equal(hm.Body, tt.wantBody) {
				t.Errorf("Body = %q, want %q", hm.Body, tt.wantBody)
			}
		})
	}
}

// TestSend_ResponseMissingTrailerNotSynthesized — a Receive End carrying
// AnomalyMissingGRPCWebTrailer stands for a trailer the upstream never sent;
// the RoleServer Send must not fabricate one ("grpc-status: 0") on the
// client wire.
func TestSend_ResponseMissingTrailerNotSynthesized(t *testing.T) {
	mock := newMockChannel("s-mt")
	ch := Wrap(mock, RoleServer)
	dataFrame := EncodeFrame(false, false, []byte("hello-no-trailer"))
	hm := sendAll(t, ch, mock,
		&envelope.Envelope{StreamID: "s-mt", Direction: envelope.Receive,
			Message: &envelope.GRPCStartMessage{ContentType: "application/grpc-web+proto"}},
		&envelope.Envelope{StreamID: "s-mt", Direction: envelope.Receive, Raw: dataFrame,
			Message: &envelope.GRPCDataMessage{Payload: []byte("hello-no-trailer")}},
		&envelope.Envelope{StreamID: "s-mt", Direction: envelope.Receive,
			Message: &envelope.GRPCEndMessage{Anomalies: []envelope.Anomaly{{
				Type: envelope.AnomalyMissingGRPCWebTrailer, Detail: "x",
			}}}},
	)
	if !bytes.Equal(hm.Body, dataFrame) {
		t.Errorf("Body = %q, want data frame only %q", hm.Body, dataFrame)
	}
}

// TestSend_ContentLengthRewrittenOnLengthChange — the re-assembled body is
// 9 bytes but the Start Metadata still carries the client's stale
// Content-Length: 5. The value is rewritten in place (name casing and
// position preserved).
func TestSend_ContentLengthRewrittenOnLengthChange(t *testing.T) {
	mock := newMockChannel("s-cl")
	ch := Wrap(mock, RoleClient)
	hm := sendAll(t, ch, mock,
		&envelope.Envelope{StreamID: "s-cl", Direction: envelope.Send,
			Message: &envelope.GRPCStartMessage{
				Service: "pkg.Echo", Method: "Say", ContentType: "application/grpc-web+proto",
				Metadata: []envelope.KeyValue{
					{Name: "Host", Value: "example.com"},
					{Name: "CONTENT-LENGTH", Value: "5"},
					{Name: "X-After", Value: "1"},
				},
			}},
		&envelope.Envelope{StreamID: "s-cl", Direction: envelope.Send,
			Message: &envelope.GRPCDataMessage{Payload: []byte("ping")}},
		&envelope.Envelope{StreamID: "s-cl", Direction: envelope.Send, Message: &envelope.GRPCEndMessage{}},
	)
	if len(hm.Body) != 9 {
		t.Fatalf("Body len = %d, want 9", len(hm.Body))
	}
	want := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "Host", Value: "example.com"},
		{Name: "CONTENT-LENGTH", Value: "9"},
		{Name: "X-After", Value: "1"},
	}
	if !kvEqual(hm.Headers, want) {
		t.Errorf("Headers = %v, want %v", hm.Headers, want)
	}
}

func kvEqual(a, b []envelope.KeyValue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestReconcileBodyFraming covers the framing-header rule applied at the
// re-assembly seam (USK-1203; USK-769 precedent).
func TestReconcileBodyFraming(t *testing.T) {
	kv := func(pairs ...string) []envelope.KeyValue {
		var out []envelope.KeyValue
		for i := 0; i+1 < len(pairs); i += 2 {
			out = append(out, envelope.KeyValue{Name: pairs[i], Value: pairs[i+1]})
		}
		return out
	}
	tests := []struct {
		name    string
		in      []envelope.KeyValue
		bodyLen int
		want    []envelope.KeyValue
	}{
		{"match is byte-identical", kv("A", "1", "Content-Length", "9", "B", "2"), 9, kv("A", "1", "Content-Length", "9", "B", "2")},
		{"mismatch rewritten in place", kv("A", "1", "Content-Length", "23", "B", "2"), 25, kv("A", "1", "Content-Length", "25", "B", "2")},
		{"absent stays absent", kv("A", "1"), 25, kv("A", "1")},
		{"absent stays absent with empty body", nil, 0, nil},
		{"casing kept", kv("content-LENGTH", "3"), 4, kv("content-LENGTH", "4")},
		{"h2 lowercase", kv("content-length", "3"), 4, kv("content-length", "4")},
		{"TE dropped and CL appended", kv("A", "1", "Transfer-Encoding", "chunked", "B", "2"), 9, kv("A", "1", "B", "2", "Content-Length", "9")},
		{"TE dropped and existing CL rewritten in place", kv("Content-Length", "3", "transfer-encoding", "chunked"), 9, kv("Content-Length", "9")},
		{"duplicate CL kept when one already matches", kv("Content-Length", "9", "Content-Length", "10"), 9, kv("Content-Length", "9", "Content-Length", "10")},
		{"duplicate CL all rewritten when none matches", kv("Content-Length", "3", "Content-Length", "4"), 9, kv("Content-Length", "9", "Content-Length", "9")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := reconcileBodyFraming(tt.in, tt.bodyLen)
			if !kvEqual(got, tt.want) {
				t.Errorf("reconcileBodyFraming(%v, %d) = %v, want %v", tt.in, tt.bodyLen, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// USK-1057: request-side pseudo-header overlay (:authority / :scheme / :path)
// ---------------------------------------------------------------------------

// httpEnvWithOverlay builds an HTTPMessage envelope shaped the way the real
// producers hand one to the grpcweb Layer: the request pseudo-headers live
// in the typed HTTPMessage fields — httpaggregator projects them out of the
// H2 HEADERS frame (splitHeaders removes them from Headers entirely), and
// http1 fills Authority from the Host header. On HTTP/2 they are never
// present inside Headers.
//
// This is a separate constructor rather than an extra parameter on
// mustHTTPRequestEnv because that helper deliberately stuffs ":authority"
// into Headers to exercise the D7 strip set (TestRoundTrip_BinaryHTTP1Style),
// a shape the real aggregator never produces.
func httpEnvWithOverlay(
	streamID string,
	dir envelope.Direction,
	headers []envelope.KeyValue,
	body []byte,
	path, authority, scheme string,
) *envelope.Envelope {
	msg := &envelope.HTTPMessage{
		Path:      path,
		Authority: authority,
		Scheme:    scheme,
		Headers:   headers,
		Body:      body,
	}
	if dir == envelope.Send {
		msg.Method = "POST"
	} else {
		msg.Status = 200
		msg.StatusReason = "OK"
	}
	return &envelope.Envelope{
		StreamID:  streamID,
		Sequence:  0,
		Direction: dir,
		Protocol:  envelope.ProtocolHTTP,
		Message:   msg,
	}
}

// TestRefill_PopulatesRequestOverlayFromHTTPMessage pins the USK-1057
// producer half: refillFromHTTPMessage must project the wire-observed
// :authority / :scheme / :path off the inbound request HTTPMessage onto the
// GRPCStartMessage L7 overlay, exactly as internal/layer/grpc does for
// native gRPC (USK-920).
//
// Before the fix these three fields were never written anywhere in the
// grpcweb package, so the Send half had nothing to read and the upstream H2
// leg emitted a request with :authority omitted entirely.
func TestRefill_PopulatesRequestOverlayFromHTTPMessage(t *testing.T) {
	body := EncodeFrame(false, false, []byte("overlay-req"))
	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
		{Name: "x-custom-meta", Value: "abc"},
	}
	in := httpEnvWithOverlay("s-overlay-req", envelope.Send, headers, body,
		"/pkg.Svc/Do", "api.example.test", "https")

	mock := newMockChannel("s-overlay-req", in)
	ch := Wrap(mock, RoleServer)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) == 0 {
		t.Fatal("no envelopes emitted")
	}
	start, ok := envs[0].Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("envs[0].Message = %T, want *GRPCStartMessage", envs[0].Message)
	}
	if start.Authority != "api.example.test" {
		t.Errorf("start.Authority = %q, want %q", start.Authority, "api.example.test")
	}
	if start.Scheme != "https" {
		t.Errorf("start.Scheme = %q, want %q", start.Scheme, "https")
	}
	if start.Path != "/pkg.Svc/Do" {
		t.Errorf("start.Path = %q, want %q", start.Path, "/pkg.Svc/Do")
	}
	// The overlay must travel in typed fields only. Re-injecting a
	// pseudo-header into Metadata would break the D7 strip contract that
	// TestRoundTrip_BinaryHTTP1Style pins.
	if hasHeader(start.Metadata, ":authority") || hasHeader(start.Metadata, ":scheme") {
		t.Errorf("Metadata must not carry pseudo-headers: %v", start.Metadata)
	}
}

// TestRefill_ResponseSideLeavesOverlayEmpty is the bidirectional guard for
// the dir == Send gate in applyRequestOverlay. A Receive-direction
// HTTPMessage must leave Authority / Scheme / Path zero even when the
// message happens to carry request-shaped values, because a response HEADERS
// frame legitimately has no :authority / :scheme / :path (http2's
// buildHeadersEvent only projects them for direction == Send).
//
// Without this test, deleting the gate would be invisible.
func TestRefill_ResponseSideLeavesOverlayEmpty(t *testing.T) {
	trailer := []byte("grpc-status: 0\r\ngrpc-message: OK\r\n")
	body := append([]byte{}, EncodeFrame(false, false, []byte("overlay-resp"))...)
	body = append(body, EncodeFrame(true, false, trailer)...)

	headers := []envelope.KeyValue{
		{Name: "content-type", Value: "application/grpc-web+proto"},
	}
	// Request-shaped values deliberately planted on a Receive-direction
	// message: the gate, not the absence of data, must keep them out.
	in := httpEnvWithOverlay("s-overlay-resp", envelope.Receive, headers, body,
		"/pkg.Svc/Do", "api.example.test", "https")

	mock := newMockChannel("s-overlay-resp", in)
	ch := Wrap(mock, RoleClient)

	envs := drainEnvelopes(t, ch, 5)
	if len(envs) == 0 {
		t.Fatal("no envelopes emitted")
	}
	start, ok := envs[0].Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("envs[0].Message = %T, want *GRPCStartMessage", envs[0].Message)
	}
	if start.Authority != "" {
		t.Errorf("start.Authority = %q, want empty on the response side", start.Authority)
	}
	if start.Scheme != "" {
		t.Errorf("start.Scheme = %q, want empty on the response side", start.Scheme)
	}
	if start.Path != "" {
		t.Errorf("start.Path = %q, want empty on the response side", start.Path)
	}
}

// TestSend_AuthorityFromOverlayReachesHTTPMessage pins the USK-1057 consumer
// half: buildHTTPMessage must read :authority / :scheme off the
// GRPCStartMessage L7 overlay so the assembled outbound HTTPMessage carries
// them to the inner Layer (httpaggregator → H2HeadersEvent → wire).
//
// The empty-overlay sub-case pins the absence of an
// Envelope.Context.TargetHost fallback (RFC 9113 §8.3.1): a client that
// omitted :authority must still produce a request with no :authority, even
// though the CONNECT target is sitting right there on the Context.
func TestSend_AuthorityFromOverlayReachesHTTPMessage(t *testing.T) {
	const decoyTarget = "connect-target.invalid:443"

	tests := []struct {
		name          string
		authority     string
		scheme        string
		wantAuthority string
		wantScheme    string
	}{
		{
			name:          "overlay populated is forwarded verbatim",
			authority:     "api.example.test",
			scheme:        "https",
			wantAuthority: "api.example.test",
			wantScheme:    "https",
		},
		{
			name:          "h2c scheme is not rewritten to https",
			authority:     "api.example.test:8080",
			scheme:        "http",
			wantAuthority: "api.example.test:8080",
			wantScheme:    "http",
		},
		{
			name:          "empty overlay stays empty (no TargetHost fallback)",
			authority:     "",
			scheme:        "",
			wantAuthority: "",
			wantScheme:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := newMockChannel("s-send-overlay")
			ch := Wrap(mock, RoleClient)

			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			defer cancel()

			// Context.TargetHost is a decoy: any fallback onto it would
			// flip the empty sub-case and corrupt the populated ones.
			envCtx := envelope.EnvelopeContext{TargetHost: decoyTarget}

			startEnv := &envelope.Envelope{
				StreamID:  "s-send-overlay",
				Direction: envelope.Send,
				Protocol:  envelope.ProtocolGRPCWeb,
				Context:   envCtx,
				Message: &envelope.GRPCStartMessage{
					Service:     "pkg.Svc",
					Method:      "Do",
					ContentType: "application/grpc-web+proto",
					Authority:   tc.authority,
					Scheme:      tc.scheme,
					Path:        "/pkg.Svc/Do",
				},
			}
			dataEnv := &envelope.Envelope{
				StreamID:  "s-send-overlay",
				Direction: envelope.Send,
				Protocol:  envelope.ProtocolGRPCWeb,
				Context:   envCtx,
				Message:   &envelope.GRPCDataMessage{Payload: []byte("payload-1")},
			}
			endEnv := &envelope.Envelope{
				StreamID:  "s-send-overlay",
				Direction: envelope.Send,
				Protocol:  envelope.ProtocolGRPCWeb,
				Context:   envCtx,
				Message:   &envelope.GRPCEndMessage{},
			}

			for i, e := range []*envelope.Envelope{startEnv, dataEnv, endEnv} {
				if err := ch.Send(ctx, e); err != nil {
					t.Fatalf("Send(%d): %v", i, err)
				}
			}

			if got := len(mock.sent); got != 1 {
				t.Fatalf("inner.Send fired %d times, want 1", got)
			}
			hm, ok := mock.sent[0].Message.(*envelope.HTTPMessage)
			if !ok {
				t.Fatalf("inner.Send Message = %T, want *HTTPMessage", mock.sent[0].Message)
			}
			if hm.Authority != tc.wantAuthority {
				t.Errorf("HTTPMessage.Authority = %q, want %q", hm.Authority, tc.wantAuthority)
			}
			if hm.Scheme != tc.wantScheme {
				t.Errorf("HTTPMessage.Scheme = %q, want %q", hm.Scheme, tc.wantScheme)
			}
		})
	}
}

// rawBufferProbe sits between httpaggregator and the gRPC-Web Layer and
// keeps a reference to the inbound message's Envelope.RawBuffer, which the
// gRPC-Web Layer nils out on the envelope once it has released it.
type rawBufferProbe struct {
	layer.Channel
	dir string

	rawBuf       *bodybuf.BodyBuffer
	bodyBuf      *bodybuf.BodyBuffer
	filesAtEntry int
}

func (p *rawBufferProbe) Next(ctx context.Context) (*envelope.Envelope, error) {
	env, err := p.Channel.Next(ctx)
	if env != nil {
		p.rawBuf = env.RawBuffer
		if m, ok := env.Message.(*envelope.HTTPMessage); ok {
			p.bodyBuf = m.BodyBuffer
		}
		p.filesAtEntry = countSpillFiles(p.dir)
	}
	return env, err
}

func countSpillFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), config.BodySpillPrefix) {
			n++
		}
	}
	return n
}

// TestNext_ReleasesInboundH2Buffers (USK-1401 U1, USK-1429): a buffered
// gRPC-Web request arriving over HTTP/2 carries its decoded body in a
// BodyBuffer and its DATA payloads in Envelope.RawBuffer, both spilled to
// files past body_spill_threshold. Only the gRPC-Web envelopes built from
// it reach the session, so the gRPC-Web Layer must release both itself, or
// every large message leaks spill files. Driven through a real http2 Layer
// (ServerRole) and httpaggregator.
func TestNext_ReleasesInboundH2Buffers(t *testing.T) {
	dir := t.TempDir()
	cliConn, srvConn := net.Pipe()
	t.Cleanup(func() { _ = cliConn.Close(); _ = srvConn.Close() })

	// Frame-level HTTP client on the far side of the pipe.
	fr := xhttp2.NewFramer(cliConn, cliConn)
	var wmu sync.Mutex
	go func() {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if sf, ok := f.(*xhttp2.SettingsFrame); ok && !sf.IsAck() {
				wmu.Lock()
				_ = fr.WriteSettingsAck()
				wmu.Unlock()
			}
		}
	}()
	go func() {
		wmu.Lock()
		defer wmu.Unlock()
		_, _ = cliConn.Write([]byte(xhttp2.ClientPreface))
		_ = fr.WriteSettings()
	}()

	l, err := http2.New(srvConn, "grpcweb-rawbuf", http2.ServerRole)
	if err != nil {
		t.Fatalf("http2.New: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	// A real gRPC-Web request body: one uncompressed LPM data frame whose
	// payload is well past the 1 KiB spill threshold.
	body := EncodeFrame(false, false, bytes.Repeat([]byte{0x0a}, 4<<10))
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "origin.test"},
		{Name: ":path", Value: "/pkg.Svc/Method"},
		{Name: "content-type", Value: "application/grpc-web+proto"},
	} {
		_ = enc.WriteField(f)
	}
	go func() {
		wmu.Lock()
		defer wmu.Unlock()
		_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true})
		_ = fr.WriteData(1, true, body)
	}()

	var stream layer.Channel
	select {
	case stream = <-l.Channels():
	case <-time.After(5 * time.Second):
		t.Fatal("no stream accepted within 5s")
	}
	agg := httpaggregator.Wrap(stream, httpaggregator.RoleServer, nil,
		httpaggregator.WrapOptions{BodySpillDir: dir, BodySpillThreshold: 1 << 10})
	probe := &rawBufferProbe{Channel: agg, dir: dir}
	ch := Wrap(probe, RoleServer)
	t.Cleanup(func() { _ = ch.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	env, err := ch.Next(ctx)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if _, ok := env.Message.(*envelope.GRPCStartMessage); !ok {
		t.Fatalf("first envelope = %T, want *GRPCStartMessage", env.Message)
	}

	if probe.rawBuf == nil {
		t.Fatal("inbound HTTPMessage carried no Envelope.RawBuffer; fixture did not exercise the buffered h2 capture")
	}
	if probe.bodyBuf == nil || probe.filesAtEntry != 2 {
		t.Fatalf("spill files when the inbound message arrived = %d (BodyBuffer %v), want 2 (body + raw capture)",
			probe.filesAtEntry, probe.bodyBuf)
	}
	if probe.rawBuf.IsFileBacked() {
		t.Error("inbound Envelope.RawBuffer is still file-backed after the gRPC-Web Layer consumed the message")
	}
	if probe.bodyBuf.IsFileBacked() {
		t.Error("inbound HTTPMessage.BodyBuffer is still file-backed after the gRPC-Web Layer consumed the message")
	}
	if n := countSpillFiles(dir); n != 0 {
		t.Errorf("%d spill files remain after the message was consumed, want 0 (body and raw capture files removed)", n)
	}
}

// nextOverH1SpilledRequest drives one gRPC-Web request with the given body
// through a real client-facing http1 Layer (envelope.Send) whose spill
// threshold is 1 KiB, wraps the exchange Channel in the gRPC-Web Layer
// (RoleServer) and returns the first envelope it emits plus the probe that
// saw the inbound HTTPMessage.
func nextOverH1SpilledRequest(t *testing.T, dir string, body []byte) (*envelope.Envelope, *rawBufferProbe) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	t.Cleanup(func() { _ = cliConn.Close(); _ = srvConn.Close() })

	l := http1.New(srvConn, "grpcweb-h1-bodybuf", envelope.Send,
		http1.WithBodySpillDir(dir), http1.WithBodySpillThreshold(1<<10))
	t.Cleanup(func() { _ = l.Close() })

	req := "POST /pkg.Svc/Method HTTP/1.1\r\n" +
		"Host: origin.test\r\n" +
		"Content-Type: application/grpc-web+proto\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	go func() {
		_, _ = cliConn.Write(append([]byte(req), body...))
		// Drain anything the Layer writes back so it never blocks.
		_, _ = io.Copy(io.Discard, cliConn)
	}()

	var stream layer.Channel
	select {
	case stream = <-l.Channels():
	case <-time.After(5 * time.Second):
		t.Fatal("no exchange channel within 5s")
	}
	probe := &rawBufferProbe{Channel: stream, dir: dir}
	ch := Wrap(probe, RoleServer)
	t.Cleanup(func() { _ = ch.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	env, err := ch.Next(ctx)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if probe.bodyBuf == nil || probe.filesAtEntry < 1 {
		t.Fatalf("spill files when the inbound message arrived = %d (BodyBuffer %v), want >= 1; fixture did not exercise the spilled body",
			probe.filesAtEntry, probe.bodyBuf)
	}
	return env, probe
}

// assertInboundBuffersReleased checks that the gRPC-Web Layer dropped every
// spill-backed buffer of the inbound message the probe saw.
func assertInboundBuffersReleased(t *testing.T, dir string, probe *rawBufferProbe) {
	t.Helper()
	if probe.bodyBuf.IsFileBacked() {
		t.Error("inbound HTTPMessage.BodyBuffer is still file-backed after the gRPC-Web Layer consumed the message")
	}
	if probe.rawBuf != nil && probe.rawBuf.IsFileBacked() {
		t.Error("inbound Envelope.RawBuffer is still file-backed after the gRPC-Web Layer consumed the message")
	}
	if n := countSpillFiles(dir); n != 0 {
		t.Errorf("%d spill files remain after the message was consumed, want 0", n)
	}
}

// TestNext_ReleasesInboundH1Buffers (USK-1429): a buffered gRPC-Web request
// arriving over HTTP/1.x past body_spill_threshold carries its decoded body
// in a file-backed HTTPMessage.BodyBuffer. Only the gRPC-Web envelopes built
// from it reach the session, so the gRPC-Web Layer must release it (and any
// RawBuffer) itself.
func TestNext_ReleasesInboundH1Buffers(t *testing.T) {
	dir := t.TempDir()
	body := EncodeFrame(false, false, bytes.Repeat([]byte{0x0a}, 4<<10))
	env, probe := nextOverH1SpilledRequest(t, dir, body)
	if _, ok := env.Message.(*envelope.GRPCStartMessage); !ok {
		t.Fatalf("first envelope = %T, want *GRPCStartMessage", env.Message)
	}
	assertInboundBuffersReleased(t, dir, probe)
}

// TestNext_ReleasesInboundH1BuffersOnMalformedBody (USK-1429): the release
// also covers the malformed-body path, where the gRPC-Web Layer emits an
// anomaly passthrough Start instead of parsed LPMs. The body's single LPM
// declares 8 KiB but carries only 4 KiB.
func TestNext_ReleasesInboundH1BuffersOnMalformedBody(t *testing.T) {
	dir := t.TempDir()
	full := EncodeFrame(false, false, bytes.Repeat([]byte{0x0a}, 8<<10))
	body := full[:5+4<<10]
	env, probe := nextOverH1SpilledRequest(t, dir, body)
	start, ok := env.Message.(*envelope.GRPCStartMessage)
	if !ok {
		t.Fatalf("first envelope = %T, want *GRPCStartMessage", env.Message)
	}
	if len(start.Anomalies) == 0 {
		t.Fatal("anomaly Start carries no Anomalies; fixture did not exercise the malformed-body path")
	}
	if !bytes.Equal(env.Raw, body) {
		t.Errorf("anomaly Start Raw = %d bytes, want the %d-byte inbound body verbatim", len(env.Raw), len(body))
	}
	assertInboundBuffersReleased(t, dir, probe)
}
