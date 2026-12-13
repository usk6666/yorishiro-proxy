package grpcweb

import (
	"bytes"
	"context"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	grpcrules "github.com/usk6666/yorishiro-proxy/internal/rules/grpc"
)

// USK-1460: a gRPC-Web End whose trailer frame was edited (Transform
// set_status / set_status_message clears env.Raw) used to be rebuilt from a
// map — trailer order lost, duplicates collapsed, grpc-status forced to the
// front and a non-numeric status written as 0. These tests drive the real
// relay shape (Next on one Layer, the real rules/grpc TransformEngine,
// Send on the opposite-role Layer) and compare whole bytes, never relying
// on map order.

// orderedTrailerPayload is a trailer frame payload in a non-canonical wire
// layout: a metadata entry before grpc-status, mixed casing, and a
// duplicated name. Shape of a real grpc-web server that appends custom
// trailers around the status lines.
const orderedTrailerPayload = "X-B: 1\r\ngrpc-status: 7\r\nGrpc-Message: boom\r\nx-a: 2\r\nx-a: 3\r\n"

// grpcWebResponseHeaders is a minimal binary gRPC-Web response header list.
func grpcWebResponseHeaders() []envelope.KeyValue {
	return []envelope.KeyValue{{Name: "Content-Type", Value: "application/grpc-web+proto"}}
}

// trailerResponseEnv is a 200 response whose body is one data frame plus a
// trailer frame carrying payload.
func trailerResponseEnv(payload string) *envelope.Envelope {
	body := append([]byte{}, EncodeFrame(false, false, []byte("resp"))...)
	body = append(body, EncodeFrame(true, false, []byte(payload))...)
	return responseEnv(grpcWebResponseHeaders(), body, 200, "OK")
}

// transformEnd applies one Receive-direction End rule through the real
// rules/grpc TransformEngine.
func transformEnd(t *testing.T, env *envelope.Envelope, rule grpcrules.TransformRule) {
	t.Helper()
	engine := grpcrules.NewTransformEngine()
	rule.ID, rule.Enabled, rule.Direction = "usk1460", true, grpcrules.DirectionReceive
	engine.AddRule(rule)
	end, ok := env.Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("transformEnd: %T, want *GRPCEndMessage", env.Message)
	}
	if !engine.TransformEnd(context.Background(), env, end) {
		t.Fatal("TransformEnd reported no modification")
	}
}

// editLastEnd returns a relay mutate func applying rule to the End.
func editLastEnd(t *testing.T, rule grpcrules.TransformRule) func([]*envelope.Envelope) []*envelope.Envelope {
	return func(envs []*envelope.Envelope) []*envelope.Envelope {
		transformEnd(t, envs[len(envs)-1], rule)
		return envs
	}
}

// nextResponseEnvs drains what a RoleClient Layer emits for in.
func nextResponseEnvs(t *testing.T, in *envelope.Envelope) []*envelope.Envelope {
	t.Helper()
	ch := Wrap(newMockChannel(in.StreamID, in), RoleClient)
	t.Cleanup(func() { _ = ch.Close() })
	envs := drainEnvelopes(t, ch, 16)
	if len(envs) == 0 {
		t.Fatal("Next emitted no envelopes")
	}
	return envs
}

// lastEnd returns the End message of envs.
func lastEnd(t *testing.T, envs []*envelope.Envelope) *envelope.GRPCEndMessage {
	t.Helper()
	end, ok := envs[len(envs)-1].Message.(*envelope.GRPCEndMessage)
	if !ok {
		t.Fatalf("last envelope = %T, want *GRPCEndMessage", envs[len(envs)-1].Message)
	}
	return end
}

// wantBody is the data frame trailerResponseEnv carries plus a trailer
// frame with payload.
func wantBody(payload string) []byte {
	body := append([]byte{}, EncodeFrame(false, false, []byte("resp"))...)
	return append(body, EncodeFrame(true, false, []byte(payload))...)
}

// T1: an edited status rewrites only grpc-status, in place; everything
// else in the trailer frame keeps its wire order, casing and duplicates.
func TestRelay_TrailerFrameEditKeepsTrailerLayout(t *testing.T) {
	out := relay(t, trailerResponseEnv(orderedTrailerPayload), RoleClient, RoleServer,
		editLastEnd(t, grpcrules.TransformRule{ActionType: grpcrules.TransformSetStatus, StatusValue: 13}))
	want := wantBody("X-B: 1\r\ngrpc-status: 13\r\nGrpc-Message: boom\r\nx-a: 2\r\nx-a: 3\r\n")
	if !bytes.Equal(out.Body, want) {
		t.Errorf("client-side body:\n got  %q\n want %q", out.Body, want)
	}
}

// T2: editing the message of an End whose grpc-status was not a number
// keeps the observed status value instead of writing grpc-status: 0.
func TestRelay_TrailerFrameEditKeepsNonNumericStatus(t *testing.T) {
	out := relay(t, trailerResponseEnv("grpc-status: abc\r\ngrpc-message: x\r\n"), RoleClient, RoleServer,
		editLastEnd(t, grpcrules.TransformRule{ActionType: grpcrules.TransformSetStatusMessage, StatusMessage: "y"}))
	want := wantBody("grpc-status: abc\r\ngrpc-message: y\r\n")
	if !bytes.Equal(out.Body, want) {
		t.Errorf("client-side body:\n got  %q\n want %q", out.Body, want)
	}
}

// T7: the recorded modified variant (EncodeWireBytes) equals what the
// Layer writes on the wire for the same edited End.
func TestEncodeWireBytes_EditedEndMatchesWire(t *testing.T) {
	envs := nextResponseEnvs(t, trailerResponseEnv(orderedTrailerPayload))
	endEnv := envs[len(envs)-1]
	transformEnd(t, endEnv, grpcrules.TransformRule{ActionType: grpcrules.TransformSetStatus, StatusValue: 13})
	got, err := EncodeWireBytes(endEnv)
	if err != nil {
		t.Fatalf("EncodeWireBytes: %v", err)
	}
	want := EncodeFrame(true, false, []byte("X-B: 1\r\ngrpc-status: 13\r\nGrpc-Message: boom\r\nx-a: 2\r\nx-a: 3\r\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeWireBytes:\n got  %q\n want %q", got, want)
	}
}

// T8: End.Trailers lists the non-status trailers in wire order with
// duplicates kept.
func TestNext_TrailerFrameEndTrailersKeepOrder(t *testing.T) {
	end := lastEnd(t, nextResponseEnvs(t, trailerResponseEnv(orderedTrailerPayload)))
	want := []envelope.KeyValue{{Name: "X-B", Value: "1"}, {Name: "x-a", Value: "2"}, {Name: "x-a", Value: "3"}}
	if !kvEqual(end.Trailers, want) {
		t.Errorf("End.Trailers:\n got  %v\n want %v", end.Trailers, want)
	}
	if end.Status != 7 || end.Message != "boom" {
		t.Errorf("End status = %d %q, want 7 \"boom\"", end.Status, end.Message)
	}
}

// TestParseResult_TrailerKVsKeepOrder pins the ordered trailer list the
// parser exposes next to the last-wins map.
func TestParseResult_TrailerKVsKeepOrder(t *testing.T) {
	res, err := DecodeBody(EncodeFrame(true, false, []byte("X-B: 1\r\nx-a: 2\nx-a: 3\r\n")), false)
	if err != nil {
		t.Fatalf("DecodeBody: %v", err)
	}
	want := []envelope.KeyValue{{Name: "X-B", Value: "1"}, {Name: "x-a", Value: "2"}, {Name: "x-a", Value: "3"}}
	if !kvEqual(res.TrailerKVs, want) {
		t.Errorf("TrailerKVs:\n got  %v\n want %v", res.TrailerKVs, want)
	}
	if res.Trailers["x-a"] != "3" {
		t.Errorf("Trailers[x-a] = %q, want last value 3", res.Trailers["x-a"])
	}
}
