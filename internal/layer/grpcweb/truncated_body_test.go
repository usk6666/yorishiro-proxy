package grpcweb

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
)

// TestRoundTrip_TruncatedBodyAnomalyReachesOppositeSide — USK-1229 review
// F-2: an HTTP/1.x response whose body the upstream cut short carries
// AnomalyTruncatedBody. Re-assembling it on the client side must keep the
// anomaly, so the client-facing HTTP/1.x Layer ends the connection
// instead of treating the exchange as answered completely.
func TestRoundTrip_TruncatedBodyAnomalyReachesOppositeSide(t *testing.T) {
	const ct = "application/grpc-web+proto"
	const detail = "connection closed after 12 of 100 Content-Length body bytes"
	resp := mustHTTPResponseEnv("s-trunc",
		[]envelope.KeyValue{{Name: "Content-Type", Value: ct}, {Name: "Content-Length", Value: "100"}},
		EncodeFrame(false, false, []byte("hello!!")), 200)
	resp.Message.(*envelope.HTTPMessage).Anomalies = []envelope.Anomaly{
		{Type: envelope.AnomalyTruncatedBody, Detail: detail},
	}

	up := Wrap(newMockChannel("s-trunc", resp), RoleClient)
	events := drainEnvelopes(t, up, 8)
	if len(events) == 0 {
		t.Fatal("upstream side emitted no events")
	}

	down := newMockChannel("s-trunc")
	hm := sendAll(t, Wrap(down, RoleServer), down, events...)
	var found bool
	for _, a := range hm.Anomalies {
		if a.Type == envelope.AnomalyTruncatedBody {
			found = true
			if a.Detail != detail {
				t.Errorf("TruncatedBody Detail = %q, want %q", a.Detail, detail)
			}
		}
	}
	if !found {
		t.Errorf("re-assembled response anomalies = %+v, want %s", hm.Anomalies, envelope.AnomalyTruncatedBody)
	}
}

// TestNext_OverMaxBodySizeResponseNotSplit — USK-1486: an inner buffered
// response carrying AnomalyBodyTooLarge (the HTTP/1.x Layer or the h2
// aggregator emitted the leading max_body_size bytes, then ends with an
// internal StreamError) is not split into gRPC-Web events: Next releases it
// and returns the inner terminal error, so the client wire stays as before
// (no response, the session resets / closes) and the Stream ends in error.
// Recording the partial as gRPC-Web flows is a documented gap.
func TestNext_OverMaxBodySizeResponseNotSplit(t *testing.T) {
	const ct = "application/grpc-web+proto"
	resp := mustHTTPResponseEnv("s-overmax",
		[]envelope.KeyValue{{Name: "Content-Type", Value: ct}},
		EncodeFrame(false, false, []byte("hello!!")), 200)
	resp.Message.(*envelope.HTTPMessage).Anomalies = []envelope.Anomaly{
		{Type: envelope.AnomalyBodyTooLarge, Detail: "max_body_size=12"},
	}
	terminal := &layer.StreamError{Code: layer.ErrorInternalError, Reason: "http1: body exceeds max size"}
	inner := newMockChannel("s-overmax", resp)
	inner.queErr = []error{terminal}

	up := Wrap(inner, RoleClient)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	env, err := up.Next(ctx)
	if env != nil {
		t.Fatalf("Next emitted %T; want no gRPC-Web event for an over-max response", env.Message)
	}
	if !errors.Is(err, terminal) {
		t.Errorf("Next error = %v, want the inner terminal StreamError", err)
	}
}
