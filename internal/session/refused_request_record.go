package session

import (
	"context"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// AggregatorRefusedRequestRecordOption assembles the
// httpaggregator.WithRefusedRequestRecordCallback Option the orchestrator
// layers onto the client-side httpaggregator.Wrap (USK-1485). A buffered
// HTTP/2 request refused over max_body_size never reaches the session's
// Pipeline — the client-side Next returns the refusal error instead — so
// the callback records it, and the 413 the aggregator wrote, through the
// same record-only Pipeline the h2-frame overlay uses
// (h2FrameRecordPipeline: scope + budget + Record; no Safety, plugin,
// Intercept or Transform Step runs on a request the proxy refused).
//
// The envelopes are semantic rows (WireLevel cleared): the Send Flow with
// the request's head, the leading max_body_size body bytes, every DATA
// byte received and AnomalyBodyTooLarge, and the synthetic Receive Flow of
// the 413. sessionStreamID, when non-empty, rewrites their StreamID to the
// session-scope Stream, as the h2-frame closure does.
//
// Returns an Option installing a nil callback (no-op) when p is nil.
func AggregatorRefusedRequestRecordOption(ctx context.Context, p *pipeline.Pipeline, sessionStreamID string) httpaggregator.WrapOption {
	recPipeline := h2FrameRecordPipeline(p)
	if recPipeline == nil {
		return httpaggregator.WithRefusedRequestRecordCallback(nil)
	}
	return httpaggregator.WithRefusedRequestRecordCallback(func(req, resp *envelope.Envelope) {
		for _, env := range []*envelope.Envelope{req, resp} {
			if env == nil {
				continue
			}
			if sessionStreamID != "" {
				env.StreamID = sessionStreamID
			}
			env.Context.WireLevel = ""
			runRecordOnly(ctx, recPipeline, env)
		}
	})
}

// runRecordOnly runs env through the record-only Pipeline and releases the
// buffer references the Pipeline's variant snapshot took (Envelope.Clone
// Retains env's BodyBuffer and RawBuffer). On the session path the
// runPipelineTracked backstop owns them; this envelope never reaches it.
// The producer's own references stay with the producer (the aggregator
// releases them when the callback returns).
func runRecordOnly(ctx context.Context, p *pipeline.Pipeline, env *envelope.Envelope) {
	preRaw := env.RawBuffer
	var pre *bodybuf.BodyBuffer
	if m, ok := env.Message.(*envelope.HTTPMessage); ok && m != nil {
		pre = m.BodyBuffer
	}
	_, _, _ = p.Run(ctx, env)
	if pre != nil {
		_ = pre.Release()
	}
	if preRaw != nil {
		_ = preRaw.Release()
	}
}
