package mcp

import (
	"context"
	"sync"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
	"github.com/usk6666/yorishiro-proxy/internal/pipeline"
)

// noopRelease is the release func of a resend result that holds no
// spilled buffers.
func noopRelease() {}

// runResendPipeline runs p on a response envelope read from the resend /
// fuzz upstream Channel and returns the Pipeline's output together with a
// release func for the buffer references that run leaves outstanding
// (USK-1428).
//
// resend_http / fuzz_http drive the Pipeline directly instead of through
// session.RunSession, so the session backstop (session.runPipelineTracked +
// bodyBufRegistry) that releases spilled buffers on the live path never
// runs here. Call release once the envelope is no longer read — after
// RecordStep (inside Run) and after the MCP result is formatted, never
// before: the recorded variants and the result read the buffers.
func runResendPipeline(ctx context.Context, p *pipeline.Pipeline, env *envelope.Envelope) (*envelope.Envelope, func()) {
	var pre *bodybuf.BodyBuffer
	preRaw := env.RawBuffer
	if m, ok := env.Message.(*envelope.HTTPMessage); ok && m != nil {
		pre = m.BodyBuffer
	}
	o := p.RunDetailed(ctx, env)
	var resp *envelope.Envelope
	if o.Action == pipeline.Respond {
		resp = o.Response
	}
	return o.Envelope, resendBufferRelease(pre, preRaw, o.Envelope, resp)
}

// resendBufferRelease returns an idempotent func that releases the
// references one Pipeline run left on the input envelope's buffers: pre is
// the input's HTTPMessage.BodyBuffer and preRaw its Envelope.RawBuffer,
// both captured before the run; out is the run's output, and resp the
// synthetic response of a Respond outcome (nil otherwise).
//
// It applies the same accounting as session.runPipelineTracked — keep the
// two in step:
//
//   - BodyBuffer: once for the Pipeline snapshot (Pipeline.RunDetailed
//     Clones the input, which Retains it), plus once for the Layer's own
//     reference only while out still points at pre. A plugin that replaced
//     the body already released the Layer reference
//     (pipeline.releaseDroppedBody).
//   - RawBuffer: twice, unconditionally — snapshot and Layer. A plugin
//     MessageOnly substitute sets its RawBuffer to nil without releasing
//     (pluginDispatcher.applyMessageOnly and the raw-wins path in
//     internal/pipeline/plugin_dispatch.go), so out.RawBuffer says
//     nothing about the outstanding references. An h2 RawBuffer may be
//     memory-backed; it is refcounted all the same.
//   - resp (Respond only): its BodyBuffer and RawBuffer once each, as
//     session.bodyBufRegistry.trackEnvelope does. Under the same contract
//     a synthesizer must not alias the input's buffers without an extra
//     Retain. No Step attaches buffers to a receive-side Respond today.
//
// The decision is taken now, from out as the run returned it. Do not use
// out.ReleaseBuffers() instead: it releases once and reads the output's
// fields, which misses the snapshot reference and the RawBuffer a
// substitute dropped.
func resendBufferRelease(pre, preRaw *bodybuf.BodyBuffer, out, resp *envelope.Envelope) func() {
	bodyReleases := 0
	if pre != nil {
		bodyReleases = 1
		if out != nil {
			if m, ok := out.Message.(*envelope.HTTPMessage); ok && m != nil && m.BodyBuffer == pre {
				bodyReleases = 2
			}
		}
	}
	var respBody, respRaw *bodybuf.BodyBuffer
	if resp != nil {
		respRaw = resp.RawBuffer
		if m, ok := resp.Message.(*envelope.HTTPMessage); ok && m != nil {
			respBody = m.BodyBuffer
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for i := 0; i < bodyReleases; i++ {
				_ = pre.Release()
			}
			if preRaw != nil {
				_ = preRaw.Release()
				_ = preRaw.Release()
			}
			if respBody != nil {
				_ = respBody.Release()
			}
			if respRaw != nil {
				_ = respRaw.Release()
			}
		})
	}
}
