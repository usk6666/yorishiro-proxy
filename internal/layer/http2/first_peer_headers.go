package http2

import (
	"context"
	"errors"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// ErrShutdownBeforeFirstPeerHeaders is returned by FirstPeerHeaders when
// the Layer shuts down (Close, a connection error, the peer's EOF) before
// any peer HEADERS block has been decoded.
var ErrShutdownBeforeFirstPeerHeaders = errors.New("http2: layer shutdown before first peer HEADERS")

// FirstPeerHeaders waits for the first HEADERS block the peer sends on this
// Layer and returns a copy of its envelope, without consuming it: the
// original stays queued on its Channel, which Channels() still yields.
//
// HEADERS blocks cannot interleave on one connection (RFC 9113 §6.10), so
// the first decoded block belongs to the first stream the peer opened. The
// copy carries the event, identity and context but no RawBuffer; mutating
// it does not reach the queued envelope. Every call returns a fresh copy.
//
// It returns ctx.Err() when ctx ends first and
// ErrShutdownBeforeFirstPeerHeaders when the Layer shuts down first. Only
// a ServerRole Layer captures the event; a ClientRole Layer's call waits
// for ctx or shutdown.
func (l *Layer) FirstPeerHeaders(ctx context.Context) (*envelope.Envelope, error) {
	select {
	case <-l.firstHdrCh:
		return copyFirstHeaders(l.firstHdr), nil
	default:
	}
	select {
	case <-l.firstHdrCh:
		return copyFirstHeaders(l.firstHdr), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.shutdown:
		// The reader may have captured the event and then shut down
		// (HEADERS followed by EOF); prefer the event.
		select {
		case <-l.firstHdrCh:
			return copyFirstHeaders(l.firstHdr), nil
		default:
		}
		return nil, ErrShutdownBeforeFirstPeerHeaders
	}
}

// SetTargetHost overrides EnvelopeContext.TargetHost on every envelope
// the Layer yields from now on, including envelopes already queued on a
// Channel and not yet read, and on EnvelopeContextTemplate. An empty host
// removes the override. Safe to call concurrently with the reader.
//
// The listener h2c path learns the upstream target only from the first
// stream's HEADERS, after the Layer was built; HostScope reads TargetHost.
func (l *Layer) SetTargetHost(host string) {
	if host == "" {
		l.targetHost.Store(nil)
		return
	}
	l.targetHost.Store(&host)
}

// captureFirstPeerHeaders records the first peer HEADERS envelope for
// FirstPeerHeaders. Called by the reader before the envelope is queued.
func (l *Layer) captureFirstPeerHeaders(env *envelope.Envelope) {
	if l.role != ServerRole {
		return
	}
	if _, ok := env.Message.(*H2HeadersEvent); !ok {
		return
	}
	l.firstHdrOnce.Do(func() {
		l.firstHdr = copyFirstHeaders(env)
		close(l.firstHdrCh)
	})
}

// applyTargetHost stamps the SetTargetHost override onto c.
func (l *Layer) applyTargetHost(c *envelope.EnvelopeContext) {
	if p := l.targetHost.Load(); p != nil {
		c.TargetHost = *p
	}
}

// copyFirstHeaders copies a HEADERS envelope without its RawBuffer, so the
// copy owns no spill reference that would need a Release.
func copyFirstHeaders(env *envelope.Envelope) *envelope.Envelope {
	c := &envelope.Envelope{
		StreamID:         env.StreamID,
		FlowID:           env.FlowID,
		Sequence:         env.Sequence,
		Direction:        env.Direction,
		Protocol:         env.Protocol,
		Raw:              append([]byte(nil), env.Raw...),
		RawAuthoritative: env.RawAuthoritative,
		Context:          env.Context,
	}
	if env.Message != nil {
		c.Message = env.Message.CloneMessage()
	}
	return c
}
