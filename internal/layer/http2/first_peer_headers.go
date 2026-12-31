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
// Layer and returns a clone of its envelope, without consuming it.
func (l *Layer) FirstPeerHeaders(ctx context.Context) (*envelope.Envelope, error) {
	return nil, errors.New("not implemented")
}

// SetTargetHost overrides the TargetHost of the Layer's envelope context.
func (l *Layer) SetTargetHost(host string) {}
