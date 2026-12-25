package mcp

import (
	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/envelope/bodybuf"
)

// resendBufferRelease is a stub (USK-1428 red commit).
func resendBufferRelease(pre, preRaw *bodybuf.BodyBuffer, out *envelope.Envelope) func() {
	return func() {}
}
