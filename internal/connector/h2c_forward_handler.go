package connector

import (
	"context"
	"io"
	"log/slog"
	"time"
)

// H2CForwardHandlerConfig holds the dependencies of NewH2CForwardHandler.
type H2CForwardHandlerConfig struct {
	BuildCfg               *BuildConfig
	OnHTTP2Stack           OnHTTP2StackFunc
	OnUpstreamDialFailure  OnUpstreamDialFailureFunc
	RequestTimeout         time.Duration
	RequestTimeoutProvider func() time.Duration
	RequestTimeoutDisabled func() bool
	Logger                 *slog.Logger
}

// NewH2CForwardHandler returns the listener's h2c prior-knowledge handler.
func NewH2CForwardHandler(cfg H2CForwardHandlerConfig) HandlerFunc {
	return func(ctx context.Context, pc *PeekConn) error {
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, pc)
		_ = pc.Close()
		return nil
	}
}
