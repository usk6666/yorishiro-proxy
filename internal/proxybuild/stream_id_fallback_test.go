package proxybuild

import (
	"context"
	"errors"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/session"
)

func TestWithStreamIDFallback(t *testing.T) {
	errCanceled := errors.New("client.Next: canceled")
	tests := []struct {
		name      string
		fallback  string
		sessionID string
		wantID    string
	}{
		{name: "empty session id uses fallback", fallback: "h2-stream", sessionID: "", wantID: "h2-stream"},
		{name: "session id passes through", fallback: "h2-stream", sessionID: "sess", wantID: "sess"},
		{name: "empty fallback keeps empty id", fallback: "", sessionID: "", wantID: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotID string
			var gotErr error
			calls := 0
			opts := session.SessionOptions{OnComplete: func(_ context.Context, id string, err error) {
				calls++
				gotID, gotErr = id, err
			}}
			wrapped := withStreamIDFallback(opts, tt.fallback)
			wrapped.OnComplete(context.Background(), tt.sessionID, errCanceled)
			if calls != 1 || gotID != tt.wantID || !errors.Is(gotErr, errCanceled) {
				t.Errorf("OnComplete calls=%d id=%q err=%v, want 1 call with id %q and the session error", calls, gotID, gotErr, tt.wantID)
			}
		})
	}

	t.Run("nil OnComplete stays nil", func(t *testing.T) {
		if got := withStreamIDFallback(session.SessionOptions{}, "h2-stream"); got.OnComplete != nil {
			t.Error("OnComplete was set on options that had none")
		}
	})
}
