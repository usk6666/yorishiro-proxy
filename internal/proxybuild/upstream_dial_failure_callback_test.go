package proxybuild

import (
	"context"
	"errors"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/connector"
)

// TestUpstreamDialFailureCallback_FieldMapping is test-plan 8: the adapter
// records one self-contained State="error" Stream with the dial-failure
// label, no BlockedBy, and the via / target / error tags.
func TestUpstreamDialFailureCallback_FieldMapping(t *testing.T) {
	store := &recordingFlowStore{}
	rec := newBlockedConnRecorder(store, "lst", nil, nil)
	cb := upstreamDialFailureCallback(rec)
	if cb == nil {
		t.Fatal("upstreamDialFailureCallback(non-nil recorder) = nil")
	}
	ctx := connector.ContextWithConnID(context.Background(), "conn-1")
	cb(ctx, connector.UpstreamDialFailure{
		Via:        "connect",
		Target:     "dead.example:8080",
		Host:       "dead.example",
		ClientAddr: "127.0.0.1:5555",
		Protocol:   "http",
		Scheme:     "http",
		Err:        errors.New("dial tcp: connection refused"),
	})
	if got := len(store.saved); got != 1 {
		t.Fatalf("saved %d Streams, want 1", got)
	}
	st := store.saved[0]
	if st.State != "error" || st.FailureReason != connector.UpstreamDialFailureReason || st.BlockedBy != "" {
		t.Errorf("State=%q FailureReason=%q BlockedBy=%q, want error / %s / empty", st.State, st.FailureReason, st.BlockedBy, connector.UpstreamDialFailureReason)
	}
	if st.Protocol != "http" || st.Scheme != "http" {
		t.Errorf("Protocol=%q Scheme=%q, want http / http", st.Protocol, st.Scheme)
	}
	if st.ConnID != "conn-1" || st.ListenerName != "lst" {
		t.Errorf("ConnID=%q ListenerName=%q, want conn-1 / lst", st.ConnID, st.ListenerName)
	}
	if st.ConnInfo == nil || st.ConnInfo.ClientAddr != "127.0.0.1:5555" || st.ConnInfo.ServerAddr != "" {
		t.Errorf("ConnInfo = %+v, want ClientAddr 127.0.0.1:5555 and no ServerAddr", st.ConnInfo)
	}
	want := map[string]string{
		"via":    "connect",
		"target": "dead.example:8080",
		"error":  "dial tcp: connection refused",
	}
	if len(st.Tags) != len(want) {
		t.Errorf("Tags = %v, want exactly %v", st.Tags, want)
	}
	for k, v := range want {
		if st.Tags[k] != v {
			t.Errorf("Tags[%s] = %q, want %q", k, st.Tags[k], v)
		}
	}
}

// TestUpstreamDialFailureCallback_NilRecorder: no flow store → no callback,
// so the handlers only log.
func TestUpstreamDialFailureCallback_NilRecorder(t *testing.T) {
	if cb := upstreamDialFailureCallback(nil); cb != nil {
		t.Error("upstreamDialFailureCallback(nil) != nil")
	}
}
