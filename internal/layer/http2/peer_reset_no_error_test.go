package http2

import (
	"testing"
)

// USK-1423: a peer RST_STREAM(NO_ERROR) marks the stream so a forwarder
// streaming a request body can tell "the Send completed with nil because
// the peer no longer wants the body" from "the Send was written". The mark
// is set only by NO_ERROR, never by another code or before any reset, and
// it is visible once the reset released the blocked Send.
func TestChannel_PeerResetNoError(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
		want bool
	}{
		{"NO_ERROR", ErrCodeNo, true},
		{"CANCEL", ErrCodeCancel, false},
		{"REFUSED_STREAM", ErrCodeRefusedStream, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, peer, frames, cleanup := fcClientSetup(t, true)
			defer cleanup()

			lc1 := fcOpenPost(t, l)
			pr, ok := lc1.(interface{ PeerResetNoError() bool })
			if !ok {
				t.Fatalf("%T has no PeerResetNoError method", lc1)
			}
			dataErr := fcSendBlocked(t, lc1, frames, 1, true)
			if pr.PeerResetNoError() {
				t.Fatal("PeerResetNoError = true before any RST_STREAM")
			}
			if err := peer.wr.WriteRSTStream(1, tc.code); err != nil {
				t.Fatal(err)
			}
			_ = waitSendResult(t, dataErr, fcProbeTimeout, "blocked DATA after RST_STREAM")
			if got := pr.PeerResetNoError(); got != tc.want {
				t.Errorf("PeerResetNoError after RST_STREAM(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
