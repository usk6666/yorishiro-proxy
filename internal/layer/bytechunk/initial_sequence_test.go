package bytechunk

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1504 (T10): the CONNECT tunnel swap records tunnel chunks on the
// CONNECT handshake's StreamID, whose Sequence 0 and 1 are the CONNECT
// request and its 2xx. WithInitialSequence(2) numbers the first chunk 2.
func TestWithInitialSequence_NumbersFromN(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
		want []int
	}{
		{"seeded at 2", []Option{WithInitialSequence(2)}, []int{2, 3, 4}},
		{"default starts at 0", nil, []int{0, 1, 2}},
		{"negative is ignored", []Option{WithInitialSequence(-1)}, []int{0, 1, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()

			l := New(server, "stream-1", envelope.Receive, tt.opts...)
			ch := <-l.Channels()
			go func() {
				for _, c := range []string{"a", "b", "c"} {
					_, _ = client.Write([]byte(c))
					time.Sleep(10 * time.Millisecond)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for i, want := range tt.want {
				env, err := ch.Next(ctx)
				if err != nil {
					t.Fatalf("Next #%d: %v", i, err)
				}
				if env.Sequence != want {
					t.Errorf("chunk #%d Sequence = %d, want %d", i, env.Sequence, want)
				}
			}
		})
	}
}
