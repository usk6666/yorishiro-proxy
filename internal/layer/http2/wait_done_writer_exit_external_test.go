package http2_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http2"
	"github.com/usk6666/yorishiro-proxy/internal/layer/httpaggregator"
)

// TestAggregatorSend_FirstHeadersAfterWriterExit drives the upstream-side
// aggregator's HTTPMessage Send on a stream opened before the upstream
// closed the connection, sent after the Layer's writer exited. Send must
// return ErrWriterClosed instead of blocking.
func TestAggregatorSend_FirstHeadersAfterWriterExit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	closeCh := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		<-closeCh
	}()
	defer func() { <-srvDone }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		close(closeCh)
		t.Fatalf("dial: %v", err)
	}
	l, err := http2.New(conn, "aggregator-writer-exit", http2.ClientRole)
	if err != nil {
		close(closeCh)
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	stream, err := l.OpenStream(context.Background())
	if err != nil {
		close(closeCh)
		t.Fatalf("OpenStream: %v", err)
	}
	agg := httpaggregator.Wrap(stream, httpaggregator.RoleClient, nil, httpaggregator.WrapOptions{})

	close(closeCh)
	select {
	case <-http2.WriterDoneForTest(l):
	case <-time.After(5 * time.Second):
		t.Fatal("writer goroutine did not exit after the upstream closed")
	}

	env := &envelope.Envelope{
		Direction: envelope.Send,
		Protocol:  envelope.ProtocolHTTP,
		Message: &envelope.HTTPMessage{
			Method: "GET", Scheme: "https", Authority: "example.com", Path: "/",
		},
	}
	sendErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		sendErr <- agg.Send(ctx, env)
	}()
	select {
	case err := <-sendErr:
		if !errors.Is(err, http2.ErrWriterClosed) {
			t.Fatalf("aggregator Send = %v, want ErrWriterClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("aggregator Send did not return within 1s after the writer exited")
	}
}
