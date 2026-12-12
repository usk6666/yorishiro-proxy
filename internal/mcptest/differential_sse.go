package mcptest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Differential oracle for Server-Sent Events over HTTP/1.1 (USK-1433).
//
// AssertDifferentialSSE sends one absolute-form GET (Accept:
// text/event-stream) through the plain-HTTP forward proxy to a scripted
// plain-TCP upstream that answers with a scripted SSE response, and
// checks:
//
//	(i)   the client read the upstream's response head byte-for-byte;
//	(ii)  close-delimited: the client read exactly the body bytes the
//	      upstream wrote. Chunked: the client read a well-formed chunked
//	      body ending "0\r\n\r\n" whose de-chunked bytes are exactly the
//	      upstream's de-chunked body;
//	(iii) the recording is one complete "sse" stream with no variant, and
//	      the raw bytes of its SSE event rows (metadata protocol "sse",
//	      semantic), concatenated in sequence order, rebuild the wire:
//	      close-delimited, the upstream body exactly; chunked, the
//	      upstream's event blocks (the de-chunked body without the blocks
//	      that emit nothing), while the h1-chunk overlay rows rebuild the
//	      chunked wire body verbatim - sizes, extensions, last chunk and
//	      trailers;
//	(iv)  the event rows' (sse_event, body, sse_id, sse_retry_ms), in
//	      order, are the emissions of the oracle's own reference parser
//	      (differential_sse_spec.go) for the stream.
//
// The script is the oracle - there is no direct leg. An event the
// pipeline did not change is forwarded as the raw bytes the upstream
// sent (relaySSEEvent / sseEventWireBytes, internal/session/session.go),
// so close-delimited there is no allowed difference. With chunked
// framing the proxy writes each event as one chunk of its own
// (writeEventToClient) and ends with a bare last chunk
// (finalizeSSEEventLoop): chunk boundaries, extensions and trailers on
// the client leg are the only allowed difference. Per-event raw
// boundaries are not compared either: the proxy's boundary reader may
// fold a byte into the next event (a lone stray blank line:
// "data: a\n\n\ndata: b\n\n" records "data: a\n\n" and "\ndata: b\n\n"),
// so only concatenations are.
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness): masking happens at the MCP boundary.

// DifferentialSSEFraming is how the upstream delimits the response body.
type DifferentialSSEFraming int

const (
	// DifferentialSSEConnectionClose sends "Connection: close" and ends
	// the body by closing the connection.
	DifferentialSSEConnectionClose DifferentialSSEFraming = iota
	// DifferentialSSEOpenEnded sends an HTTP/1.1 head with neither
	// Content-Length, Transfer-Encoding nor Connection: close, and ends
	// the body by closing the connection (RFC 9112 §6.3 rule 8).
	DifferentialSSEOpenEnded
	// DifferentialSSEChunked frames the body with Transfer-Encoding:
	// chunked and keeps the connection open after the last chunk until
	// the client has read it.
	DifferentialSSEChunked
)

func (f DifferentialSSEFraming) String() string {
	switch f {
	case DifferentialSSEConnectionClose:
		return "connection-close"
	case DifferentialSSEOpenEnded:
		return "open-ended"
	case DifferentialSSEChunked:
		return "chunked"
	}
	return fmt.Sprintf("DifferentialSSEFraming(%d)", int(f))
}

// DifferentialSSESpec describes one SSE response for AssertDifferentialSSE.
type DifferentialSSESpec struct {
	Framing DifferentialSSEFraming
	// Body is the event stream (the de-chunked body). It must emit at
	// least one event and end with the blank line of its last block.
	Body []byte
	// ChunkSizes (chunked only) are the data sizes of the leading chunks;
	// the remainder of Body forms one more chunk.
	ChunkSizes []int
	// ChunkExt (chunked only), when non-empty, follows every chunk size
	// as ";ChunkExt".
	ChunkExt string
	// Trailers (chunked only) is the trailer section, each field line
	// ending in CRLF.
	Trailers string
	// MaxWrite, when > 0, splits the upstream's response (head and body)
	// into writes of at most MaxWrite bytes with a short pause between
	// them, making split reads at the proxy likely (the kernel may still
	// coalesce writes, so exact read boundaries are not guaranteed).
	MaxWrite int
}

// DifferentialSSEResult carries what the oracle observed, so follow-up
// tests can guard against a vacuous run.
type DifferentialSSEResult struct {
	// FlowID is the stream id of the recorded exchange.
	FlowID string
	// UpstreamWrote / ClientReceived are the whole responses each end
	// wrote / read.
	UpstreamWrote  []byte
	ClientReceived []byte
	// EventRows / ChunkRows count the recorded SSE event rows and h1-chunk
	// overlay rows; WantEvents is how many events the stream emits.
	EventRows  int
	ChunkRows  int
	WantEvents int
	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int
}

// differentialSSETimeout bounds every leg's reads and writes.
const differentialSSETimeout = 10 * time.Second

// AssertDifferentialSSE runs the SSE differential oracle for spec
// through the plain-HTTP forward proxy on proxyAddr (a default
// proxy_start listener) and reports every violated invariant with
// t.Errorf. A stalled leg is reported as a mismatch with the bytes read
// so far; setup failures are t.Fatalf. The call must be the only proxy
// traffic on h while it runs.
func (h *Harness) AssertDifferentialSSE(t *testing.T, proxyAddr string, spec DifferentialSSESpec) DifferentialSSEResult {
	t.Helper()
	if err := validateDifferentialSSESpec(spec); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialSSESpec: %v", err)
	}
	chunked := spec.Framing == DifferentialSSEChunked
	obs := differentialSSEObservation{
		Chunked:      chunked,
		Stream:       spec.Body,
		UpstreamHead: differentialSSEHead(spec.Framing),
		UpstreamBody: spec.Body,
	}
	if chunked {
		obs.UpstreamBody = frameDifferentialSSEChunked(spec.Body, spec.ChunkSizes, spec.ChunkExt, spec.Trailers)
	}
	response := append(append([]byte(nil), obs.UpstreamHead...), obs.UpstreamBody...)
	up := startDifferentialSSEUpstream(t, response, spec.MaxWrite, chunked, differentialSSETimeout)

	seen := h.differentialFlowIDs(t)
	received, err := runDifferentialSSEClient(proxyAddr, up.addr(), chunked, differentialSSETimeout)
	up.release()
	if err != nil {
		obs.ClientErr = err.Error()
	}
	obs.ClientHead, obs.ClientBody = splitDifferentialSSEHead(received)
	_, wrote, err := up.wait(differentialSSETimeout)
	if err != nil {
		obs.UpstreamErr = err.Error()
	}
	if !bytes.Equal(wrote, response) && err == nil {
		obs.UpstreamErr = fmt.Sprintf("wrote %d of %d response bytes", len(wrote), len(response))
	}
	obs.UpstreamConns = up.acceptCount()

	blocks, _ := parseDifferentialSSE(spec.Body)
	want, _ := differentialSSEEmissions(blocks)
	res := DifferentialSSEResult{
		UpstreamWrote: wrote, ClientReceived: received, WantEvents: len(want), UpstreamConns: obs.UpstreamConns,
	}
	var newFlows int
	res.FlowID, newFlows = h.waitDifferentialRawFlow(t, seen)
	if res.FlowID == "" {
		reportDifferentialMismatches(t, compareDifferentialSSELegs(obs))
		t.Fatalf("mcptest: no finished stream for the exchange within %v (%d new streams)", differentialPollTimeout, newFlows)
	}
	raw := h.fetchDifferentialRawRecording(t, res.FlowID, "sse")
	obs.Recorded = differentialSSERecording{
		Protocol: raw.Protocol, State: raw.State, NewFlows: newFlows, Rows: raw.Chunks,
		HasOriginalRequest: raw.HasOriginalRequest, HasOriginalResponse: raw.HasOriginalResponse,
	}
	events, chunks := differentialSSEEventRows(raw.Chunks)
	res.EventRows, res.ChunkRows = len(events), len(chunks)
	reportDifferentialMismatches(t, compareDifferentialSSE(obs))
	return res
}

// differentialSSEHead is the response head the upstream writes for f.
// Header names keep mixed casing so a normalised head would show.
func differentialSSEHead(f DifferentialSSEFraming) []byte {
	head := "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nCache-Control: no-cache\r\nX-Differential-SSE: " + f.String() + "\r\n"
	switch f {
	case DifferentialSSEConnectionClose:
		head += "Connection: close\r\n"
	case DifferentialSSEChunked:
		head += "Transfer-Encoding: chunked\r\n"
	}
	return []byte(head + "\r\n")
}

// validateDifferentialSSESpec rejects a spec the oracle cannot judge: a
// stream that emits no event (no event row to compare), or that ends
// inside a block (the reference parser discards it, the proxy records
// it), and chunked-only options on a close-delimited body.
func validateDifferentialSSESpec(spec DifferentialSSESpec) error {
	if spec.Framing < DifferentialSSEConnectionClose || spec.Framing > DifferentialSSEChunked {
		return fmt.Errorf("unknown framing %d", int(spec.Framing))
	}
	blocks, rest := parseDifferentialSSE(spec.Body)
	if len(rest) != 0 {
		return fmt.Errorf("body ends inside a block: %q", rest)
	}
	if events, _ := differentialSSEEmissions(blocks); len(events) == 0 {
		return fmt.Errorf("body emits no event")
	}
	if spec.MaxWrite < 0 {
		return fmt.Errorf("negative MaxWrite")
	}
	if spec.Framing != DifferentialSSEChunked {
		if len(spec.ChunkSizes) > 0 || spec.ChunkExt != "" || spec.Trailers != "" {
			return fmt.Errorf("chunk options on a %s body", spec.Framing)
		}
		return nil
	}
	for _, n := range spec.ChunkSizes {
		if n <= 0 {
			return fmt.Errorf("chunk size %d", n)
		}
	}
	if strings.ContainsAny(spec.ChunkExt, "\r\n") {
		return fmt.Errorf("ChunkExt %q contains CR or LF", spec.ChunkExt)
	}
	if spec.Trailers != "" && !strings.HasSuffix(spec.Trailers, "\r\n") {
		return fmt.Errorf("spec.Trailers %q does not end in CRLF", spec.Trailers)
	}
	return nil
}

// runDifferentialSSEClient sends the GET for http://target/differential/sse
// to the forward proxy at proxyAddr and returns every byte it read: to
// EOF for a close-delimited body, through the end of the chunked body
// otherwise. It returns the bytes read so far with the error that ended
// the read early.
func runDifferentialSSEClient(proxyAddr, target string, chunked bool, d time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, d)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(d))
	req := "GET http://" + target + "/differential/sse HTTP/1.1\r\nHost: " + target + "\r\nAccept: text/event-stream\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}
	var got []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if chunked {
			if _, body := splitDifferentialSSEHead(got); body != nil {
				if _, _, complete, derr := dechunkDifferentialSSE(body); complete || derr != nil {
					return got, nil
				}
			}
		}
		if errors.Is(err, io.EOF) && !chunked {
			return got, nil
		}
		if err != nil {
			return got, fmt.Errorf("read response (%d bytes so far): %w", len(got), err)
		}
	}
}

// splitDifferentialSSEHead splits b after its first CRLF CRLF; body is
// nil when b holds no complete head.
func splitDifferentialSSEHead(b []byte) (head, body []byte) {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		return b, nil
	}
	return b[:i+4], b[i+4:]
}
