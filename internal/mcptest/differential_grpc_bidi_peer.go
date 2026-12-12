package mcptest

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The two peers of AssertDifferentialGRPCBidi. Neither counts frames —
// the proxy re-frames DATA per LPM — so each waits on a predicate over
// the incrementally decoded stream (h2UnitsArrived). Each runs in one
// goroutine: the client in the test goroutine, the upstream in its
// connection's serve goroutine.

// grpcBidiScript is the script both peers follow.
type grpcBidiScript struct {
	req, resp H2Message
	steps     []DifferentialGRPCBidiStep
}

// h2UnitsArrived reports whether got shows the first units units of sent
// (see h2UnitCount): the header block when one is due, at least the DATA
// bytes due (frame boundaries may differ), and the stream end once every
// unit is due.
func h2UnitsArrived(sent H2Message, units int, got H2Message) bool {
	if units == 0 {
		return true
	}
	if len(got.Headers) == 0 {
		return false
	}
	if h2DataLen(got.Data) < h2DataLen(h2DataDue(sent, units)) {
		return false
	}
	return units < h2UnitCount(sent) || got.End.Kind != H2EndNone
}

func h2DataLen(data [][]byte) int {
	n := 0
	for _, d := range data {
		n += len(d)
	}
	return n
}

// h2Progress describes got against the first units units of sent, for a
// stall report.
func h2Progress(sent H2Message, units int, got H2Message) string {
	return fmt.Sprintf("%d of %d units due; arrived: headers=%t, DATA %d of %d bytes, trailers=%t, end=%s",
		units, h2UnitCount(sent), len(got.Headers) > 0, h2DataLen(got.Data), h2DataLen(h2DataDue(sent, units)),
		len(got.Trailers) > 0, got.End)
}

// readH2Until reads frames from fr into dec, answering control frames,
// until stream id's message satisfies done. id 0 stands for the first
// stream a frame arrives on; the stream id is returned.
func readH2Until(fr *http2.Framer, dec *h2StreamDecoder, id uint32, done func(H2Message) bool) (uint32, error) {
	for id == 0 || !done(dec.message(id)) {
		f, err := fr.ReadFrame()
		if err != nil {
			return id, fmt.Errorf("read frame: %w", err)
		}
		if handled, ok := answerH2Control(fr, f); handled {
			if !ok {
				return id, fmt.Errorf("connection ended (%s)", f.Header().Type)
			}
			continue
		}
		got, _, err := dec.feed(f)
		if err != nil {
			return id, err
		}
		if id == 0 {
			id = got
		}
	}
	return id, nil
}

// serveUpstream is the upstream's h2ConnScript: per step it reads until
// the request units due so far arrived, then writes the step's response
// units. The validator makes the last step's request units end the
// request, so the returned request stream is final.
func (s grpcBidiScript) serveUpstream(fr *http2.Framer, enc *hpack.Encoder, hb *bytes.Buffer, dec *h2StreamDecoder) (H2Message, error) {
	var id uint32
	var err error
	reqDue, respDone := 0, 0
	for i, st := range s.steps {
		reqDue += st.RequestUnits
		if id, err = readH2Until(fr, dec, id, func(m H2Message) bool { return h2UnitsArrived(s.req, reqDue, m) }); err != nil {
			return H2Message{}, fmt.Errorf("step %d: %w", i+1, err)
		}
		for range st.ResponseUnits {
			if err := writeH2Unit(fr, enc, hb, id, s.resp, respDone); err != nil {
				return H2Message{}, fmt.Errorf("step %d: response unit %d: %w", i+1, respDone, err)
			}
			respDone++
		}
	}
	return dec.message(id), nil
}

// playScript runs s on the next client stream: per step it writes the
// step's request units, then reads until the response units due so far
// arrived, each step within stepTimeout. A stalled step's error names
// the step and what had arrived.
func (c *h2Client) playScript(s grpcBidiScript, stepTimeout time.Duration) (H2Message, error) {
	id := c.next
	c.next += 2
	reqDone, respDue := 0, 0
	for i, st := range s.steps {
		_ = c.conn.SetDeadline(time.Now().Add(stepTimeout))
		for range st.RequestUnits {
			if err := writeH2Unit(c.fr, c.enc, &c.hb, id, s.req, reqDone); err != nil {
				return c.dec.message(id), fmt.Errorf("step %d: write request unit %d: %w", i+1, reqDone, err)
			}
			reqDone++
		}
		respDue += st.ResponseUnits
		if _, err := readH2Until(c.fr, c.dec, id, func(m H2Message) bool { return h2UnitsArrived(s.resp, respDue, m) }); err != nil {
			got := c.dec.message(id)
			return got, fmt.Errorf("step %d stalled: %w; response: %s", i+1, err, h2Progress(s.resp, respDue, got))
		}
	}
	return c.dec.message(id), nil
}

// leg plays the script on a fresh connection, through the proxy when
// proxyAddr is set, and returns what the client decoded and the
// upstream's n-th hit. The connection stays open until the upstream saw
// the whole request, so the call ends on END_STREAM, not on a close.
func (s grpcBidiScript) leg(t *testing.T, name string, roots *x509.CertPool, proxyAddr string, up *differentialH2Upstream, n int) (client, upstream H2Message) {
	t.Helper()
	conn, err := differentialH2Dial(roots, proxyAddr, up.addr())
	if err != nil {
		t.Fatalf("mcptest: %s: %v", name, err)
	}
	defer conn.Close()
	c, err := newH2Client(conn)
	if err != nil {
		t.Fatalf("mcptest: %s: %v", name, err)
	}
	if client, err = c.playScript(s, differentialGRPCBidiStepTimeout); err != nil {
		t.Fatalf("mcptest: %s: %v", name, err)
	}
	return client, differentialH2WaitHit(t, up, n)
}
