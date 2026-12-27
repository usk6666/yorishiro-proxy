package http1

import (
	"fmt"
	"strings"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
	"github.com/usk6666/yorishiro-proxy/internal/layer"
	"github.com/usk6666/yorishiro-proxy/internal/layer/http1/parser"
)

// USK-1420: a request asking for "Expect: 100-continue" whose body the
// proxy must read whole before it forwards anything (the buffered body
// path: an intercept / replace_body rule, a Safety input rule targeting
// the body, a plugin on_request hook) is answered "100 Continue" by the
// proxy itself. Otherwise a client that waits for the interim response
// before sending its body and a proxy that waits for the body before
// sending the head upstream wait for each other.
//
// This knowingly deviates from RFC 9110 §10.1.1, which leaves the 100 to
// the origin: forwarding the head first would let the request reach the
// upstream before the Input Filter, Intercept and plugin header rewrites
// saw it whole (RFC-001 §3.7). The cost is that the client sends its body
// even when the upstream would have refused on the head alone. The Expect
// header is still forwarded verbatim, and an upstream 100 is relayed to
// the client unchanged (RFC 9110 §15.2 allows more than one 1xx). A
// streamed request needs none of this: its head goes upstream at once and
// the upstream's 100 reaches the client.

// continueResponse is the interim response the proxy writes.
const continueResponse = "HTTP/1.1 100 Continue\r\n\r\n"

// continueStatusLine is the Detail of the ProxyContinue anomaly.
const continueStatusLine = "HTTP/1.1 100 Continue"

// expectsContinue reports whether any Expect field line of headers carries
// the 100-continue expectation as a member of its comma-separated list,
// compared case-insensitively after trimming optional whitespace.
func expectsContinue(headers parser.RawHeaders) bool {
	for _, v := range headers.Values("Expect") {
		for _, member := range strings.Split(v, ",") {
			if strings.EqualFold(strings.Trim(member, " \t"), "100-continue") {
				return true
			}
		}
	}
	return false
}

// needsProxyContinue reports whether the proxy answers rawReq with its own
// 100 Continue before reading the body under mode: a client-facing
// HTTP/1.1 request that frames body bytes, asks for 100-continue, and whose
// body is read before the request is emitted (Buffer, or BufferUpTo unless
// its declared length is over the probe limit and it streams at once).
// HTTP/1.0 clients cannot receive a 1xx (RFC 9110 §15.2).
func (c *channel) needsProxyContinue(rawReq *parser.RawRequest, framing parser.BodyFraming, mode layer.BodyMode) bool {
	if c.direction != envelope.Send || !framing.HasBody() || rawReq.Proto == "HTTP/1.0" {
		return false
	}
	switch mode.Kind {
	case layer.BodyBuffer:
	case layer.BodyBufferUpTo:
		if framing.ContentLength >= 0 && framing.ContentLength > c.probeLimit(mode.Limit) {
			return false
		}
	default:
		return false
	}
	return expectsContinue(rawReq.Headers)
}

// sendProxyContinue writes the proxy's 100 Continue to the client and
// records it on msg as AnomalyProxyContinue. Client writes are serialised
// with Channel.Send by the Layer's writeMu.
func (c *channel) sendProxyContinue(msg *envelope.HTTPMessage) error {
	c.layer.writeMu.Lock()
	_, err := c.layer.conn.Write([]byte(continueResponse))
	c.layer.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("http1: write 100 Continue: %w", err)
	}
	msg.Anomalies = append(msg.Anomalies, envelope.Anomaly{
		Type:   envelope.AnomalyProxyContinue,
		Detail: continueStatusLine,
	})
	return nil
}
