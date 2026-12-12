package mcptest

import (
	"bufio"
	"compress/flate"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Differential oracle for WebSocket (USK-1434).
//
// AssertDifferentialWS plays a scripted, lockstep WebSocket exchange
// between a real client and a scripted plain-TCP upstream through the
// plain-HTTP forward proxy (a `ws://` absolute-form Upgrade), and checks:
//
//	(h)   the upstream read the client's Sec-WebSocket-Extensions offer
//	      verbatim, and the client read the upstream 101's value verbatim;
//	(i)   per frame, in order, the upstream read the frames the client
//	      sent: opcode, FIN, RSV1, RSV2, RSV3, MASK set (RFC 6455 §5.1),
//	      minimal length encoding and the unmasked payload; every
//	      compressed message, inflated by the oracle's own stateful
//	      inflater, equals the plaintext sent;
//	(ii)  the same for the frames the client read (MASK clear);
//	(iii) the recording is one complete "ws" stream with no variant, and
//	      per direction its WS rows (ws_opcode present), in sequence
//	      order, are the frames one to one: ws_opcode / ws_fin /
//	      ws_compressed, the body (unmasked, a compressed message
//	      decompressed), ws_close_code / ws_close_reason of a Close, and
//	      raw_bytes byte-identical to the frame the sending peer wrote.
//
// The script is the oracle - there is no direct leg. The allowed
// differences are exactly (a) the mask key, hence the masked bytes: the
// proxy re-masks every client frame with a fresh crypto/rand key
// (applySendMask, internal/layer/ws/channel.go); and (b) the compressed
// bytes of a compressed message: the proxy inflates each message and
// recompresses it with its own deflater (compressForSend, same file).
// RSV1 placement is still compared.
//
// permessage-deflate on each peer is the oracle's own stdlib codec
// (differential_ws_peer.go), independent of the proxy's. Raw bytes per
// frame come from manage export_flows (query(messages) emits raw_bytes
// only for rows without a body).
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness): masking happens at the MCP boundary and would change the
// returned bodies.

// DifferentialWSResult carries counts the oracle observed, so follow-up
// tests can guard against a vacuous run.
type DifferentialWSResult struct {
	// FlowID is the stream id of the recorded exchange.
	FlowID string
	// UpstreamFrames / ClientFrames are how many frames each peer read.
	UpstreamFrames int
	ClientFrames   int
	// RecordedSendFrames / RecordedReceiveFrames count the WS rows.
	RecordedSendFrames    int
	RecordedReceiveFrames int
	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int
}

// differentialWSStepTimeout bounds each scripted step on either peer.
const differentialWSStepTimeout = 10 * time.Second

// differentialWSKey is the client's Sec-WebSocket-Key (RFC 6455 §1.3).
const differentialWSKey = "dGhlIHNhbXBsZSBub25jZQ=="

// AssertDifferentialWS runs the WebSocket differential oracle for spec
// through the plain-HTTP forward proxy on proxyAddr (a default
// proxy_start listener) and reports every violated invariant with
// t.Errorf. A stalled leg is reported as a mismatch with the frames read
// so far; setup failures are t.Fatalf. The call must be the only proxy
// traffic on h while it runs.
func (h *Harness) AssertDifferentialWS(t *testing.T, proxyAddr string, spec DifferentialWSSpec) DifferentialWSResult {
	t.Helper()
	if err := validateDifferentialWSSpec(spec); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialWSSpec: %v", err)
	}
	_, clientTakeover, serverTakeover, _ := differentialWSDeflate(spec.Extensions)
	obs := differentialWSObservation{Extensions: spec.Extensions}
	var clientRecv, upstreamRecv []int
	for _, s := range spec.Steps {
		obs.ClientScript = append(obs.ClientScript, s.ClientSends...)
		obs.UpstreamScript = append(obs.UpstreamScript, s.UpstreamSends...)
		upstreamRecv = append(upstreamRecv, len(s.ClientSends))
		clientRecv = append(clientRecv, len(s.UpstreamSends))
	}
	var err error
	if obs.ClientWrote, err = encodeDifferentialWSFrames(obs.ClientScript, true, clientTakeover, flate.DefaultCompression, 0x3d); err != nil {
		t.Fatalf("mcptest: encode client frames: %v", err)
	}
	if obs.UpstreamWrote, err = encodeDifferentialWSFrames(obs.UpstreamScript, false, serverTakeover, flate.DefaultCompression, 0); err != nil {
		t.Fatalf("mcptest: encode upstream frames: %v", err)
	}
	up := startDifferentialWSUpstream(t, spec.Extensions, splitDifferentialWSSteps(obs.UpstreamWrote, clientRecv),
		upstreamRecv, differentialWSStepTimeout)

	seen := h.differentialFlowIDs(t)
	conn, err := net.DialTimeout("tcp", proxyAddr, differentialWSStepTimeout)
	if err != nil {
		t.Fatalf("mcptest: dial proxy %s: %v", proxyAddr, err)
	}
	br := bufio.NewReader(conn)
	obs.ClientGotExtensions, err = differentialWSClientHandshake(conn, br, up.addr(), spec.Extensions)
	if err == nil {
		obs.ClientReceived, err = playDifferentialWSPeer(conn, br, true,
			splitDifferentialWSSteps(obs.ClientWrote, upstreamRecv), clientRecv, differentialWSStepTimeout)
	}
	_ = conn.Close()
	if err != nil {
		obs.ClientErr = err.Error()
	}
	obs.UpstreamReceived, obs.UpstreamGotExtensions, err = up.wait(differentialWSStepTimeout * time.Duration(len(spec.Steps)+2))
	if err != nil {
		obs.UpstreamErr = err.Error()
	}
	obs.UpstreamConns = up.acceptCount()

	res := DifferentialWSResult{
		UpstreamFrames: len(obs.UpstreamReceived), ClientFrames: len(obs.ClientReceived), UpstreamConns: obs.UpstreamConns,
	}
	var newFlows int
	res.FlowID, newFlows = h.waitDifferentialRawFlow(t, seen)
	if res.FlowID == "" {
		reportDifferentialMismatches(t, compareDifferentialWSLegs(obs))
		t.Fatalf("mcptest: no finished stream for the exchange within %v (%d new streams)", differentialPollTimeout, newFlows)
	}
	raw := h.fetchDifferentialRawRecording(t, res.FlowID, "ws")
	obs.Recorded = differentialWSRecording{
		Protocol: raw.Protocol, State: raw.State, NewFlows: newFlows, Rows: raw.Chunks,
		HasOriginalRequest: raw.HasOriginalRequest, HasOriginalResponse: raw.HasOriginalResponse,
	}
	for _, r := range raw.Chunks {
		if _, ok := r.Metadata["ws_opcode"]; ok && r.Direction == "send" {
			res.RecordedSendFrames++
		} else if ok && r.Direction == "receive" {
			res.RecordedReceiveFrames++
		}
	}
	reportDifferentialMismatches(t, compareDifferentialWS(obs))
	return res
}

// splitDifferentialWSSteps groups one peer's encoded frames by step:
// step i takes counts[i] frames (that step's sends of that peer).
func splitDifferentialWSSteps(wrote [][]byte, counts []int) [][][]byte {
	out := make([][][]byte, len(counts))
	off := 0
	for i, n := range counts {
		out[i] = wrote[off : off+n]
		off += n
	}
	return out
}

// differentialWSClientHandshake writes the absolute-form upgrade request
// for ws://target/differential/ws to the forward proxy, offering
// extensions when non-empty, and reads the 101. It returns every
// Sec-WebSocket-Extensions value of the 101.
func differentialWSClientHandshake(c net.Conn, br *bufio.Reader, target, extensions string) ([]string, error) {
	_ = c.SetDeadline(time.Now().Add(differentialWSStepTimeout))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	req := "GET http://" + target + "/differential/ws HTTP/1.1\r\nHost: " + target + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + differentialWSKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n"
	if extensions != "" {
		req += "Sec-WebSocket-Extensions: " + extensions + "\r\n"
	}
	if _, err := c.Write([]byte(req + "\r\n")); err != nil {
		return nil, fmt.Errorf("handshake: write upgrade request: %w", err)
	}
	status, headers, err := readDifferentialWSHead(br)
	if err != nil {
		return nil, fmt.Errorf("handshake: read 101: %w", err)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 101 ") {
		return nil, fmt.Errorf("handshake: status line %q, want 101", status)
	}
	if got := differentialWSHeader(headers, "Sec-WebSocket-Accept"); len(got) != 1 || got[0] != computeWSAccept(differentialWSKey) {
		return nil, fmt.Errorf("handshake: Sec-WebSocket-Accept %q", got)
	}
	return differentialWSHeader(headers, "Sec-WebSocket-Extensions"), nil
}
