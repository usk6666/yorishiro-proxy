package mcptest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Differential oracle for raw TCP (USK-1432).
//
// AssertDifferentialRaw plays a scripted exchange between a real TCP
// client and a scripted TCP upstream through a tcp_forwards listener
// pinned to protocol "raw" (the bytechunk relay), and checks three
// invariants per direction on the concatenated bytes:
//
//	(i)   the upstream received exactly the bytes the client sent;
//	(ii)  the client received exactly the bytes the upstream sent;
//	(iii) the recorded raw chunks, concatenated in sequence order per
//	      direction, are exactly those wire bytes - both their bodies
//	      and their stored raw_bytes; the flow is one
//	      complete "raw" flow with only semantic send/receive rows,
//	      unique sequences per direction and no variant.
//
// The script itself is the oracle — there is no direct leg: TCP carries
// the bytes unchanged, so concat(ClientSends) and concat(UpstreamSends)
// are what each peer must read. The only allowed difference is where the
// byte stream is cut into chunks (TCP keeps no boundaries), so nothing
// compares chunk sizes or counts.
//
// The tcp_forwards entry is pinned to "raw": the default ("auto") peeks
// the first bytes and routes HTTP-looking input to the HTTP/1.x layer,
// which is not the path under test. DifferentialRawSpec.Entry instead
// runs the exchange through a CONNECT or SOCKS5 tunnel of the main
// listener, optionally inside TLS (InnerTLS, USK-1533); the script must
// then not start with HTTP- or TLS-looking client bytes. Recorded chunks are read from
// query(messages) `body` with offset paging (the L7 projection,
// Flow.Body), and each chunk's separately stored L4 projection
// (Flow.RawBytes) from manage export_flows: query(messages) emits
// raw_bytes only for rows without a body, and query(flow)
// raw_request/raw_response hold a single chunk each. (iii) checks the two
// projections independently.
//
// (iii) assumes no Output SafetyFilter preset is active (the default
// harness): masking happens at the MCP boundary and would change the
// returned bytes.

// DifferentialRawStep is one round of a raw exchange. At least one side
// must be non-empty; an empty ClientSends makes the step server-first.
type DifferentialRawStep struct {
	// ClientSends is written by the client at the start of the step.
	ClientSends []byte
	// UpstreamSends is written by the upstream once it has read every
	// ClientSends byte up to and including this step.
	UpstreamSends []byte
}

// DifferentialRawSpec describes one exchange for AssertDifferentialRaw.
type DifferentialRawSpec struct {
	Steps []DifferentialRawStep
	// Entry selects how the client reaches the upstream:
	// DifferentialRawEntryTCPForward (the zero value), or a tunnel on the
	// proxy listener started with no further config —
	// DifferentialRawEntryCONNECT or DifferentialRawEntrySOCKS5 (NO_AUTH,
	// IPv4 destination). A tunnel leaves the route to the proxy's inner
	// detection, so a script whose first step is server-first exercises
	// the silent-client path (USK-1533).
	Entry string
	// InnerTLS runs the script inside TLS on both legs of a tunnel
	// Entry: the upstream is a crypto/tls server with no ALPN
	// (NextProtos nil, default curves) and the client a crypto/tls
	// client offering no ALPN that verifies the proxy's CA. The bytes
	// compared and recorded are the decrypted ones.
	InnerTLS bool
	// MaxClientWrite / MaxUpstreamWrite, when > 0, split each step's
	// bytes into writes of at most that many bytes.
	MaxClientWrite   int
	MaxUpstreamWrite int
}

// DifferentialRawSpec.Entry values.
const (
	DifferentialRawEntryTCPForward = ""
	DifferentialRawEntryCONNECT    = "connect"
	DifferentialRawEntrySOCKS5     = "socks5"
)

// DifferentialRawResult carries every byte sequence the oracle observed,
// so follow-up tests can make further assertions.
type DifferentialRawResult struct {
	// FlowID is the stream id of the recorded exchange.
	FlowID string

	// ClientSent / UpstreamSent are the script's concatenations.
	ClientSent   []byte
	UpstreamSent []byte

	// UpstreamReceived / ClientReceived are what each end read.
	UpstreamReceived []byte
	ClientReceived   []byte

	// RecordedSend / RecordedReceive are the recorded chunks of each
	// direction concatenated in sequence order.
	RecordedSend    []byte
	RecordedReceive []byte

	// SendChunks / ReceiveChunks count the recorded semantic chunks per
	// direction. Informational only: chunk boundaries are an allowed
	// difference.
	SendChunks    int
	ReceiveChunks int

	// UpstreamConns is how many connections the upstream accepted.
	UpstreamConns int
}

// AssertDifferentialRaw runs the raw TCP differential oracle for spec
// and reports every violated invariant with t.Errorf. It starts its own
// scripted upstream and calls proxy_start — by default with one
// tcp_forwards entry {"target": upstream, "protocol": "raw"}, or with only
// a listener for a tunnel spec.Entry — so h must be a Harness whose
// proxy is not started yet. A leg that stalls (a dropped byte) is
// reported as a mismatch with the bytes read so far; setup failures are
// t.Fatalf.
//
// The call must be the only proxy traffic on h while it runs.
func (h *Harness) AssertDifferentialRaw(t *testing.T, spec DifferentialRawSpec) DifferentialRawResult {
	t.Helper()
	if err := validateDifferentialRawSpec(spec); err != nil {
		t.Fatalf("mcptest: unsupported DifferentialRawSpec: %v", err)
	}
	var upTLS *tls.Config
	if spec.InnerTLS {
		leaf, err := newSelfSignedLeaf("localhost", "127.0.0.1")
		if err != nil {
			t.Fatalf("mcptest: differential raw upstream cert: %v", err)
		}
		upTLS = &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
	}
	up := startDifferentialRawUpstreamTLS(t, spec.Steps, spec.MaxUpstreamWrite, differentialRawStepTimeout, upTLS)

	var res DifferentialRawResult
	for _, s := range spec.Steps {
		res.ClientSent = append(res.ClientSent, s.ClientSends...)
		res.UpstreamSent = append(res.UpstreamSent, s.UpstreamSends...)
	}

	seen := h.differentialFlowIDs(t)
	conn := h.dialDifferentialRawEntry(t, spec, up.addr())
	var err error
	obs := differentialRawObservation{ClientSent: res.ClientSent, UpstreamSent: res.UpstreamSent}
	res.ClientReceived, err = runDifferentialRawClient(conn, spec.Steps, spec.MaxClientWrite, differentialRawStepTimeout)
	if err != nil {
		obs.ClientErr = err.Error()
	}
	legTimeout := differentialRawStepTimeout * time.Duration(len(spec.Steps)+2)
	res.UpstreamReceived, _, err = up.wait(legTimeout)
	if err != nil {
		obs.UpstreamErr = err.Error()
	}

	res.UpstreamConns = up.acceptCount()
	obs.UpstreamConns = res.UpstreamConns
	obs.UpstreamReceived = res.UpstreamReceived
	obs.ClientReceived = res.ClientReceived

	var newFlows int
	res.FlowID, newFlows = h.waitDifferentialRawFlow(t, seen)
	if res.FlowID == "" {
		// Report what the legs saw before giving up on the recording.
		reportDifferentialMismatches(t, compareDifferentialRawLegs(obs))
		t.Fatalf("mcptest: no finished flow for the exchange within %v (%d new flows)", differentialPollTimeout, newFlows)
	}
	obs.Recorded = h.fetchDifferentialRawRecording(t, res.FlowID, "raw")
	obs.Recorded.NewFlows = newFlows

	for _, c := range sortDifferentialRawChunks(obs.Recorded.Chunks) {
		if (c.WireLevel != "" && c.WireLevel != "semantic") || c.Variant != "" {
			continue
		}
		switch c.Direction {
		case "send":
			res.RecordedSend = append(res.RecordedSend, c.Body...)
			res.SendChunks++
		case "receive":
			res.RecordedReceive = append(res.RecordedReceive, c.Body...)
			res.ReceiveChunks++
		}
	}
	reportDifferentialMismatches(t, compareDifferentialRaw(obs))
	return res
}

// dialDifferentialRawEntry starts the proxy for spec.Entry and returns
// the client's connection to target through it, already inside TLS when
// spec.InnerTLS is set. Every byte the caller writes next is the script's.
func (h *Harness) dialDifferentialRawEntry(t *testing.T, spec DifferentialRawSpec, target string) net.Conn {
	t.Helper()
	if spec.Entry == DifferentialRawEntryTCPForward {
		fwd := differentialRawFreeAddr(t)
		_, port, _ := net.SplitHostPort(fwd)
		h.MustOK(t, "proxy_start", map[string]any{
			"listen_addr": "127.0.0.1:0",
			"tcp_forwards": map[string]any{
				port: map[string]any{"target": target, "protocol": "raw"},
			},
		})
		conn, err := net.DialTimeout("tcp", fwd, differentialRawStepTimeout)
		if err != nil {
			t.Fatalf("mcptest: dial tcp_forwards listener %s: %v", fwd, err)
		}
		return conn
	}
	started := h.MustOK(t, "proxy_start", map[string]any{"listen_addr": "127.0.0.1:0"})
	proxyAddr, _ := started.Decoded["listen_addr"].(string)
	if proxyAddr == "" {
		t.Fatalf("mcptest: proxy_start returned no listen_addr: %s", started.Text)
	}
	var roots *x509.CertPool
	if spec.InnerTLS {
		roots = h.differentialProxyCAPool(t)
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, differentialRawStepTimeout)
	if err != nil {
		t.Fatalf("mcptest: dial proxy listener %s: %v", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(differentialRawStepTimeout))
	switch spec.Entry {
	case DifferentialRawEntryCONNECT:
		err = differentialCONNECT(conn, target)
	default:
		err = differentialSOCKS5Connect(conn, target)
	}
	if err != nil {
		_ = conn.Close()
		t.Fatalf("mcptest: open %s tunnel to %s: %v", spec.Entry, target, err)
	}
	if spec.InnerTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			t.Fatalf("mcptest: TLS handshake inside the %s tunnel: %v", spec.Entry, err)
		}
		conn = tc
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

// differentialSOCKS5Connect runs a SOCKS5 NO_AUTH handshake and a
// CONNECT to the IPv4 target on c and consumes the success reply.
func differentialSOCKS5Connect(c net.Conn, target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portStr)
	if ip == nil || err != nil {
		return fmt.Errorf("SOCKS5 target %q is not IPv4 host:port", target)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("write greeting: %w", err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(c, sel); err != nil {
		return fmt.Errorf("read method selection: %w", err)
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		return fmt.Errorf("method selection = %x, want NO_AUTH", sel)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x01}, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	return differentialSOCKS5ReadReply(c)
}

// differentialSOCKS5ReadReply consumes a SOCKS5 CONNECT reply and fails
// unless it reports success.
func differentialSOCKS5ReadReply(c net.Conn) error {
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return fmt.Errorf("read CONNECT reply: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("CONNECT reply = %x, want success", head)
	}
	var rest int
	switch head[3] {
	case 0x01:
		rest = 4 + 2
	case 0x04:
		rest = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fmt.Errorf("read CONNECT reply: %w", err)
		}
		rest = int(l[0]) + 2
	default:
		return fmt.Errorf("CONNECT reply ATYP %#x", head[3])
	}
	if _, err := io.ReadFull(c, make([]byte, rest)); err != nil {
		return fmt.Errorf("read CONNECT reply address: %w", err)
	}
	return nil
}

// waitDifferentialRawFlow waits until the exchange has added at least one
// proxy flow and every added flow has left state "active", and returns
// the first added flow's id and how many flows were added. Unlike
// waitDifferentialFlow it accepts any final state, so a flow that ended
// in "error" or an extra flow is reported by (iii) instead of failing the
// wait. It returns "" when no flow finished within differentialPollTimeout.
func (h *Harness) waitDifferentialRawFlow(t *testing.T, seen map[string]bool) (string, int) {
	t.Helper()
	deadline := time.Now().Add(differentialPollTimeout)
	for {
		var fresh []differentialFlowRow
		for _, f := range h.differentialListFlows(t) {
			if !seen[f.ID] {
				fresh = append(fresh, f)
			}
		}
		finished := len(fresh) > 0
		for _, f := range fresh {
			if f.State == "" || f.State == "active" {
				finished = false
			}
		}
		if finished {
			return fresh[0].ID, len(fresh)
		}
		if time.Now().After(deadline) {
			return "", len(fresh)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// validateDifferentialRawSpec requires at least one step and at least
// one non-empty side per step (an empty step would make neither end
// wait for anything).
func validateDifferentialRawSpec(spec DifferentialRawSpec) error {
	if len(spec.Steps) == 0 {
		return fmt.Errorf("no steps")
	}
	for i, s := range spec.Steps {
		if len(s.ClientSends) == 0 && len(s.UpstreamSends) == 0 {
			return fmt.Errorf("step %d sends nothing on either side", i)
		}
	}
	if spec.MaxClientWrite < 0 || spec.MaxUpstreamWrite < 0 {
		return fmt.Errorf("negative max write size")
	}
	switch spec.Entry {
	case DifferentialRawEntryTCPForward:
		if spec.InnerTLS {
			return fmt.Errorf("InnerTLS needs a tunnel Entry")
		}
	case DifferentialRawEntryCONNECT, DifferentialRawEntrySOCKS5:
	default:
		return fmt.Errorf("unknown Entry %q", spec.Entry)
	}
	return nil
}

// differentialRawFreeAddr reserves an ephemeral loopback port, releases
// it and returns it for the tcp_forwards listener to bind.
func differentialRawFreeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mcptest: acquire ephemeral port: %v", err)
	}
	defer l.Close()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
}

// fetchDifferentialRawRecording reads the flow metadata from query(flow)
// and every message row from query(messages, wire_level=all), paging
// until it holds the reported total, with each row's raw bytes from a
// manage export_flows filtered by protocol ("raw", "ws").
func (h *Harness) fetchDifferentialRawRecording(t *testing.T, id, protocol string) differentialRawRecording {
	t.Helper()
	var flow struct {
		Protocol         string          `json:"protocol"`
		State            string          `json:"state"`
		OriginalRequest  json.RawMessage `json:"original_request"`
		OriginalResponse json.RawMessage `json:"original_response"`
	}
	res := h.MustOK(t, "query", map[string]any{"resource": "flow", "id": id})
	if err := json.Unmarshal([]byte(res.Text), &flow); err != nil {
		t.Fatalf("mcptest: decode query(flow): %v (text=%q)", err, res.Text)
	}
	chunks, err := collectDifferentialRawRows(func(offset int) (differentialRawPage, error) {
		res := h.MustOK(t, "query", map[string]any{
			"resource": "messages",
			"id":       id,
			"limit":    1000,
			"offset":   offset,
			"filter":   map[string]any{"wire_level": "all"},
		})
		var page differentialRawPage
		if err := json.Unmarshal([]byte(res.Text), &page); err != nil {
			return page, fmt.Errorf("decode query(messages): %w (text=%q)", err, res.Text)
		}
		return page, nil
	})
	if err != nil {
		t.Fatalf("mcptest: read recorded chunks of %s: %v", id, err)
	}
	attachDifferentialRawBytes(chunks, h.exportDifferentialRawBytes(t, id, protocol))
	return differentialRawRecording{
		Protocol:            flow.Protocol,
		State:               flow.State,
		HasOriginalRequest:  len(flow.OriginalRequest) > 0 && string(flow.OriginalRequest) != "null",
		HasOriginalResponse: len(flow.OriginalResponse) > 0 && string(flow.OriginalResponse) != "null",
		Chunks:              chunks,
	}
}

// exportDifferentialRawBytes reads every message's stored raw bytes
// (Flow.RawBytes) of stream id, exported under the given protocol filter
// ("raw", "ws"), through manage export_flows, the only MCP
// surface that returns them per message for a body-bearing row:
// query(messages) emits raw_bytes only for rows without a body, and
// query(flow) raw_request / raw_response hold the first chunk only. The
// export goes to a file in h.ExportDir (inline export is capped at 100
// streams).
func (h *Harness) exportDifferentialRawBytes(t *testing.T, id, protocol string) map[string][]byte {
	t.Helper()
	// The stream id is not a file name (a raw stream's is "<uuid>/client").
	name := "differential-" + protocol + "-" + strings.Map(func(r rune) rune {
		if r == '-' || ('0' <= r && r <= '9') || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') {
			return r
		}
		return '_'
	}, id) + ".jsonl"
	h.MustOK(t, "manage", map[string]any{
		"action": "export_flows",
		"params": map[string]any{
			"format":         "jsonl",
			"output_path":    name,
			"include_bodies": true,
			"filter":         map[string]any{"protocol": protocol, "wire_level": "all"},
		},
	})
	data, err := os.ReadFile(filepath.Join(h.ExportDir, name))
	if err != nil {
		t.Fatalf("mcptest: read %s export of %s: %v", protocol, id, err)
	}
	raw, err := indexDifferentialRawExport(data, id)
	if err != nil {
		t.Fatalf("mcptest: index %s export of %s: %v", protocol, id, err)
	}
	return raw
}
