package mcptest

import (
	"encoding/json"
	"fmt"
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
// The entry is pinned to "raw": the default ("auto") peeks the first
// bytes and routes HTTP-looking input to the HTTP/1.x layer, which is
// not the path under test. Recorded chunks are read from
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
	// MaxClientWrite / MaxUpstreamWrite, when > 0, split each step's
	// bytes into writes of at most that many bytes.
	MaxClientWrite   int
	MaxUpstreamWrite int
}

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
// scripted upstream and calls proxy_start with one tcp_forwards entry
// {"target": upstream, "protocol": "raw"}, so h must be a Harness whose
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
	up := startDifferentialRawUpstream(t, spec.Steps, spec.MaxUpstreamWrite, differentialRawStepTimeout)
	fwd := differentialRawFreeAddr(t)
	_, port, _ := net.SplitHostPort(fwd)
	h.MustOK(t, "proxy_start", map[string]any{
		"listen_addr": "127.0.0.1:0",
		"tcp_forwards": map[string]any{
			port: map[string]any{"target": up.addr(), "protocol": "raw"},
		},
	})

	var res DifferentialRawResult
	for _, s := range spec.Steps {
		res.ClientSent = append(res.ClientSent, s.ClientSends...)
		res.UpstreamSent = append(res.UpstreamSent, s.UpstreamSends...)
	}

	seen := h.differentialFlowIDs(t)
	conn, err := net.DialTimeout("tcp", fwd, differentialRawStepTimeout)
	if err != nil {
		t.Fatalf("mcptest: dial tcp_forwards listener %s: %v", fwd, err)
	}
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
