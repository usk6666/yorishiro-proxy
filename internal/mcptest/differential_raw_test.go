package mcptest

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Unit self-checks for the raw TCP differential oracle (USK-1432): any
// chunking of a faithful exchange passes, and every other difference is
// reported under its own invariant only.

var (
	diffRawTestClient   = []byte("PING one\r\nPING two\r\n\x00\xff")
	diffRawTestUpstream = []byte("PONG one\r\nPONG two\r\n\xfe\x01")
)

// diffRawSplit cuts b into chunks of the given sizes (the remainder
// forms the last chunk) and numbers them from seq0.
func diffRawSplit(dir string, b []byte, seq0 int, sizes ...int) []differentialRawChunk {
	var out []differentialRawChunk
	for _, n := range sizes {
		out = append(out, diffRawChunk(dir, seq0+len(out), b[:n]))
		b = b[n:]
	}
	if len(b) > 0 {
		out = append(out, diffRawChunk(dir, seq0+len(out), b))
	}
	return out
}

// diffRawChunk is a faithful semantic chunk: Raw equals Body.
func diffRawChunk(dir string, seq int, b []byte) differentialRawChunk {
	return differentialRawChunk{
		ID: fmt.Sprintf("%s-%d", dir, seq), Sequence: seq, Direction: dir, WireLevel: "semantic",
		Body: append([]byte(nil), b...), Raw: append([]byte(nil), b...), HasRaw: true,
	}
}

func diffRawGoodObservation() differentialRawObservation {
	var chunks []differentialRawChunk
	chunks = append(chunks, diffRawSplit("send", diffRawTestClient, 0, 4, 6)...)
	chunks = append(chunks, diffRawSplit("receive", diffRawTestUpstream, 0, 10)...)
	return differentialRawObservation{
		ClientSent:       diffRawTestClient,
		UpstreamSent:     diffRawTestUpstream,
		UpstreamReceived: append([]byte(nil), diffRawTestClient...),
		ClientReceived:   append([]byte(nil), diffRawTestUpstream...),
		UpstreamConns:    1,
		Recorded: differentialRawRecording{
			Protocol: "raw",
			State:    "complete",
			NewFlows: 1,
			Chunks:   chunks,
		},
	}
}

func TestCompareDifferentialRaw_AnyChunkingPasses(t *testing.T) {
	ones := make([]int, len(diffRawTestClient))
	for i := range ones {
		ones[i] = 1
	}
	tests := []struct {
		name   string
		send   []differentialRawChunk
		recv   []differentialRawChunk
		mutate func(*differentialRawObservation)
	}{
		{name: "one chunk each", send: diffRawSplit("send", diffRawTestClient, 0), recv: diffRawSplit("receive", diffRawTestUpstream, 0)},
		{name: "several chunks", send: diffRawSplit("send", diffRawTestClient, 0, 3, 7, 2), recv: diffRawSplit("receive", diffRawTestUpstream, 0, 1, 1)},
		{name: "one-byte chunks", send: diffRawSplit("send", diffRawTestClient, 0, ones...), recv: diffRawSplit("receive", diffRawTestUpstream, 0, ones[:len(diffRawTestUpstream)]...)},
		{name: "sequences with gaps, rows out of order", send: func() []differentialRawChunk {
			c := diffRawSplit("send", diffRawTestClient, 0, 4, 6)
			for i := range c {
				c[i].Sequence *= 5
			}
			c[0], c[2] = c[2], c[0]
			return c
		}(), recv: diffRawSplit("receive", diffRawTestUpstream, 7)},
		{name: "receive empty in a client-only exchange", send: diffRawSplit("send", diffRawTestClient, 0), mutate: func(o *differentialRawObservation) {
			o.UpstreamSent, o.ClientReceived = nil, nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffRawGoodObservation()
			obs.Recorded.Chunks = append(append([]differentialRawChunk(nil), tt.send...), tt.recv...)
			if tt.mutate != nil {
				tt.mutate(&obs)
			}
			if ms := compareDifferentialRaw(obs); len(ms) != 0 {
				t.Errorf("faithful exchange reported mismatches: %+v", ms)
			}
		})
	}
}

func TestCompareDifferentialRaw_EachMutationUnderItsOwnInvariant(t *testing.T) {
	flip := func(b []byte, i int) []byte {
		b = append([]byte(nil), b...)
		b[i] ^= 0x20
		return b
	}
	drop := func(b []byte, i int) []byte {
		return append(append([]byte(nil), b[:i]...), b[i+1:]...)
	}
	// chunkIdx returns the index of the first chunk of dir.
	chunkIdx := func(o *differentialRawObservation, dir string, n int) int {
		for i, c := range o.Recorded.Chunks {
			if c.Direction == dir {
				if n == 0 {
					return i
				}
				n--
			}
		}
		t.Fatalf("no %s chunk", dir)
		return -1
	}
	tests := []struct {
		name   string
		mutate func(*differentialRawObservation)
		want   string // the only invariant reported
		substr string // must appear in a detail
	}{
		{"upstream received 1 byte changed", func(o *differentialRawObservation) { o.UpstreamReceived = flip(o.UpstreamReceived, 5) }, "(i)", "offset 5"},
		{"upstream received 1 byte dropped", func(o *differentialRawObservation) { o.UpstreamReceived = drop(o.UpstreamReceived, 3) }, "(i)", "offset 3"},
		{"upstream received an extra trailing byte", func(o *differentialRawObservation) { o.UpstreamReceived = append(o.UpstreamReceived, 'x') }, "(i)", "upstream received"},
		{"upstream leg stalled", func(o *differentialRawObservation) { o.UpstreamErr = "step 1: i/o timeout" }, "(i)", "did not finish"},
		{"upstream accepted two connections", func(o *differentialRawObservation) { o.UpstreamConns = 2 }, "(i)", "2 connections"},
		{"client received 1 byte changed", func(o *differentialRawObservation) { o.ClientReceived = flip(o.ClientReceived, 0) }, "(ii)", "offset 0"},
		{"client received 1 byte dropped", func(o *differentialRawObservation) {
			o.ClientReceived = drop(o.ClientReceived, len(o.ClientReceived)-1)
		}, "(ii)", "client received"},
		{"client leg stalled", func(o *differentialRawObservation) { o.ClientErr = "step 0: EOF" }, "(ii)", "did not finish"},
		{"recorded send 1 byte changed", func(o *differentialRawObservation) {
			i := chunkIdx(o, "send", 1)
			o.Recorded.Chunks[i].Body = flip(o.Recorded.Chunks[i].Body, 2)
		}, "(iii)", "recorded send"},
		{"recorded send 1 byte dropped", func(o *differentialRawObservation) {
			i := chunkIdx(o, "send", 0)
			o.Recorded.Chunks[i].Body = drop(o.Recorded.Chunks[i].Body, 0)
		}, "(iii)", "recorded send"},
		{"recorded receive 1 byte changed", func(o *differentialRawObservation) {
			i := chunkIdx(o, "receive", 1)
			o.Recorded.Chunks[i].Body = flip(o.Recorded.Chunks[i].Body, 0)
		}, "(iii)", "recorded receive"},
		{"recorded receive 1 byte dropped", func(o *differentialRawObservation) {
			i := chunkIdx(o, "receive", 0)
			o.Recorded.Chunks[i].Body = drop(o.Recorded.Chunks[i].Body, 4)
		}, "(iii)", "recorded receive"},
		{"recorded send chunks swapped", func(o *differentialRawObservation) {
			a, b := chunkIdx(o, "send", 0), chunkIdx(o, "send", 1)
			o.Recorded.Chunks[a].Body, o.Recorded.Chunks[b].Body = o.Recorded.Chunks[b].Body, o.Recorded.Chunks[a].Body
		}, "(iii)", "recorded send"},
		{"recorded receive chunk duplicated", func(o *differentialRawObservation) {
			c := o.Recorded.Chunks[chunkIdx(o, "receive", 0)]
			c.Sequence = 99
			o.Recorded.Chunks = append(o.Recorded.Chunks, c)
		}, "(iii)", "recorded receive"},
		{"recorded send raw_bytes 1 byte changed", func(o *differentialRawObservation) {
			i := chunkIdx(o, "send", 1)
			o.Recorded.Chunks[i].Raw = flip(o.Recorded.Chunks[i].Raw, 2)
		}, "(iii)", "recorded send raw_bytes"},
		{"recorded send raw_bytes 1 byte dropped", func(o *differentialRawObservation) {
			i := chunkIdx(o, "send", 0)
			o.Recorded.Chunks[i].Raw = drop(o.Recorded.Chunks[i].Raw, 0)
		}, "(iii)", "recorded send raw_bytes"},
		{"recorded receive raw_bytes 1 byte changed", func(o *differentialRawObservation) {
			i := chunkIdx(o, "receive", 1)
			o.Recorded.Chunks[i].Raw = flip(o.Recorded.Chunks[i].Raw, 0)
		}, "(iii)", "recorded receive raw_bytes"},
		{"recorded receive raw_bytes empty", func(o *differentialRawObservation) {
			o.Recorded.Chunks[chunkIdx(o, "receive", 0)].Raw = nil
		}, "(iii)", "recorded receive raw_bytes"},
		{"recorded send raw_bytes missing from the export", func(o *differentialRawObservation) {
			i := chunkIdx(o, "send", 1)
			o.Recorded.Chunks[i].Raw, o.Recorded.Chunks[i].HasRaw = nil, false
		}, "(iii)", "no exported raw_bytes"},
		{"duplicate sequence", func(o *differentialRawObservation) {
			o.Recorded.Chunks[chunkIdx(o, "send", 1)].Sequence = o.Recorded.Chunks[chunkIdx(o, "send", 0)].Sequence
		}, "(iii)", "share sequence"},
		{"wrong protocol", func(o *differentialRawObservation) { o.Recorded.Protocol = "http" }, "(iii)", "protocol"},
		{"wrong state", func(o *differentialRawObservation) { o.Recorded.State = "error" }, "(iii)", "state"},
		{"extra flow", func(o *differentialRawObservation) { o.Recorded.NewFlows = 2 }, "(iii)", "2 flows"},
		{"original_request present", func(o *differentialRawObservation) { o.Recorded.HasOriginalRequest = true }, "(iii)", "original_request"},
		{"original_response present", func(o *differentialRawObservation) { o.Recorded.HasOriginalResponse = true }, "(iii)", "original_response"},
		{"non-semantic row", func(o *differentialRawObservation) {
			o.Recorded.Chunks = append(o.Recorded.Chunks, differentialRawChunk{Sequence: 50, Direction: "send", WireLevel: "h1-chunk"})
		}, "(iii)", "h1-chunk"},
		{"variant row", func(o *differentialRawObservation) {
			c := o.Recorded.Chunks[chunkIdx(o, "send", 0)]
			c.Variant, c.Sequence = "original", 60
			o.Recorded.Chunks = append(o.Recorded.Chunks, c)
		}, "(iii)", "variant"},
		{"unknown direction", func(o *differentialRawObservation) {
			o.Recorded.Chunks = append(o.Recorded.Chunks, differentialRawChunk{Sequence: 70, Direction: "sideways", WireLevel: "semantic"})
		}, "(iii)", "sideways"},
		{"no receive chunk", func(o *differentialRawObservation) {
			var keep []differentialRawChunk
			for _, c := range o.Recorded.Chunks {
				if c.Direction != "receive" {
					keep = append(keep, c)
				}
			}
			o.Recorded.Chunks = keep
		}, "(iii)", "no receive chunk"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffRawGoodObservation()
			tt.mutate(&obs)
			ms := compareDifferentialRaw(obs)
			if len(ms) == 0 {
				t.Fatalf("mutation not detected")
			}
			found := false
			for _, m := range ms {
				if m.Invariant != tt.want {
					t.Errorf("reported under %s, want only %s: %s", m.Invariant, tt.want, m.Detail)
				}
				if strings.Contains(m.Detail, tt.substr) {
					found = true
				}
			}
			if !found {
				t.Errorf("no detail contains %q: %+v", tt.substr, ms)
			}
		})
	}
}

func TestCollectDifferentialRawRows_PagesAndDecodes(t *testing.T) {
	bin := []byte{0x00, 0xff, 0x80}
	rows := []differentialRawRow{
		{Sequence: 2, Direction: "send", WireLevel: "semantic", Body: "cc", BodyEncoding: "text"},
		{Sequence: 0, Direction: "receive", WireLevel: "semantic", Body: base64.StdEncoding.EncodeToString(bin), BodyEncoding: "base64"},
		{Sequence: 0, Direction: "send", WireLevel: "semantic", Body: "aa", BodyEncoding: "text"},
		{Sequence: 1, Direction: "send", WireLevel: "semantic", Body: base64.StdEncoding.EncodeToString([]byte("b\xff")), BodyEncoding: "base64", Metadata: map[string]string{"k": "v"}},
		{Sequence: 1, Direction: "receive", WireLevel: "semantic", Body: "", BodyEncoding: "text"},
	}
	var offsets []int
	chunks, err := collectDifferentialRawRows(func(offset int) (differentialRawPage, error) {
		offsets = append(offsets, offset)
		end := min(offset+2, len(rows))
		return differentialRawPage{Messages: rows[offset:end], Total: len(rows)}, nil
	})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if want := []int{0, 2, 4}; !equalInts(offsets, want) {
		t.Errorf("offsets = %v, want %v", offsets, want)
	}
	if len(chunks) != len(rows) {
		t.Fatalf("collected %d chunks, want %d", len(chunks), len(rows))
	}
	var send, recv []differentialRawChunk
	for _, c := range chunks {
		if c.Direction == "send" {
			send = append(send, c)
		} else {
			recv = append(recv, c)
		}
	}
	if got := concatDifferentialRawChunks(sortDifferentialRawChunks(send)); !bytes.Equal(got, []byte("aab\xffcc")) {
		t.Errorf("send concat = %q, want %q", got, "aab\xffcc")
	}
	if got := concatDifferentialRawChunks(sortDifferentialRawChunks(recv)); !bytes.Equal(got, bin) {
		t.Errorf("receive concat = %q, want %q", got, bin)
	}
}

func TestCollectDifferentialRawRows_Errors(t *testing.T) {
	tests := []struct {
		name  string
		pages []differentialRawPage
		err   error
	}{
		{name: "fetch error", err: errors.New("boom")},
		{name: "empty page before total", pages: []differentialRawPage{{Total: 3, Messages: []differentialRawRow{{Body: "a", BodyEncoding: "text"}}}, {Total: 3}}},
		{name: "bad base64", pages: []differentialRawPage{{Total: 1, Messages: []differentialRawRow{{Body: "!!", BodyEncoding: "base64"}}}}},
		{name: "unknown encoding", pages: []differentialRawPage{{Total: 1, Messages: []differentialRawRow{{Body: "a", BodyEncoding: "hex"}}}}},
		{name: "more rows than total", pages: []differentialRawPage{{Total: 1, Messages: []differentialRawRow{{BodyEncoding: "text"}, {BodyEncoding: "text"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := 0
			_, err := collectDifferentialRawRows(func(int) (differentialRawPage, error) {
				if tt.err != nil {
					return differentialRawPage{}, tt.err
				}
				p := tt.pages[i]
				i++
				return p, nil
			})
			if err == nil {
				t.Errorf("collect succeeded, want an error")
			}
		})
	}
}

func TestIndexDifferentialRawExport(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	data := []byte(`{"stream":{"id":"other"},"flows":[{"id":"x","raw_bytes":"` + b64([]byte("nope")) + `"}]}` + "\n" +
		`{"stream":{"id":"s1"},"flows":[{"id":"a","raw_bytes":"` + b64([]byte("\x00\xff")) + `"},{"id":"b"}]}` + "\n")
	raw, err := indexDifferentialRawExport(data, "s1")
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	if len(raw) != 2 || !bytes.Equal(raw["a"], []byte("\x00\xff")) || len(raw["b"]) != 0 {
		t.Errorf("index = %q, want a=\\x00\\xff and an empty b", raw)
	}
	if _, ok := raw["x"]; ok {
		t.Errorf("index carries a message of another stream")
	}
	chunks := []differentialRawChunk{{ID: "a"}, {ID: "b"}, {ID: "missing"}}
	attachDifferentialRawBytes(chunks, raw)
	if !chunks[0].HasRaw || !bytes.Equal(chunks[0].Raw, []byte("\x00\xff")) || !chunks[1].HasRaw || chunks[2].HasRaw {
		t.Errorf("attach = %+v", chunks)
	}

	for name, bad := range map[string]string{
		"stream absent": `{"stream":{"id":"other"},"flows":[]}`,
		"bad json":      `{`,
		"bad base64":    `{"stream":{"id":"s1"},"flows":[{"id":"a","raw_bytes":"!!"}]}`,
	} {
		if _, err := indexDifferentialRawExport([]byte(bad), "s1"); err == nil {
			t.Errorf("%s: index succeeded, want an error", name)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestValidateDifferentialRawSpec(t *testing.T) {
	tests := []struct {
		name    string
		spec    DifferentialRawSpec
		wantErr bool
	}{
		{"one client-first step", DifferentialRawSpec{Steps: []DifferentialRawStep{{ClientSends: []byte("a")}}}, false},
		{"server-first step", DifferentialRawSpec{Steps: []DifferentialRawStep{{UpstreamSends: []byte("a")}}}, false},
		{"no steps", DifferentialRawSpec{}, true},
		{"empty step", DifferentialRawSpec{Steps: []DifferentialRawStep{{ClientSends: []byte("a")}, {}}}, true},
		{"negative max write", DifferentialRawSpec{Steps: []DifferentialRawStep{{ClientSends: []byte("a")}}, MaxClientWrite: -1}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateDifferentialRawSpec(tt.spec); (err != nil) != tt.wantErr {
				t.Errorf("validate = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// diffRawTestSteps is a three-round exchange with a server-first step.
func diffRawTestSteps() []DifferentialRawStep {
	return []DifferentialRawStep{
		{UpstreamSends: []byte("220 hello\r\n")},
		{ClientSends: []byte("ONE\r\n"), UpstreamSends: []byte("+one\r\n")},
		{ClientSends: []byte("TWO\x00\xff\r\n"), UpstreamSends: []byte("+two\x01\xfe\r\n")},
	}
}

// TestDifferentialRawScript_DirectRoundTrip validates the scripted ends
// against each other with no proxy in between: each end reads exactly
// what the other was scripted to send.
func TestDifferentialRawScript_DirectRoundTrip(t *testing.T) {
	steps := diffRawTestSteps()
	up := startDifferentialRawUpstream(t, steps, 2, 5*time.Second)
	c, err := net.DialTimeout("tcp", up.addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	clientGot, err := runDifferentialRawClient(c, steps, 3, 5*time.Second)
	if err != nil {
		t.Fatalf("client: %v (got %q)", err, clientGot)
	}
	upGot, accepts, err := up.wait(10 * time.Second)
	if err != nil {
		t.Fatalf("upstream: %v (got %q)", err, upGot)
	}
	var wantUp, wantClient []byte
	for _, s := range steps {
		wantUp = append(wantUp, s.ClientSends...)
		wantClient = append(wantClient, s.UpstreamSends...)
	}
	if !bytes.Equal(upGot, wantUp) {
		t.Errorf("upstream read %q, want %q", upGot, wantUp)
	}
	if !bytes.Equal(clientGot, wantClient) {
		t.Errorf("client read %q, want %q", clientGot, wantClient)
	}
	if accepts != 1 {
		t.Errorf("accepts = %d, want 1", accepts)
	}
}

// TestDifferentialRawUpstream_ShortReadStopsWithPartialBytes: a client
// that sends one byte less than step 0 expects leaves the upstream at its
// step deadline with the bytes it did read, and the upstream never sends
// that step's reply.
func TestDifferentialRawUpstream_ShortReadStopsWithPartialBytes(t *testing.T) {
	steps := []DifferentialRawStep{{ClientSends: []byte("HELLO"), UpstreamSends: []byte("WORLD")}}
	up := startDifferentialRawUpstream(t, steps, 0, 300*time.Millisecond)
	c, err := net.DialTimeout("tcp", up.addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("HELL")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, accepts, err := up.wait(5 * time.Second)
	if err == nil {
		t.Fatalf("upstream finished its script on a short read (got %q)", got)
	}
	if !strings.Contains(err.Error(), "step 0") {
		t.Errorf("err = %v, want it to name step 0", err)
	}
	if !bytes.Equal(got, []byte("HELL")) {
		t.Errorf("upstream kept %q, want the partial %q", got, "HELL")
	}
	if accepts != 1 {
		t.Errorf("accepts = %d, want 1", accepts)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 16)
	if n, _ := c.Read(reply); n != 0 {
		t.Errorf("upstream replied %q after a short read, want nothing", reply[:n])
	}
}

// TestDifferentialRawClient_ShortReplyStopsWithPartialBytes is the
// mirror: an upstream that sends one byte less leaves the client at its
// step deadline with what it read.
func TestDifferentialRawClient_ShortReplyStopsWithPartialBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s, err := ln.Accept()
		if err != nil {
			return
		}
		defer s.Close()
		buf := make([]byte, 5)
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := s.Read(buf); err != nil {
			return
		}
		_, _ = s.Write([]byte("WORL"))
		_, _ = s.Read(buf) // hold the conn open until the client gives up
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	got, err := runDifferentialRawClient(c, []DifferentialRawStep{{ClientSends: []byte("HELLO"), UpstreamSends: []byte("WORLD")}}, 0, 300*time.Millisecond)
	if err == nil {
		t.Fatalf("client finished its script on a short reply (got %q)", got)
	}
	if !bytes.Equal(got, []byte("WORL")) {
		t.Errorf("client kept %q, want the partial %q", got, "WORL")
	}
	<-done
}
