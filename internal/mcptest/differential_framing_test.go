package mcptest

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

// Unit self-checks for the framing shapes added to the HTTP/1.x
// differential oracle (USK-1453): 1xx interim responses in invariant (iii),
// and the capture upstream's request framing and connection close.

const (
	diffTestInterim = "HTTP/1.1 100 Continue\r\n\r\n"
	diffTestFinal   = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
)

// diffTestInterimObservation is a good observation whose response is a
// 100 Continue followed by the final response, recorded as one receive
// row per response (USK-721 shape: interim first by Sequence).
func diffTestInterimObservation() differentialHTTP1Observation {
	obs := diffTestGoodObservation()
	resp := []byte(diffTestInterim + diffTestFinal)
	obs.Response = resp
	obs.Result.ClientViaDirect = resp
	obs.Result.ClientViaProxy = resp
	obs.Result.RecordedResponse = []byte(diffTestFinal)
	obs.Recorded.Messages = []differentialMessage{
		{Sequence: 0, Direction: "send", RawBytes: obs.ProxyRequest},
		{Sequence: 1, Direction: "receive", RawBytes: []byte(diffTestInterim)},
		{Sequence: 2, Direction: "receive"},
	}
	return obs
}

func TestCompareDifferentialHTTP1_InterimResponses(t *testing.T) {
	if got := compareDifferentialHTTP1(diffTestInterimObservation()); len(got) != 0 {
		t.Fatalf("compareDifferentialHTTP1(good interim observation) = %+v, want no mismatch", got)
	}
	unordered := diffTestInterimObservation()
	m := unordered.Recorded.Messages
	m[1], m[2] = m[2], m[1]
	if got := compareDifferentialHTTP1(unordered); len(got) != 0 {
		t.Errorf("rows listed out of Sequence order = %+v, want no mismatch (order is by Sequence)", got)
	}

	tests := []struct {
		name    string
		corrupt func(o *differentialHTTP1Observation)
	}{
		{"raw_response carries the interim too", func(o *differentialHTTP1Observation) {
			o.Result.RecordedResponse = o.Response
		}},
		{"interim row missing", func(o *differentialHTTP1Observation) {
			o.Recorded.Messages = append(o.Recorded.Messages[:1], o.Recorded.Messages[2])
		}},
		{"interim recorded after the final response", func(o *differentialHTTP1Observation) {
			o.Recorded.Messages[1].Sequence, o.Recorded.Messages[2].Sequence = 2, 1
		}},
		{"interim raw_bytes differ", func(o *differentialHTTP1Observation) {
			o.Recorded.Messages[1].RawBytes = []byte("HTTP/1.1 100 continue\r\n\r\n")
		}},
		{"client via proxy lost the interim", func(o *differentialHTTP1Observation) {
			o.Result.ClientViaProxy = []byte(diffTestFinal)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := diffTestInterimObservation()
			tt.corrupt(&obs)
			got := compareDifferentialHTTP1(obs)
			if len(got) != 1 {
				t.Fatalf("compareDifferentialHTTP1 = %+v, want exactly one mismatch", got)
			}
		})
	}
}

// diffTestUpstreamExchange writes req to a fresh capture upstream that
// answers with resp and returns the first hit plus whether the upstream
// closed the connection after answering (read to EOF within the
// deadline). When a close is expected the deadline is long, so a close
// delayed by a loaded -race run still reads as a close; a prompt close
// returns at EOF and costs nothing. A keep-alive connection never reaches
// EOF, so it keeps the short window and still reads as open.
func diffTestUpstreamExchange(t *testing.T, req, resp string, expectClose bool) (hit []byte, closed bool) {
	t.Helper()
	up := startDifferentialUpstream(t, []byte(resp))
	conn, err := net.DialTimeout("tcp", up.addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}
	hit = differentialWaitHit(t, up, 1)
	wait := 500 * time.Millisecond
	if expectClose {
		wait = 5 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	got, err := io.ReadAll(bufio.NewReader(conn))
	if string(got) != resp {
		t.Errorf("client read %q, want the response %q", got, resp)
	}
	return hit, err == nil
}

func TestDifferentialUpstream_FramesRequestsAndClosesWhenRequired(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	const eof = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nto the end"
	tests := []struct {
		name      string
		req       string
		resp      string
		wantClose bool
	}{
		{"content-length request, keep-alive",
			"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi", ok, false},
		{"chunked request with trailer",
			"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2;e\r\nhi\r\n0\r\nX-T: 1\r\n\r\n", ok, false},
		{"chunked request beside a smaller Content-Length closes",
			"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5\r\nhello\r\n0\r\n\r\n", ok, true},
		{"identical duplicate Content-Length request",
			"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\nhi", ok, false},
		{"close-delimited response closes", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", eof, true},
		{"close-delimited final after an interim closes", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", diffTestInterim + eof, true},
		{"response to HEAD without framing headers keeps the connection",
			"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", false},
		{"204 keeps the connection", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hit, closed := diffTestUpstreamExchange(t, tt.req, tt.resp, tt.wantClose)
			if string(hit) != tt.req {
				t.Errorf("upstream hit %q, want the whole request %q", hit, tt.req)
			}
			if closed != tt.wantClose {
				t.Errorf("upstream closed the connection = %v, want %v", closed, tt.wantClose)
			}
		})
	}
}
