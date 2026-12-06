package mcptest

import (
	"strings"
	"testing"
)

// bidiTestLPM is one uncompressed LPM carrying s.
func bidiTestLPM(s string) []byte { return GRPCLPMBytes(0, []byte(s)) }

func bidiTestRequest(data ...[]byte) H2Message {
	return H2Message{
		Headers: []H2Field{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/x.Y/Z"},
			{Name: "content-type", Value: "application/grpc"},
		},
		Data: data,
		End:  H2StreamEnd{Kind: H2EndStream},
	}
}

func bidiTestResponse(data ...[]byte) H2Message {
	return H2Message{
		Headers:  []H2Field{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/grpc"}},
		Data:     data,
		Trailers: []H2Field{{Name: "grpc-status", Value: "0"}},
		End:      H2StreamEnd{Kind: H2EndStream},
	}
}

// TestValidateDifferentialGRPCBidiSpec_Interleaved: the request is header
// + 3 LPM frames + an empty END_STREAM frame (5 units), the response is
// header + 3 LPM frames + trailers (5 units).
func TestValidateDifferentialGRPCBidiSpec(t *testing.T) {
	req := bidiTestRequest(bidiTestLPM("a"), bidiTestLPM("b"), bidiTestLPM("c"), []byte{})
	resp := bidiTestResponse(bidiTestLPM("x"), bidiTestLPM("y"), bidiTestLPM("z"))
	lpm := bidiTestLPM("split")
	splitReq := bidiTestRequest(lpm[:3], lpm[3:], []byte{})

	tests := []struct {
		name    string
		req     H2Message
		resp    H2Message
		steps   []DifferentialGRPCBidiStep
		wantErr string // "" = valid
	}{
		{
			name:  "interleaved three round trips",
			req:   req,
			resp:  resp,
			steps: []DifferentialGRPCBidiStep{{2, 2}, {1, 1}, {1, 1}, {1, 1}},
		},
		{
			name:  "response ends first",
			req:   req,
			resp:  resp,
			steps: []DifferentialGRPCBidiStep{{2, 2}, {1, 1}, {1, 2}, {1, 0}},
		},
		{
			name:    "no steps",
			req:     req,
			resp:    resp,
			wantErr: "no steps",
		},
		{
			name:    "negative count",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{2, 2}, {1, -1}, {2, 4}},
			wantErr: "negative",
		},
		{
			name:    "request unit sum short",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{2, 2}, {1, 1}, {1, 2}},
			wantErr: "request units",
		},
		{
			name:    "response unit sum over",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{2, 2}, {1, 1}, {2, 3}},
			wantErr: "response units",
		},
		{
			name:    "first step sends no request headers",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{0, 1}, {2, 1}, {3, 3}},
			wantErr: "request headers",
		},
		{
			name:    "step ends inside a request LPM",
			req:     splitReq,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{2, 2}, {2, 3}},
			wantErr: "inside an LPM",
		},
		{
			name:    "response headers only after the request ended",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{5, 5}},
			wantErr: "not interleaved",
		},
		{
			name:    "response LPMs only after the request ended",
			req:     req,
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{1, 1}, {4, 4}},
			wantErr: "not interleaved",
		},
		{
			name:    "not gRPC",
			req:     bidiTestRequest(bidiTestLPM("a")[:2]),
			resp:    resp,
			steps:   []DifferentialGRPCBidiStep{{1, 1}, {1, 4}},
			wantErr: "LPM",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDifferentialGRPCBidiSpec(tt.req, tt.resp, tt.steps)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("validateDifferentialGRPCBidiSpec() = %v, want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("validateDifferentialGRPCBidiSpec() = nil, want an error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("validateDifferentialGRPCBidiSpec() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestH2UnitsArrived: the receiver-side predicate counts header blocks,
// coalesced DATA bytes (re-framing allowed) and the stream end.
func TestH2UnitsArrived(t *testing.T) {
	sent := bidiTestResponse(bidiTestLPM("x"), bidiTestLPM("yy"))
	x, yy := bidiTestLPM("x"), bidiTestLPM("yy")
	hdr := sent.Headers
	tests := []struct {
		name  string
		units int
		got   H2Message
		want  bool
	}{
		{"nothing due", 0, H2Message{}, true},
		{"headers due, none", 1, H2Message{}, false},
		{"headers due, seen", 1, H2Message{Headers: hdr}, true},
		{"first DATA due, short", 2, H2Message{Headers: hdr, Data: [][]byte{x[:3]}}, false},
		{"first DATA due, re-framed", 2, H2Message{Headers: hdr, Data: [][]byte{x[:3], x[3:]}}, true},
		{"both DATA due, one", 3, H2Message{Headers: hdr, Data: [][]byte{x}}, false},
		{"both DATA due, coalesced", 3, H2Message{Headers: hdr, Data: [][]byte{append(append([]byte{}, x...), yy...)}}, true},
		{"trailers due, not ended", 4, H2Message{Headers: hdr, Data: [][]byte{x, yy}}, false},
		{"trailers due, ended", 4, H2Message{Headers: hdr, Data: [][]byte{x, yy}, Trailers: sent.Trailers, End: H2StreamEnd{Kind: H2EndStream}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := h2UnitsArrived(sent, tt.units, tt.got); got != tt.want {
				t.Errorf("h2UnitsArrived(units=%d) = %v, want %v", tt.units, got, tt.want)
			}
		})
	}
}
