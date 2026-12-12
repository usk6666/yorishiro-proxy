package envelope

import (
	"strings"
	"testing"
)

// TestGRPCDuplicateControlHeaders_Detail pins the shared detector both
// gRPC Layers use, so a duplicated control header yields a byte-identical
// anomaly regardless of the path (native gRPC over HTTP/2, gRPC-Web over
// HTTP/1.x or HTTP/2).
func TestGRPCDuplicateControlHeaders_Detail(t *testing.T) {
	tests := []struct {
		name       string
		headers    []KeyValue
		wantOK     bool
		wantDetail string
	}{
		{
			name: "single_control_headers_no_anomaly",
			headers: []KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: "5S"},
				{Name: "grpc-encoding", Value: "gzip"},
				{Name: "grpc-accept-encoding", Value: "gzip, identity"},
			},
		},
		{
			name: "duplicated_ordinary_metadata_no_anomaly",
			headers: []KeyValue{
				{Name: "x-trace", Value: "a"},
				{Name: "X-Trace", Value: "b"},
				{Name: "grpc-timeout", Value: "1S"},
			},
		},
		{
			name: "pseudo_headers_ignored",
			headers: []KeyValue{
				{Name: ":path", Value: "/a"},
				{Name: ":path", Value: "/b"},
			},
		},
		{
			name:   "wire_order_first_seen_and_lowercased",
			wantOK: true,
			headers: []KeyValue{
				{Name: "Grpc-Timeout", Value: "5S"},
				{Name: "grpc-encoding", Value: "identity"},
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-timeout", Value: "7S"},
				{Name: "GRPC-ENCODING", Value: "gzip"},
			},
			wantDetail: `grpc-timeout=["5S","7S"]; grpc-encoding=["identity","gzip"]`,
		},
		{
			name:   "equal_values_still_flagged",
			wantOK: true,
			headers: []KeyValue{
				{Name: "grpc-encoding", Value: "gzip"},
				{Name: "grpc-encoding", Value: "gzip"},
			},
			wantDetail: `grpc-encoding=["gzip","gzip"]`,
		},
		{
			name:   "content_type_and_accept_encoding_covered",
			wantOK: true,
			headers: []KeyValue{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "grpc-accept-encoding", Value: "deflate"},
				{Name: "Content-Type", Value: "application/grpc-web"},
				{Name: "grpc-accept-encoding", Value: "gzip,identity"},
			},
			wantDetail: `content-type=["application/grpc","application/grpc-web"]; grpc-accept-encoding=["deflate","gzip,identity"]`,
		},
		{
			name:   "attacker_values_quoted",
			wantOK: true,
			headers: []KeyValue{
				{Name: "grpc-timeout", Value: `1S"; grpc-encoding=["x`},
				{Name: "grpc-timeout", Value: "a,b;c\x00"},
				{Name: "grpc-timeout", Value: ""},
			},
			wantDetail: `grpc-timeout=["1S\"; grpc-encoding=[\"x","a,b;c\x00",""]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, ok := GRPCDuplicateControlHeaders(tt.headers)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (anomaly %+v)", ok, tt.wantOK, a)
			}
			if !tt.wantOK {
				if a != (Anomaly{}) {
					t.Errorf("anomaly = %+v, want zero when ok=false", a)
				}
				return
			}
			if a.Type != AnomalyGRPCDuplicateControlHeader {
				t.Errorf("Type = %q, want %q", a.Type, AnomalyGRPCDuplicateControlHeader)
			}
			if a.Detail != tt.wantDetail {
				t.Errorf("Detail = %q, want %q", a.Detail, tt.wantDetail)
			}
		})
	}
}

// TestGRPCDuplicateControlHeaders_DetailCapped: the Detail is bounded
// (4096 bytes plus the truncation marker) however large the duplicated
// values are, so a header list at the hpack cap cannot blow one Start's
// metadata up to megabytes (strconv.Quote can quadruple non-printable
// bytes). The truncation is visible in the Detail itself.
func TestGRPCDuplicateControlHeaders_DetailCapped(t *testing.T) {
	const (
		wantMax = 4096
		marker  = " ...(truncated)"
	)
	big := strings.Repeat("\x01", 64*1024)
	tests := []struct {
		name    string
		headers []KeyValue
		prefix  string
	}{
		{
			name: "few_huge_values",
			headers: []KeyValue{
				{Name: "grpc-timeout", Value: big},
				{Name: "grpc-timeout", Value: big},
			},
			prefix: `grpc-timeout=[`,
		},
		{
			name: "many_small_values",
			headers: func() []KeyValue {
				kvs := []KeyValue{{Name: "grpc-encoding", Value: "identity"}}
				for i := 0; i < 10000; i++ {
					kvs = append(kvs, KeyValue{Name: "grpc-encoding", Value: "gzip"})
				}
				return kvs
			}(),
			prefix: `grpc-encoding=["identity","gzip","gzip"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, ok := GRPCDuplicateControlHeaders(tt.headers)
			if !ok {
				t.Fatal("ok = false, want true")
			}
			if len(a.Detail) > wantMax+len(marker) {
				t.Errorf("len(Detail) = %d, want <= %d", len(a.Detail), wantMax+len(marker))
			}
			if !strings.HasSuffix(a.Detail, marker) {
				t.Errorf("Detail does not end with %q: ...%q", marker, a.Detail[max(0, len(a.Detail)-40):])
			}
			if !strings.HasPrefix(a.Detail, tt.prefix) {
				t.Errorf("Detail = %.80q..., want prefix %q", a.Detail, tt.prefix)
			}
		})
	}
}
