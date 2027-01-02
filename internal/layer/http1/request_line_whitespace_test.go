package http1

import (
	"bytes"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/envelope"
)

// USK-1544: a request line split on RFC 9112 §3 whitespace other than one
// SP (HTAB, leading whitespace, repeated separators) is read the way a
// lenient server reads it. The Message carries those parts with the
// RequestLineWhitespace anomaly, an unchanged request goes upstream byte
// for byte, and an edited request line is rebuilt with single SPs (the
// CR / LF bytes before it are kept).

func TestRequestLineWhitespace_Send(t *testing.T) {
	cases := []struct {
		name       string
		req        string
		mutate     func(m *envelope.HTTPMessage)
		wantMethod string
		wantPath   string
		want       string
	}{
		{
			name:       "HTAB after method, unchanged",
			req:        "GET\t/p HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
			wantMethod: "GET", wantPath: "/p",
			want: "GET\t/p HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
		},
		{
			name:       "leading SP, unchanged",
			req:        " GET /p HTTP/1.1\r\nhost: example.test\r\n\r\n",
			wantMethod: "GET", wantPath: "/p",
			want: " GET /p HTTP/1.1\r\nhost: example.test\r\n\r\n",
		},
		{
			name:       "CRLF and leading HTAB, doubled SP, unchanged",
			req:        "\r\n\tGET  /p\tHTTP/1.1\r\nhost: example.test\r\n\r\n",
			wantMethod: "GET", wantPath: "/p",
			want: "\r\n\tGET  /p\tHTTP/1.1\r\nhost: example.test\r\n\r\n",
		},
		{
			name:       "HTAB line, path edited",
			req:        "\r\n\tGET\t/p\tHTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
			mutate:     func(m *envelope.HTTPMessage) { m.Path = "/q" },
			wantMethod: "GET", wantPath: "/p",
			want: "\r\nGET /q HTTP/1.1\r\nhost: example.test\r\nX-Odd:  v\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen envelope.HTTPMessage
			res := runLineExchange(t, lineExchange{
				reqWire:  tc.req,
				respWire: lineRespWire,
				mutateReq: func(m *envelope.HTTPMessage) {
					seen = *m
					if tc.mutate != nil {
						tc.mutate(m)
					}
				},
			})
			if seen.Method != tc.wantMethod || seen.Path != tc.wantPath {
				t.Errorf("Message = %q %q, want %q %q", seen.Method, seen.Path, tc.wantMethod, tc.wantPath)
			}
			if !hasAnomaly(&seen, envelope.AnomalyRequestLineWhitespace) {
				t.Errorf("anomalies = %+v, want RequestLineWhitespace", seen.Anomalies)
			}
			if string(res.reqSent) != tc.want {
				t.Errorf("request wire = %q, want %q", res.reqSent, tc.want)
			}
			if !bytes.Equal(res.reqSent, res.reqEncoded) {
				t.Errorf("request EncodeWireBytes = %q, differs from wire %q", res.reqEncoded, res.reqSent)
			}
		})
	}
}
