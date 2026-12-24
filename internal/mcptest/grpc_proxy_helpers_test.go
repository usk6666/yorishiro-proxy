//go:build e2e

package mcptest_test

// Helpers that drive gRPC and gRPC-Web clients through the proxy over a
// CONNECT tunnel. Smoke-tier tests (security_safetyfilter_grpc_smoke,
// capture_scope_overlay_smoke, security_safetyfilter_ws_smoke) use them,
// so they live in a plain-`e2e` file: the smoke build
// (-tags 'e2e e2e_smoke') still compiles them, and the full build is a
// superset that reuses them unchanged.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/usk6666/yorishiro-proxy/internal/layer/grpcweb"
)

// grpcUpstreamHostPort parses the httptest server URL ("https://h:p")
// returned by mcptest into the "host:port" string the gRPC client must
// reach via CONNECT.
func grpcUpstreamHostPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse upstream URL %q: %v", rawURL, err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return host + ":" + port
}

// dialGRPCThroughProxy returns a gRPC client connection whose dialer
// reaches upstreamHostPort via an HTTP CONNECT tunnel through the
// proxy at proxyAddr, then layers TLS(NextProtos=h2) on top. The TLS
// peer is verified as InsecureSkipVerify because the proxy MITMs the
// connection with an ephemeral CA whose root the test does not pin.
func dialGRPCThroughProxy(t *testing.T, proxyAddr, upstreamHostPort string) *grpc.ClientConn {
	t.Helper()
	tlsCfg := &tls.Config{
		ServerName:         hostOnly(upstreamHostPort),
		InsecureSkipVerify: true, //nolint:gosec // proxy MITM cert is ephemeral
		NextProtos:         []string{"h2"},
		MinVersion:         tls.VersionTLS12,
	}
	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return openCONNECTTunnel(ctx, proxyAddr, upstreamHostPort)
	}
	cc, err := grpc.NewClient(
		upstreamHostPort,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithContextDialer(dialer),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	return cc
}

// openCONNECTTunnel dials the proxy and issues an HTTP/1.1 CONNECT
// request to upstreamHostPort. On success it returns the raw TCP conn
// positioned right after the "200 Connection established" headers so
// gRPC can layer TLS over it. The CONNECT response is bounded to
// 16 KiB to avoid unbounded reads on a misbehaving proxy.
func openCONNECTTunnel(ctx context.Context, proxyAddr, upstreamHostPort string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set deadline: %w", err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
		upstreamHostPort, upstreamHostPort)
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}
	buf := make([]byte, 0, 256)
	tmp := make([]byte, 256)
	for {
		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read CONNECT response: %w", rerr)
		}
		if bytes.Contains(buf, []byte("\r\n\r\n")) {
			break
		}
		if len(buf) > 16<<10 {
			_ = conn.Close()
			return nil, errors.New("CONNECT response exceeds 16 KiB")
		}
	}
	if !bytes.Contains(buf, []byte(" 200 ")) && !bytes.HasPrefix(buf, []byte("HTTP/1.1 200")) {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT failed: %q", string(buf))
	}
	hdrEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if hdrEnd >= 0 && hdrEnd+4 < len(buf) {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected buffered bytes after CONNECT (%d)", len(buf)-hdrEnd-4)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear deadline: %w", err)
	}
	return conn, nil
}

// hostOnly returns the host portion of a "host:port" string. Used to
// populate tls.Config.ServerName which must NOT include the port.
func hostOnly(hostPort string) string {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort
	}
	return host
}

// grpcRegressionRawCodec is a per-test []byte codec used by the
// USK-771 regression client. Symmetrical to the harness upstream
// codec (mcptest.grpcRawCodec) but registered under a distinct name
// so init order across the test binary cannot trigger
// encoding.RegisterCodec's duplicate-name panic.
const grpcRegressionRawCodecName = "mcptest-usk771-raw"

type grpcRegressionRawCodec struct{}

func (grpcRegressionRawCodec) Name() string { return grpcRegressionRawCodecName }

func (grpcRegressionRawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("grpcRegressionRawCodec: Marshal: want *[]byte, got %T", v)
	}
	if b == nil {
		return nil, nil
	}
	out := make([]byte, len(*b))
	copy(out, *b)
	return out, nil
}

func (grpcRegressionRawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("grpcRegressionRawCodec: Unmarshal: want *[]byte, got %T", v)
	}
	*b = make([]byte, len(data))
	copy(*b, data)
	return nil
}

// grpcWebUpstreamHostPort parses the httptest server URL ("https://h:p")
// returned by mcptest into the "host:port" string the gRPC-Web client
// must reach via CONNECT.
func grpcWebUpstreamHostPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse upstream URL %q: %v", rawURL, err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return host + ":" + port
}

// sendGRPCWebRequestThroughProxy issues a single unary gRPC-Web request
// through the proxy at proxyAddr to upstreamHostPort. It opens a CONNECT
// tunnel (mirroring openCONNECTTunnel in this file), layers TLS+ALPN
// h2 on top, and uses x/net/http2.Transport to drive a single POST with an
// LPM-framed request body. Returns the decoded payload of the first
// response data frame on success.
//
// We hand-roll the client (vs pulling in a third-party gRPC-Web library)
// to keep the dependency surface small and stay aligned with the
// project's "no external proxy libraries" L4/L7 discipline. base64Wire
// controls request body wrapping and the upstream's response wire form;
// the response is parsed symmetrically.
func sendGRPCWebRequestThroughProxy(
	ctx context.Context,
	proxyAddr, upstreamHostPort, fullMethod string,
	payload []byte,
	base64Wire bool,
	contentType string,
) ([]byte, error) {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         hostOnly(upstreamHostPort),
			InsecureSkipVerify: true, //nolint:gosec // proxy MITM cert is ephemeral
			NextProtos:         []string{"h2"},
			MinVersion:         tls.VersionTLS12,
		},
		DialTLSContext: func(dctx context.Context, _ string, _ string, cfg *tls.Config) (net.Conn, error) {
			rawConn, err := openCONNECTTunnel(dctx, proxyAddr, upstreamHostPort)
			if err != nil {
				return nil, fmt.Errorf("CONNECT tunnel: %w", err)
			}
			tlsConn := tls.Client(rawConn, cfg)
			if err := tlsConn.HandshakeContext(dctx); err != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("TLS handshake: %w", err)
			}
			return tlsConn, nil
		},
	}
	defer tr.CloseIdleConnections()

	frame := grpcweb.EncodeFrame(false, false, payload)
	body := frame
	if base64Wire {
		body = grpcweb.EncodeBase64Body(frame)
	}
	urlStr := "https://" + upstreamHostPort + fullMethod

	req, err := nethttp.NewRequestWithContext(ctx, "POST", urlStr, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build gRPC-Web request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", contentType)

	cli := &nethttp.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client.Do: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if resp.StatusCode != nethttp.StatusOK {
		return nil, fmt.Errorf("upstream HTTP status %d: body=%q", resp.StatusCode, respBody)
	}

	parsed, perr := grpcweb.DecodeBody(respBody, base64Wire)
	if perr != nil {
		return nil, fmt.Errorf("decode response gRPC-Web body: %w", perr)
	}
	if len(parsed.DataFrames) == 0 {
		return nil, fmt.Errorf("response had no data frame; trailers=%v", parsed.Trailers)
	}
	return parsed.DataFrames[0].Payload, nil
}
