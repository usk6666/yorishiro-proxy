// upstream_proxy.go holds upstream-proxy helpers: HTTP CONNECT and SOCKS5
// tunnelling to an upstream proxy plus the parsing / redaction helpers for
// proxy URLs. CRLF injection (CWE-93) guards apply to the HTTP CONNECT path.
package connector

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// UpstreamProxyError reports a failure on the hop to the upstream proxy
// (USK-1483): the proxy could not be reached, the CONNECT exchange failed
// or was answered with a non-200 status, or the SOCKS5 handshake / reply
// failed. Dial sites classify it with errors.As to log a throttled Warn
// (LogUpstreamProxyFailure); a direct dial to the origin never carries it.
//
// Error returns Err's message unchanged, so wrapping does not alter any
// error text callers (MCP resend / fuzz, Stream tags) already surface, and
// Unwrap exposes Err for errors.Is / errors.As on the underlying cause.
type UpstreamProxyError struct {
	// Proxy is the upstream proxy as "scheme://host:port". It never
	// carries userinfo (proxyEndpoint).
	Proxy string
	// Target is the address the tunnel was requested for.
	Target string
	// StatusCode is the proxy's CONNECT response status when it was not
	// 200 (e.g. 407, 502), and 0 for every other failure.
	StatusCode int
	// Err is the failure, carrying the message the dial returned before
	// USK-1483.
	Err error
}

// Error returns the wrapped error's message.
func (e *UpstreamProxyError) Error() string { return e.Err.Error() }

// Unwrap returns the wrapped error.
func (e *UpstreamProxyError) Unwrap() error { return e.Err }

// supportedUpstreamSchemes defines the valid schemes for upstream proxy URLs.
var supportedUpstreamSchemes = map[string]bool{
	"http":   true,
	"socks5": true,
}

// ParseUpstreamProxy parses and validates an upstream proxy URL string.
// Supported schemes: http://host:port, socks5://host:port, socks5://user:pass@host:port.
// Returns nil for an empty string (no upstream proxy).
func ParseUpstreamProxy(rawURL string) (*url.URL, error) {
	if rawURL == "" {
		return nil, nil
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		// *url.Error quotes the raw URL, userinfo included; keep only its
		// cause and name the URL in redacted form so a proxy credential
		// never reaches logs or Stream tags (CWE-532).
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("parse upstream proxy URL %s: %w", RedactProxyURL(rawURL), err)
	}

	if !supportedUpstreamSchemes[u.Scheme] {
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q: supported schemes are http and socks5", u.Scheme)
	}

	if u.Host == "" {
		return nil, fmt.Errorf("upstream proxy URL has no host: %s", RedactProxyURL(rawURL))
	}

	// Ensure host:port format.
	host, port, splitErr := net.SplitHostPort(u.Host)
	if splitErr != nil {
		return nil, fmt.Errorf("upstream proxy URL must include a port (e.g. %s://host:port): %s", u.Scheme, RedactProxyURL(rawURL))
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("upstream proxy URL has empty host or port: %s", RedactProxyURL(rawURL))
	}

	return u, nil
}

// RedactProxyURL returns a copy of the raw proxy URL string with the
// credential portion of userinfo replaced by "xxxxx". When a ":password"
// is present, the username remains visible and only the password is
// masked. When no ":" is present in userinfo (the entire token is a
// single secret — e.g. an API key or session token), the WHOLE userinfo
// region is masked so it does not leak to status surfaces (CWE-200). If
// the URL cannot be parsed (e.g. contains §macro§ characters that
// url.Parse rejects), the same rule is applied via lexical substring
// replacement. If the URL has no userinfo, it is returned unchanged.
//
// The lexical fallback exists for USK-959 templates: a §__nonce§ macro
// in the userinfo position breaks url.Parse (the section sign is not
// valid userinfo), so without this branch a template like
//
//	http://session-§__nonce§:secret-pass@proxy.example:8080
//
// would leak the literal password to the status surface. The lexical
// path preserves the URL shape (scheme + ://, host:port) while wiping
// the userinfo region — the bounds are "://" .. the FIRST "@" after
// the scheme delimiter, which is the userinfo / host boundary per
// RFC 3986. (A literal "@" inside a percent-encoded password would
// appear as "%40" and not match here.)
func RedactProxyURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	if u, err := url.Parse(rawURL); err == nil {
		if u.User == nil {
			return rawURL
		}
		if _, hasPassword := u.User.Password(); !hasPassword {
			// Single-token userinfo (no ":password" colon) — mask the
			// whole thing. A bare username may itself be a session
			// token / API key, so leaving it visible would leak the
			// credential (CWE-200). url.User emits "<name>@host" with
			// no ":", preserving the no-password shape of the input.
			u.User = url.User("xxxxx")
			return u.String()
		}
		u.User = url.UserPassword(u.User.Username(), "xxxxx")
		return u.String()
	}
	// Fallback: lexical redact of userinfo region. Bounded by the
	// FIRST '@' after the scheme delimiter — that delimiter marks the
	// userinfo / host boundary per RFC 3986. The redacted form keeps
	// the same shape so callers can see scheme + host:port without
	// exposing credentials.
	schemeIdx := strings.Index(rawURL, "://")
	if schemeIdx < 0 {
		return rawURL
	}
	userinfoStart := schemeIdx + 3
	atIdx := strings.Index(rawURL[userinfoStart:], "@")
	if atIdx < 0 {
		return rawURL
	}
	atIdx += userinfoStart
	// Within userinfo, redact the password half (after ":") if present
	// so the username remains visible for diagnostics. When no ":" is
	// present, redact the entire userinfo region — a bare token in
	// userinfo is itself a credential (CWE-200).
	colonIdx := strings.Index(rawURL[userinfoStart:atIdx], ":")
	if colonIdx < 0 {
		return rawURL[:userinfoStart] + "xxxxx" + rawURL[atIdx:]
	}
	colonIdx += userinfoStart
	return rawURL[:colonIdx+1] + "xxxxx" + rawURL[atIdx:]
}

// MaybeDialViaUpstreamProxy dials targetAddr either directly or through
// the upstream proxy URL carried by ctx (set via
// ContextWithUpstreamProxyOverride). When ctx carries no override OR an
// explicit nil URL override, this falls through to a plain net.Dialer.
//
// Used by control-plane resend / fuzz dial paths that opt into the
// per-flow override mechanism without participating in the live MITM
// per-listener / global resolution chain — those paths historically
// dialed direct via net.Dialer, so adding this wrapper preserves the
// existing default behaviour while enabling per-iteration rotation.
//
// Note: this intentionally does NOT consult EffectiveUpstreamProxyForCtx,
// so resend/fuzz dials do not inherit per-listener / global upstream-proxy
// configuration — they are opt-in via ContextWithUpstreamProxyOverride
// only.
func MaybeDialViaUpstreamProxy(ctx context.Context, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if u, present := UpstreamProxyOverrideFromContext(ctx); present && u != nil {
		return DialViaUpstreamProxy(ctx, u, targetAddr, timeout)
	}
	dialer := &net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", targetAddr)
}

// DialViaUpstreamProxy dials the target address through the upstream proxy.
// For HTTP proxies, it sends a CONNECT request and returns the tunneled connection.
// For SOCKS5 proxies, it uses the golang.org/x/net/proxy package.
// This function is used for CONNECT tunnel establishment (passthrough, WebSocket)
// where we need a raw TCP connection through the proxy.
func DialViaUpstreamProxy(ctx context.Context, proxyURL *url.URL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if proxyURL == nil {
		return nil, fmt.Errorf("proxyURL is nil")
	}

	switch proxyURL.Scheme {
	case "http":
		return dialViaHTTPProxy(ctx, proxyURL, targetAddr, timeout)
	case "socks5":
		return dialViaSOCKS5Proxy(ctx, proxyURL, targetAddr, timeout)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", proxyURL.Scheme)
	}
}

// dialViaHTTPProxy dials the target through an HTTP CONNECT proxy.
func dialViaHTTPProxy(ctx context.Context, proxyURL *url.URL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	// Validate targetAddr to prevent CRLF injection (CWE-93) in the CONNECT request line.
	if strings.ContainsAny(targetAddr, "\r\n") {
		return nil, fmt.Errorf("invalid target address: contains CR/LF characters")
	}

	hopErr := func(err error, status int) error {
		return &UpstreamProxyError{Proxy: proxyEndpoint(proxyURL), Target: targetAddr, StatusCode: status, Err: err}
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, hopErr(fmt.Errorf("dial HTTP proxy %s: %w", proxyURL.Host, err), 0)
	}
	notifyDialSocket(ctx, conn)

	connectReq := buildCONNECTRequest(targetAddr, proxyURL)

	// Set a deadline for the CONNECT handshake to prevent indefinite blocking
	// if the proxy accepts the TCP connection but hangs during the HTTP exchange.
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, hopErr(fmt.Errorf("set CONNECT deadline on proxy %s: %w", proxyURL.Host, err), 0)
	}

	if _, err := conn.Write([]byte(connectReq)); err != nil {
		conn.Close()
		return nil, hopErr(fmt.Errorf("write CONNECT to proxy %s: %w", proxyURL.Host, err), 0)
	}

	if status, err := readAndValidateCONNECTResponse(conn, targetAddr, proxyURL.Host); err != nil {
		conn.Close()
		return nil, hopErr(err, status)
	}

	// Clear the deadline so subsequent I/O on the tunneled connection is not
	// constrained by the CONNECT handshake timeout.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, hopErr(fmt.Errorf("reset deadline after CONNECT to proxy %s: %w", proxyURL.Host, err), 0)
	}

	return conn, nil
}

// buildCONNECTRequest constructs an HTTP CONNECT request string for the given
// target address, including proxy authentication if credentials are present.
func buildCONNECTRequest(targetAddr string, proxyURL *url.URL) string {
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)

	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		req += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}

	req += "\r\n"
	return req
}

// readAndValidateCONNECTResponse reads the HTTP CONNECT response from the proxy
// connection byte by byte and validates that it indicates success (200 status).
// On a non-200 response it also returns the status code (0 when the status
// field is not numeric); every other failure returns 0.
func readAndValidateCONNECTResponse(conn net.Conn, targetAddr, proxyHost string) (int, error) {
	var respBuf [4096]byte
	total := 0
	for total < len(respBuf) {
		n, err := conn.Read(respBuf[total : total+1])
		if err != nil {
			return 0, fmt.Errorf("read CONNECT response from proxy %s: %w", proxyHost, err)
		}
		total += n

		// Check for \r\n\r\n (end of HTTP headers).
		if total >= 4 &&
			respBuf[total-4] == '\r' &&
			respBuf[total-3] == '\n' &&
			respBuf[total-2] == '\r' &&
			respBuf[total-1] == '\n' {
			break
		}
	}

	respStr := string(respBuf[:total])
	if len(respStr) < 12 {
		return 0, fmt.Errorf("incomplete CONNECT response from proxy %s", proxyHost)
	}

	// Status line format: HTTP/1.x SSS reason
	statusCode := respStr[9:12]
	if statusCode != "200" {
		truncated := respStr
		if len(truncated) > 64 {
			truncated = truncated[:64]
		}
		status, _ := strconv.Atoi(statusCode)
		return status, fmt.Errorf("CONNECT to %s via proxy %s failed: %s", targetAddr, proxyHost, truncated)
	}

	return 0, nil
}

// dialViaSOCKS5Proxy dials the target through a SOCKS5 proxy.
func dialViaSOCKS5Proxy(ctx context.Context, proxyURL *url.URL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	var auth *proxy.Auth
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()
		auth = &proxy.Auth{
			User:     username,
			Password: password,
		}
	}

	dialer, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, hookedDialer{d: &net.Dialer{Timeout: timeout}, ctx: ctx})
	if err != nil {
		return nil, fmt.Errorf("create SOCKS5 dialer for %s: %w", proxyURL.Host, err)
	}

	// proxy.ContextDialer is the interface for context-aware dialing.
	ctxDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		// Fallback to non-context-aware dialing.
		conn, dialErr := dialer.Dial("tcp", targetAddr)
		if dialErr != nil {
			return nil, &UpstreamProxyError{Proxy: proxyEndpoint(proxyURL), Target: targetAddr,
				Err: fmt.Errorf("SOCKS5 dial %s via %s: %w", targetAddr, proxyURL.Host, dialErr)}
		}
		return conn, nil
	}

	conn, err := ctxDialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, &UpstreamProxyError{Proxy: proxyEndpoint(proxyURL), Target: targetAddr,
			Err: fmt.Errorf("SOCKS5 dial %s via %s: %w", targetAddr, proxyURL.Host, err)}
	}
	return conn, nil
}
