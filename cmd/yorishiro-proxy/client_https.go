package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
)

// parseServerAddr splits a client server address into its scheme and
// host:port. A bare host:port means plain HTTP, as it always has; an
// explicit http:// or https:// URL may carry only a scheme, a host with an
// explicit port, and an empty or "/" path — the client appends /mcp itself.
func parseServerAddr(raw string) (scheme, hostport string, err error) {
	if !strings.Contains(raw, "://") {
		if _, _, err := net.SplitHostPort(raw); err != nil {
			return "", "", fmt.Errorf("invalid server address %q: %w", raw, err)
		}
		return "http", raw, nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid server address: %w", err)
	}
	// Redacted never prints a password, so it is what errors quote.
	shown := u.Redacted()
	if problem := serverURLProblem(u); problem != "" {
		return "", "", fmt.Errorf("invalid server address %q: %s", shown, problem)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return "", "", fmt.Errorf("invalid server address %q: %w", shown, err)
	}
	return u.Scheme, u.Host, nil
}

// serverURLProblem describes why u is not a usable server address, or
// returns "" when it is.
func serverURLProblem(u *url.URL) string {
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Sprintf("unsupported scheme %q (use http:// or https://)", u.Scheme)
	case u.Opaque != "":
		return "expected " + u.Scheme + "://host:port"
	case u.User != nil:
		return "user info is not allowed (pass the token with --token or YP_CLIENT_TOKEN)"
	case u.RawQuery != "" || u.ForceQuery:
		return "a query is not allowed"
	case u.Fragment != "":
		return "a fragment is not allowed"
	case u.Path != "" && u.Path != "/":
		return "a path is not allowed (the client appends /mcp)"
	case u.Hostname() == "":
		return "missing host"
	case u.Port() == "":
		return "missing port (use " + u.Scheme + "://host:port)"
	}
	return ""
}

// serverCA is the trusted-CA choice for an https:// server address.
type serverCA struct {
	// path is the PEM file given by -server-ca or YP_CLIENT_CA; empty
	// means the system CA pool.
	path string
	// fromEnv reports that path came from YP_CLIENT_CA.
	fromEnv bool
}

// label names the trusted CA in error messages.
func (c serverCA) label() string {
	if c.path == "" {
		return "system CA pool"
	}
	return c.path
}

// envNote points an error at YP_CLIENT_CA when that is where the file came from.
func (c serverCA) envNote() string {
	if c.fromEnv {
		return " (env: YP_CLIENT_CA)"
	}
	return ""
}

// resolveServerCA picks the trusted CA file (flag beats YP_CLIENT_CA) and
// rejects one given for a plain http target, where it would silently do
// nothing.
func resolveServerCA(flagCA, scheme, addr string) (serverCA, error) {
	ca := serverCA{path: flagCA}
	if ca.path == "" {
		ca = serverCA{path: os.Getenv("YP_CLIENT_CA"), fromEnv: true}
	}
	if ca.path != "" && scheme != "https" {
		return serverCA{}, fmt.Errorf("-server-ca applies only to https:// server addresses, got %q%s", addr, ca.envNote())
	}
	return ca, nil
}

// newHTTPSClientTransport returns a clone of http.DefaultTransport (proxy
// settings included) that verifies the server against ca — the file's
// certificates only, or the system pool when no file is given — over
// TLS 1.3, which is all the HTTPS MCP listener speaks. The file is read
// here, before anything is dialled.
func newHTTPSClientTransport(ca serverCA) (*http.Transport, error) {
	var roots *x509.CertPool // nil: the system CA pool
	if ca.path != "" {
		pemBytes, err := os.ReadFile(ca.path)
		if err != nil {
			return nil, fmt.Errorf("-server-ca %q%s: read: %w", ca.path, ca.envNote(), err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("-server-ca %q%s: no valid PEM certificates found", ca.path, ca.envNote())
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	}
	return tr, nil
}

// tlsVerifyErrRecorder remembers the first certificate verification error
// its base transport returns. The MCP SDK reports a failed request with
// the transport error formatted as text, so this is the only place the
// typed error is still available.
type tlsVerifyErrRecorder struct {
	base http.RoundTripper

	mu  sync.Mutex
	err error
}

func (r *tlsVerifyErrRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		var cve *tls.CertificateVerificationError
		if errors.As(err, &cve) {
			r.mu.Lock()
			if r.err == nil {
				r.err = cve
			}
			r.mu.Unlock()
		}
	}
	return resp, err
}

// first returns the recorded verification error, or nil. It is safe on a
// nil recorder (the plain HTTP path has none).
func (r *tlsVerifyErrRecorder) first() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}
