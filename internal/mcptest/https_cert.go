package mcptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// HTTPSMaterial is the operator-supplied certificate pair for the HTTPS
// MCP listener (-mcp-https-cert / -mcp-https-key), plus the pool a client
// needs to trust it.
type HTTPSMaterial struct {
	// CertPath is the PEM server certificate file (-mcp-https-cert).
	CertPath string
	// KeyPath is the PEM private key file (-mcp-https-key).
	KeyPath string
	// CACertPath is the PEM file of the CA that signed the certificate —
	// what a client passes as its trusted CA (e.g. client -server-ca).
	CACertPath string
	// RootCAs trusts the CA that signed the certificate.
	RootCAs *x509.CertPool
}

// NewHTTPSMaterial generates a fresh test CA and a server certificate it
// signs (ECDSA P-256, 1 h validity, SAN IP 127.0.0.1 + DNS localhost), and
// writes the server cert, server key and CA cert PEMs under t.TempDir().
// Modelled on generateMTLSMaterial.
//
// The SAN is loopback only on purpose: the go-sdk Streamable HTTP handler
// rejects a non-localhost Host header on a loopback connection (DNS
// rebinding protection), so tests always dial https://127.0.0.1:<port>,
// even when the listener is bound to 0.0.0.0.
func NewHTTPSMaterial(tb testing.TB) *HTTPSMaterial {
	tb.Helper()
	m, err := generateHTTPSMaterial(tb.TempDir())
	if err != nil {
		tb.Fatalf("mcptest: generate HTTPS material: %v", err)
	}
	return m
}

func generateHTTPSMaterial(dir string) (*HTTPSMaterial, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "yorishiro-proxy mcptest MCP HTTPS CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		MaxPathLenZero:        true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate server key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: "yorishiro-proxy mcptest MCP HTTPS"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create server certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal server key: %w", err)
	}

	certPath := filepath.Join(dir, "mcp-https.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, fmt.Errorf("write server cert: %w", err)
	}
	keyPath := filepath.Join(dir, "mcp-https.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, fmt.Errorf("write server key: %w", err)
	}
	caPath := filepath.Join(dir, "mcp-https-ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &HTTPSMaterial{CertPath: certPath, KeyPath: keyPath, CACertPath: caPath, RootCAs: pool}, nil
}

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}
