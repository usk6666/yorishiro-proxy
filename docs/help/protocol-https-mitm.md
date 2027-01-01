# HTTPS MITM

yorishiro-proxy intercepts HTTPS traffic through man-in-the-middle (MITM) TLS termination. When a client opens a tunnel with an HTTP `CONNECT` request (or through [SOCKS5](protocol-socks5.md)), the proxy terminates the client's TLS with a certificate it issues on the fly for the target host, opens its own TLS connection to the upstream, and decrypts the traffic for inspection and recording. A [transparent listener](#transparent-mode) intercepts TLS the same way without a tunnel.

Four steps are involved:

- The listener accepts the TCP connection and recognizes the `CONNECT` request.
- The proxy checks the target and opens the tunnel.
- TLS is terminated on both the client and upstream sides.
- ALPN routing chooses how the decrypted traffic is handled: HTTP/1.x, HTTP/2, or raw bytes for any other protocol.

## CONNECT tunnel flow

The HTTPS interception follows the standard HTTP CONNECT proxy protocol:

```
1. Client ──CONNECT example.com:443──> proxy
2. proxy checks the target scope and rate limits
   (a denied target is answered 403 / 429 and the connection is closed)
3. proxy ──200 Connection Established──> Client
4. a target on the TLS passthrough list is relayed without decryption (see below)
5. the proxy peeks the first bytes the client sends in the tunnel:
   - an HTTP/1.x request line → proxied as plain HTTP
   - the HTTP/2 preface       → proxied as h2c
   - a TLS ClientHello        → continue with TLS MITM
   - anything else            → relayed as raw bytes
   - nothing within 300 ms    → the proxy connects to example.com:443;
                                if the server speaks first, the tunnel
                                is relayed as raw bytes
   (raw_passthrough_hosts targets skip this peek and go to TLS MITM)
6. the proxy reads the ClientHello (SNI, ALPN offer, JA3 / JA4) without consuming it
7. the proxy dials example.com:443 and completes TLS with it,
   offering the client's ALPN list verbatim
8. the proxy completes the client's handshake with its issued certificate,
   advertising only the protocol the upstream selected
9. ALPN routing chooses HTTP/1.x, HTTP/2 or raw bytes,
   and the traffic runs through the standard Pipeline
```

The CONNECT request and the client-side TLS handshake are both bounded by [`request_timeout_ms`](proxy_start.md#request_timeout_ms-integer-optional), so a client that stalls mid-handshake cannot hold a connection slot indefinitely. The same bound applies to the wait for either side to speak first in step 5.

A service where the server speaks first (SMTP, FTP, POP3, IMAP, SSH banners) works through a CONNECT or SOCKS5 tunnel with no configuration and is recorded as [raw TCP](protocol-raw-tcp.md). After STARTTLS, the rest of the connection stays encrypted in the record.

## Dynamic certificate issuance

During the TLS handshake with the client, the proxy presents a certificate issued on the fly and signed by the proxy's CA certificate:

- Through CONNECT or SOCKS5, the certificate is issued for the **tunnel's target host** (the host in `CONNECT example.com:443`), whatever SNI the client's ClientHello carries. The same host is the TLS server name the proxy uses toward the upstream.
- In [transparent mode](#transparent-mode), there is no tunnel target, so the certificate is issued for the client's SNI; a ClientHello without SNI gets a certificate for the destination IP address (as an IP SAN).

The proxy enforces a minimum TLS version of TLS 1.2 for client-side connections.

## CA certificate management

For MITM to work, the client must trust the proxy's CA certificate. yorishiro-proxy supports three CA modes:

### File-based CA

Provide your own CA certificate and private key:

```bash
yorishiro-proxy server -ca-cert /path/to/ca.crt -ca-key /path/to/ca.key
```

### Ephemeral CA

Generate a temporary CA that exists only for the session:

```bash
yorishiro-proxy server -ca-ephemeral
```

This is useful for quick testing but requires re-installing the CA certificate each time the proxy restarts.

### Default CA

If no CA flags are specified, the proxy generates a persistent CA and stores it in `~/.yorishiro-proxy/`. The CA certificate can be exported and installed on the client system.

For detailed CA installation instructions, see [CA certificate](ca-certificate.md).

## ALPN negotiation

The proxy uses a **sniff-first** flow so that ALPN on both legs reflects what the upstream actually chose, rather than a guess:

1. The client's ClientHello is peeked before the MITM handshake.
2. The client's ALPN offer list is forwarded to the upstream byte-for-byte — same order, no deduplication, no case folding.
3. The upstream's selected protocol is advertised back to the client as a single-element ALPN list (or omitted if the upstream selected none), so the client necessarily agrees.

This keeps the end-to-end protocol faithful even when an upstream violates RFC 7301 (for example by answering `http/1.1` to an `h2`-only offer). If the peek fails — timeout, non-TLS bytes, ECH, or a ClientHello larger than 4 KiB — the proxy falls back to offering `h2` and `http/1.1` and redialing as needed.

ALPN routing then picks how the decrypted traffic is handled:

- `http/1.1` — [HTTP/1.x](protocol-http.md)
- No ALPN — HTTP/1.x when the client sends an HTTP/1.x request line first (the tunnel rule in [How detection works](protocol-http.md#how-detection-works)); raw bytes when the server speaks first or the client sends anything else
- `h2` — [HTTP/2](protocol-http2.md)
- Anything else — raw bytes ([raw TCP](protocol-raw-tcp.md)), decrypted and recorded with the TLS details

A single CONNECT tunnel can therefore serve HTTP/1.1, HTTP/2, or any opaque protocol depending on the negotiated ALPN.

## TLS passthrough

For hosts that should not be intercepted (e.g., certificate-pinned services, out-of-scope domains), you can configure TLS passthrough. When a CONNECT target matches a passthrough pattern, the proxy relays encrypted bytes directly without performing a TLS handshake:

```
Client ──encrypted bytes──> Proxy ──encrypted bytes──> Upstream
```

No certificate is issued and no traffic is decrypted. Each passthrough connection is still recorded as a `tls-handshake` Stream with the SNI, the client's JA3 / JA4 fingerprints (read from the ClientHello without delaying the handshake), the byte counts in each direction and the outcome — but no payload bytes.

`raw_passthrough_hosts` (a config-file list of `host:port` targets) is different: the proxy still terminates TLS, then relays the decrypted bytes as raw chunks without HTTP parsing.

Configure passthrough via the `configure` tool:

```json
// configure
{
  "tls_passthrough": {"add": ["pinned.example.com", "*.internal.corp"]}
}
```

## TLS fingerprint spoofing

The proxy uses a configurable TLS fingerprint profile for upstream connections. The default, `none`, uses Go's standard `crypto/tls` and forwards HTTP/2 pseudo-headers in the order the client sent them. A browser profile makes the upstream TLS ClientHello mimic that browser, so upstream servers cannot detect the proxy by it; with `firefox`, the upstream HTTP/2 SETTINGS, WINDOW_UPDATE, and pseudo-header order match Firefox too.

Available profiles: `none`, `firefox`, `chrome`, `safari`, `edge`, `random`.

The fingerprint applies to all outgoing TLS connections, including those established through CONNECT tunnels and WebSocket upgrades. See [TLS fingerprinting](tls.md#tls-fingerprinting) for details.

Independently, the proxy records the JA3 / JA4 fingerprint of the **client's** ClientHello as `tls_client_ja3` / `tls_client_ja4` on the flow's connection info.

## HTTPS request processing

Once the MITM tunnel is established, the decrypted traffic runs through the standard Pipeline. HTTP/1.x tunnels are handled like plaintext [HTTP/1.x](protocol-http.md), including [body streaming](protocol-http.md#body-streaming); for HTTP/2 see the [HTTP/2 page](protocol-http2.md) for stream-level details. A `CONNECT` the client sends inside a decrypted HTTP/1.x tunnel (to an HTTPS proxy reached through yorishiro-proxy) becomes a raw tunnel after a `2xx` answer; see [CONNECT relayed to another proxy](protocol-http.md#connect-relayed-to-another-proxy).

The canonical Pipeline chain runs on every message:

`HostScope → HTTPScope → Budget → Safety → PluginPre → Intercept → Transform → PluginPost → Record`

### Flow recording

A Stream recorded through MITM carries the TLS details in its connection info (see [query](query.md)):

- `tls_version`, `tls_cipher`, `tls_alpn`, `tls_server_cert_subject` — the TLS session the proxy negotiated with the upstream (not the MITM certificate presented to the client)
- `tls_client_ja3`, `tls_client_ja4` — the fingerprints of the client's ClientHello

On a transparent listener the Stream also carries `tags.sni`, the SNI the client sent. The Stream's protocol is that of the decrypted traffic (for example `http`, `ws`, `grpc`).

### Diagnosing handshake failures (`client_tls_error` vs `upstream_tls_error`)

Failed MITM handshakes are tagged with a `failure_reason` so the agent can distinguish *which side* refused the handshake:

| `failure_reason` | Means | Typical causes |
|------------------|-------|----------------|
| `client_tls_error` | The client rejected the proxy's dynamically-issued certificate (TLS alert observed at the client-facing handshake) | CA not installed / not trusted, certificate pinning, or a proxy-CA mismatch between processes |
| `upstream_tls_error` | The proxy's dial to the upstream failed at the TLS layer | Upstream cert expired, hostname mismatch, untrusted chain, broken cipher negotiation |

Query for the recorded reason via `flow.tags["failure_reason"]` rather than parsing `tags["error"]`.

## Plugin hooks

The `("tls", "on_handshake")` lifecycle hook fires twice per MITM connection: once for the handshake with the client (`side: "server"`) and once for the handshake with the upstream (`side: "client"`). It provides the SNI, TLS version, cipher suite, ALPN protocol, peer certificate subject, and the client's JA3 / JA4 fingerprints. This hook is observe-only (fail-open) and cannot block the connection. See [Hook reference](plugin-hooks.md#tlson_handshake) for the exact keys.

## Transparent mode

On a listener with `transparent_mode: "redirect"` (Linux), TLS connections arrive without a `CONNECT`, and the ClientHello decides what happens:

- ALPN offering `h2` and/or `http/1.1` — MITM under the client's SNI, upstream dialled at the connection's original destination; then HTTP/1.x or HTTP/2.
- No ALPN extension — MITM with no ALPN on either leg; the decrypted bytes then decide between HTTP/1.x and raw bytes.
- Only other ALPN values (`imap`, `acme-tls/1`, ...) or an SNI on the TLS passthrough list — relayed with **metadata only** (SNI, ALPN offers, JA3 / JA4, byte counts); no payload bytes are recorded.

Connections that do not start with TLS: plain HTTP/1.x is proxied as [HTTP/1.x](protocol-http.md); a connection where the server speaks first, and any other traffic, is relayed with metadata only, without payload bytes.

See [proxy_start](proxy_start.md#transparent-mode-egress-gateway) for the full routing table and its recording.

## Limitations

- **No TLS 1.0/1.1** -- the proxy requires TLS 1.2 or higher for client connections
- **Passthrough records no payload** -- a TLS passthrough host is never decrypted or intercepted; only its handshake metadata and byte counts are recorded

To present a client certificate to the upstream (mTLS), see [mTLS client certificates](tls.md#mtls-client-certificates).

## Related pages

- [protocol-http](protocol-http.md) -- plaintext HTTP handling
- [protocol-http2](protocol-http2.md) -- HTTP/2 over TLS via ALPN
- [protocol-socks5](protocol-socks5.md) -- SOCKS5 tunnel with HTTPS MITM
- [ca-certificate](ca-certificate.md) -- installing the CA certificate
- [tls](tls.md) -- TLS-related settings
