# SOCKS5

yorishiro-proxy includes a built-in SOCKS5 proxy (RFC 1928) that enables routing arbitrary TCP traffic through the proxy. This is particularly useful with tools like `proxychains` that can redirect any program's network traffic through a SOCKS5 proxy.

SOCKS5 is a transport, not a recorded protocol. The proxy accepts SOCKS5 on the same listener as HTTP and `CONNECT` (it is not accepted on a `transparent_mode` listener). Once the SOCKS5 CONNECT completes, the tunneled bytes get the same handling as inside an HTTP `CONNECT` tunnel: HTTP/1.x, TLS MITM followed by ALPN routing, or a raw relay.

## SOCKS5 handshake

The proxy implements the SOCKS5 protocol as defined in RFC 1928 and RFC 1929:

### Detection

SOCKS5 connections are identified by the first byte: `0x05` (the SOCKS version number). The proxy uses a quick single-byte peek for fast detection, avoiding the latency of waiting for more bytes.

### Method negotiation

```
Client                              Proxy
  |                                   |
  |── Version(0x05) + Methods ──────>|
  |                                   |  Select method
  |<── Version(0x05) + Method ───────|
  |                                   |
```

The proxy supports two authentication methods:

| Method | Code | Description |
|--------|------|-------------|
| NO AUTH | `0x00` | No authentication required |
| USERNAME/PASSWORD | `0x02` | RFC 1929 username/password authentication |

When password authentication is configured for the listener, `USERNAME/PASSWORD` is required; otherwise only `NO AUTH` is accepted. If the client does not offer the required method, the proxy responds with `0xFF` (no acceptable methods) and closes the connection. The whole handshake must complete within 30 seconds.

### Authentication (RFC 1929)

When `USERNAME/PASSWORD` is selected:

```
Client                              Proxy
  |                                   |
  |── AuthVer(0x01) + User + Pass ──>|
  |                                   |  Validate credentials
  |<── AuthVer(0x01) + Status ───────|
  |                                   |
```

Status `0x00` indicates success; `0x01` indicates failure (connection closed).

### CONNECT command

After authentication (or method negotiation if no auth), the client sends a CONNECT request:

```
Client                              Proxy
  |                                   |
  |── VER + CMD(0x01) + ATYP + DST ─>|
  |                                   |  Check target scope and rate limits
  |<── VER + REP + BND ──────────────|
  |                                   |
```

The proxy replies after the target scope and rate-limit checks and before it contacts the target, so a success reply carries `BND` = `0.0.0.0:0`. If the target then cannot be reached, the tunnel is closed and the attempt is recorded as an `error` Stream: `failure_reason: "upstream_dial_failed"` for plaintext in the tunnel, `upstream_tls_error` when the client spoke TLS (see [query](query.md#flow)).

The proxy supports three address types:

| Type | Code | Format |
|------|------|--------|
| IPv4 | `0x01` | 4 bytes |
| Domain | `0x03` | 1 byte length + domain string |
| IPv6 | `0x04` | 16 bytes |

Only the `CONNECT` command (`0x01`) is supported. `BIND` and `UDP ASSOCIATE` return a "command not supported" error reply.

## Post-handshake protocol detection

After the handshake, the tunnel is handled exactly like an HTTP `CONNECT` tunnel to the same target:

- A target on the TLS passthrough list is relayed encrypted, with handshake metadata only.
- An HTTP/1.x request is proxied as [HTTP/1.x](protocol-http.md), and the HTTP/2 connection preface as h2c.
- A TLS ClientHello goes through TLS MITM, and ALPN routing picks HTTP/1.x, HTTP/2 or raw bytes.
- Any other bytes are relayed as [raw TCP](protocol-raw-tcp.md).

A service where the server speaks first (SMTP, FTP, POP3, IMAP, SSH banners) also works with no configuration and is recorded as raw. After STARTTLS, the rest of the connection stays encrypted in the record.

For the step-by-step tunnel flow and its timeouts see [protocol-https-mitm](protocol-https-mitm.md#connect-tunnel-flow).

## Username/password authentication

Configure SOCKS5 authentication via the `configure` tool:

```json
// configure
{
  "socks5_auth": {
    "method": "password",
    "username": "user",
    "password": "pass"
  }
}
```

Per-listener authentication is also supported -- you can configure different credentials for different SOCKS5 listeners.

## Recorded flows

Each flow is recorded under the protocol carried inside the tunnel (`http`, `ws`, `grpc`, `raw`, ...) — SOCKS5 itself is never a flow's protocol. The flow carries no SOCKS5-specific field or tag; `listener_name` tells you which listener accepted it.

## Using with proxychains

### Step 1: Start the SOCKS5 listener

```json
// proxy_start
{
  "listen_addr": "127.0.0.1:1080"
}
```

### Step 2: Configure proxychains

Edit `/etc/proxychains.conf` (or `~/.proxychains/proxychains.conf`):

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

With authentication:

```ini
[ProxyList]
socks5 127.0.0.1 1080 user pass
```

### Step 3: Route traffic

```bash
proxychains curl https://httpbin.org/get
proxychains nmap -sT -p 80,443 target.example.com
```

All TCP traffic from the proxied command flows through yorishiro-proxy. HTTPS traffic is intercepted (MITM) and recorded. Plaintext HTTP is also recorded.

### Step 4: Query SOCKS5-tunneled flows

Filter by the protocol carried inside the tunnel (e.g. `http` for HTTPS through SOCKS5) and by the tunnel's target host:

```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "http", "host": "httpbin.org"}
}
```

To see only what one SOCKS5 listener accepted, filter by `listener_name` (see [proxychains](proxychains.md)).

## Plugin hooks

The `(socks5, on_connect)` lifecycle hook fires after a successful SOCKS5 CONNECT and **before** the tunnel is relayed or its protocol is handled. A `DROP` action returned from this hook closes the tunnel before any tunneled byte is handled. See the [Hook reference](plugin-hooks.md#socks5on_connect) for its keys.

## Target scope and rate limiting

The proxy enforces target scope and rate limit rules before it contacts the target. If a target is blocked by scope rules, the proxy responds with SOCKS5 reply code `0x02` (connection not allowed by ruleset). Rate-limited targets also receive the same error reply.

Because the check runs before any tunneled byte is observed, a SOCKS5 target has no scheme: target scope rules that carry `schemes` do not match it. Scope SOCKS5 targets by `hostname` and `ports`. Admitted tunnels are re-checked when the scope changes (a `SIGHUP` policy reload or a `security` call) and closed if they would no longer be admitted.

## Limitations

- **CONNECT only** -- `BIND` (0x02) and `UDP ASSOCIATE` (0x03) commands are not supported
- **No GSSAPI** -- only NO AUTH and USERNAME/PASSWORD authentication methods are supported

To send SOCKS5-tunneled traffic on through another HTTP or SOCKS5 proxy, set `upstream_proxy`; see [upstream-proxy](upstream-proxy.md).

## Related pages

- [protocol-https-mitm](protocol-https-mitm.md) -- TLS interception through SOCKS5 tunnels
- [protocol-http](protocol-http.md) -- plaintext HTTP through SOCKS5
- [protocol-raw-tcp](protocol-raw-tcp.md) -- fallback relay for unrecognized protocols
- [proxychains](proxychains.md) -- detailed proxychains setup guide
- [plugin-hooks](plugin-hooks.md#socks5on_connect) -- `(socks5, on_connect)` hook details
