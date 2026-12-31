# Raw TCP

Raw TCP is how yorishiro-proxy relays and records a byte stream it does not parse at L7. Each read from a connection is relayed as is and recorded as one chunk, so database protocols, mail protocols and anything else without an L7 parser can still be observed byte for byte.

L7 structured view: not applicable. L4 raw bytes: yes. The relay is smuggling-safe: chunks are neither accumulated nor reframed, so chunk boundaries are those the OS TCP stack delivered. For the internal design see [RFC-001 §3.4.2 "TCP Forward L7 Dispatch"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#342-tcp-forward-l7-dispatch).

## Where raw TCP comes from

The proxy listener itself never treats unrecognised bytes as raw TCP. A connection is relayed as raw TCP in these cases:

- **`tcp_forwards`** — an entry with `protocol: "raw"` (or the plain string form), or `protocol: "auto"` when the client's first bytes are not an HTTP/1.x request line. See [TCP forwards](#tcp-forwards).
- **Inside a CONNECT or SOCKS5 tunnel** — when the tunneled bytes are neither an HTTP/1.x request line, the HTTP/2 preface nor TLS, or when the server speaks first. See [Server-speaks-first services](#server-speaks-first-services). What counts as a request line is in [How detection works](protocol-http.md#how-detection-works).
- **After TLS MITM** — when the upstream selected an ALPN protocol other than `h2` / `http/1.1`, or the target is in `raw_passthrough_hosts`, or, inside a CONNECT or SOCKS5 tunnel, the client offered no ALPN and the server speaks first or the client's first bytes are not an HTTP/1.x request. The decrypted bytes are relayed and recorded as raw chunks. See [protocol-https-mitm](protocol-https-mitm.md#alpn-negotiation).
- **A CONNECT relayed to another proxy** — after a `2xx` answer, the connection becomes a raw tunnel recorded on the CONNECT's Stream. See [CONNECT relayed to another proxy](protocol-http.md#connect-relayed-to-another-proxy).
- **A transparent listener** — a TLS connection without an ALPN extension is decrypted, and its bytes are relayed as raw unless they are an HTTP/1.x request. See [proxy_start](proxy_start.md#transparent-mode-egress-gateway).

## TCP forwards

A `tcp_forwards` entry binds one extra local port that relays every connection to a fixed target. Each entry is its own listener; the proxy does not accept forwarded traffic on any other port.

```json
// proxy_start
{
  "listen_addr": "127.0.0.1:8080",
  "tcp_forwards": {
    "3306": "db.example.com:3306",
    "6379": {"target": "redis.example.com:6379", "protocol": "raw"}
  }
}
```

The full entry reference (`target`, `protocol`, `tls`, `upstream_tls`, `upstream_insecure_skip_verify`) is in [proxy_start](proxy_start.md#tcp_forwards-object-optional). The points that decide whether a forward is relayed as raw TCP:

- A **string value** (`"3306": "db.example.com:3306"`) is a raw forward, the same as `protocol: "raw"`.
- An **object without `protocol`** uses `"auto"`.
- `protocol: "raw"` relays the bytes with no L7 parsing at all.

`tcp_forwards` is set by `proxy_start` only; `configure` cannot change it. To change the forwards, call `proxy_stop` and then `proxy_start` with the full new set. A `proxy_start` without `tcp_forwards` starts only the forwards in the `-config` file, if any.

### Auto detection

With `protocol: "auto"` the proxy waits up to 5 seconds for the client's first bytes and routes by them:

- An HTTP/1.x request line, by the same rule as inside a CONNECT tunnel ([How detection works](protocol-http.md#how-detection-works)) — the connection is handled as [HTTP/1.x](protocol-http.md).
- The HTTP/2 connection preface — the connection is closed. Set `protocol: "http2"` for an h2c forward.
- A TLS ClientHello on an entry without `tls: true` — relayed as raw bytes, still encrypted, and a warning is logged. Set `tls: true` to decrypt it.
- Anything else, or no bytes within 5 seconds — relayed as raw bytes.

For a service where the server speaks first (SMTP, FTP, MySQL, IMAP, POP3 banners), set `protocol: "raw"`.

### TLS on a forward

`tls` and `upstream_tls` are independent: `tls: true` terminates the client's TLS on the forward port, and `upstream_tls: true` encrypts the leg to `target`. Neither is inferred from the other or from the target's port; see the `tls` × `upstream_tls` table in [proxy_start](proxy_start.md#tcp_forwards-object-optional).

With `tls: true`, the certificate presented to the client is issued for the SNI in the client's ClientHello, or for the target host when the client sends no SNI. With `tls: true` and `protocol: "raw"`, the decrypted bytes are relayed and recorded as raw chunks — useful for observing a TLS-wrapped protocol the proxy does not parse, or for HTTP request smuggling diagnosis where no HTTP parsing must happen.

```json
// proxy_start
{
  "tcp_forwards": {
    "8443": {
      "target": "secure.example.com:443",
      "protocol": "raw",
      "tls": true,
      "upstream_tls": true
    }
  }
}
```

### Target scope

Every forward target is checked against the target scope when `proxy_start` runs and again on every accepted connection, before the target is contacted; a denied connection receives nothing. Raw chunks also pass the per-message host check, and a live connection is closed when a scope change denies its target. See [security](security.md#tcp_forwards-gate).

## Server-speaks-first services

Inside a CONNECT or SOCKS5 tunnel, a service where the server speaks first (SMTP, FTP, POP3, IMAP, SSH banners) works with no configuration and is recorded as raw. When the client sends nothing for 300 ms, the proxy connects to the target; if the server then speaks first, the tunnel is relayed as raw bytes. After STARTTLS, the rest of the connection stays encrypted in the record.

On a `tcp_forwards` entry, set `protocol: "raw"` for such a service (see [Auto detection](#auto-detection)).

## Data recording

Each read from either side becomes one recorded message (up to 32 KB):

- **Protocol**: `raw` (filter with `query` `filter.protocol: "raw"`).
- **Direction**: `send` (client to upstream) or `receive` (upstream to client).
- **Bytes**: the chunk exactly as read from the wire.
- **Sequence**: counted separately for each direction, from 0. Order the two directions by `timestamp`. A tunnel after a relayed CONNECT continues the CONNECT's Stream, so its chunks start at sequence 2.

Read the chunks with `query` `messages`:

```json
// query
{"resource": "messages", "id": "<flow-id>", "limit": 50}
```

The Stream is recorded when the first chunk arrives in either direction. Its state is `active` while the connection is open and becomes `complete` when it closes, or `error` when the relay ends with an error. A plain upstream that cannot be dialed is recorded as an `error` Stream with `failure_reason: "upstream_dial_failed"`; a TLS upstream that fails is `upstream_tls_error`. See [query](query.md#flow).

## Plugin hooks

Raw chunks run through the standard Pipeline. A plugin observes each chunk with the `(raw, on_chunk)` hook, phase `pre_pipeline` or `post_pipeline`. See the [Hook reference](plugin-hooks.md) for the full surface.

Plugin errors are logged but do not interrupt the relay (fail-open behavior).

## Limitations

- **No protocol awareness** -- raw chunks are opaque bytes with no protocol-specific parsing. Use `protocol: "auto"` or an explicit protocol on a forward to get an L7 view.
- **No decryption without TLS termination** -- on a forward without `tls: true`, encrypted traffic is relayed and recorded still encrypted.
- **No Input safety filter, intercept or transform** -- these rules act on L7 messages, so they do not apply to raw chunks. Output Filter masking still applies when an MCP tool returns recorded data (see [security](security.md#safetyfilter-output-filter)).

## Related pages

- [protocol-socks5](protocol-socks5.md) -- SOCKS5 tunnels that may be relayed as raw TCP
- [protocol-https-mitm](protocol-https-mitm.md) -- CONNECT tunnels and ALPN routing
- [resend_raw](resend_raw.md) -- resending recorded raw bytes
- [plugin-hooks](plugin-hooks.md) -- detailed hook documentation
- [proxy_start](proxy_start.md) -- configuring TCP forwards
