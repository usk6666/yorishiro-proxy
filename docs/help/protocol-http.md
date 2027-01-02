# HTTP/1.x

yorishiro-proxy parses HTTP/1.x wire bytes into one structured message per request and per response, preserving wire fidelity (header case, order, whitespace, anomalies).

L7 structured view: yes. L4 raw bytes: yes. The proxy uses its own HTTP/1.x parser.

## How detection works

When a new TCP connection arrives on the listener, the proxy peeks at the first bytes. A connection that starts with one of these methods (each followed by a space) is handled as a plain-HTTP forward proxy request:

- `GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `OPTIONS `, `PATCH `, `TRACE `

A connection that starts with the HTTP/2 connection preface (`PRI * HTTP/2.0`) is proxied as [h2c](protocol-http2.md#connecting-to-the-listener-directly): the first stream's `:authority` picks the upstream for the whole connection.

A connection that starts with `CONNECT ` opens a tunnel instead. The first bytes the client sends inside the tunnel decide what happens next: a TLS ClientHello is intercepted as [HTTPS MITM](protocol-https-mitm.md), the HTTP/2 connection preface is proxied as [h2c](protocol-http2.md#h2c-cleartext-http2), an HTTP/1.x request line is proxied as plain HTTP, and anything else is relayed as raw bytes ([raw TCP](protocol-raw-tcp.md)). Inside a tunnel, CR and LF bytes before the request line are skipped, as the HTTP/1.x parser skips them, and so is whitespace before the method. The parts of a request line may be separated by any run of space, tab, VT, FF or a bare CR, as the HTTP/1.x parser reads them (see [Request-line whitespace](#request-line-whitespace)). A request line then starts with one of the methods above and a separator, or with any other method token and a separator when its first line contains ` HTTP/` (any separator instead of that space also counts; so `PROPFIND`, `MKCOL` or a relayed `CONNECT` are HTTP, while an SSH banner or a memcached, Redis or IRC command is not, whichever separator it uses). If the first line is still unfinished 300 ms after the client's first byte, the request target decides: one starting with `/`, `*` or `http` is HTTP. Bytes that are still the start of one of the methods above (`G`, `POS`) are HTTP as well, and so is a first line still undecided after 4000 bytes, which the HTTP/1.x parser's limits then handle. Anything else is relayed as raw bytes. The same rule applies to the decrypted bytes of a TLS tunnel that negotiated no ALPN and to a `tcp_forwards` entry with `protocol: "auto"`. If the client sends nothing for 300 ms, the proxy connects to the target, and the side that speaks first decides: a server that speaks first (SMTP, FTP, SSH banners) makes the tunnel a raw relay ([Server-speaks-first services](protocol-raw-tcp.md#server-speaks-first-services)), and a client that speaks later is handled as above. See [HTTPS MITM](protocol-https-mitm.md#connect-tunnel-flow) for the order of the checks.

## Forward proxy mode

yorishiro-proxy functions as a standard HTTP forward proxy. Each request on the connection names its own upstream: an absolute-form `http://` URL (`GET http://example.com/path HTTP/1.1`) wins; otherwise an origin-form request (`GET /path HTTP/1.1`) is routed by its `Host` header. The default port is 80. Every request on a keep-alive connection is routed this way, so consecutive requests may go to different upstreams. A request whose target cannot be resolved (no `Host` header in origin-form, an unusable port) is answered `400 Bad Request`. A request whose target is the proxy's own listener (its address and port, or `localhost` / a local address when it listens on `0.0.0.0` or `::`) is not dialled: it is answered `502 Bad Gateway` with body `yorishiro-proxy: target is this proxy's own listener` and recorded with `failure_reason: "upstream_is_own_listener"` (see [query](query.md)).

```
Client  ──HTTP Request──>  yorishiro-proxy  ──HTTP Request──>  Upstream Server
        <──HTTP Response──                  <──HTTP Response──
```

Configure your client to use the proxy:

```bash
export http_proxy=http://127.0.0.1:8080
curl http://httpbin.org/get
```

## Request/response recording

Every request and response flowing through the proxy is recorded as a **flow** in the flow store. Each flow message carries:

- **Request** (direction: `send`): method, URL, headers, body, raw wire bytes
- **Response** (direction: `receive`): status code, headers, body, raw wire bytes

The raw wire-format bytes are recorded verbatim, before any parsing, which is useful for detecting [HTTP request smuggling](https://portswigger.net/web-security/request-smuggling) patterns.

### Wire-form request path

The recorded request path is kept exactly as it appeared on the wire: percent-encoding is never decoded, and the query is split off at the first `?`. A request for `/a%2Fb?x=1` is recorded, queried, exported, and resent with the path `/a%2Fb`. JSON surfaces (`query`, JSONL export, HAR) `%XX`-escape only bytes that are not valid UTF-8.

Security checks match more than the recorded form: a SafetyFilter `url` rule matches the wire path or its percent-decoded form, and a target scope `path_prefix` is compared against every reading of the path an upstream may apply (percent-decoding, `\`, `;` parameters, `//`, dot-segments; see the `security` topic), so `/%61dmin` does not slip past a `/admin` deny. The recorded and forwarded path do not change.

### Keep-alive support

The proxy processes multiple requests on the same connection, supporting HTTP/1.1 keep-alive. The next request is read only after the current request's body has ended. When the client sends `Connection: close`, the loop terminates after that request.

## Body streaming

This section applies to HTTP/1.x and [HTTP/2](protocol-http2.md). By default a request or response body is **streamed**: the head is forwarded first and the body is forwarded as it arrives, so long downloads, chunked or NDJSON streams, long-poll responses, large uploads and slow POSTs reach the other side as they are sent. On HTTP/1.x the body's wire bytes (chunk framing and trailers included) are forwarded verbatim. The flow is recorded when the body ends; until then the stream stays `active`.

A body is instead **read whole** before anything is forwarded when something needs it complete:

- an [intercept](intercept.md) rule matches the request or response;
- a `replace_body` transform rule matches it;
- for requests, the Safety input filter has any rule that targets the body (for example the `destructive-sql` preset), so streaming never bypasses the filter;
- a plugin registered an `http` `on_request` (requests) or `on_response` (responses) hook: a body up to `plugin_max_body_size` (default 1 MiB) is read whole and handed to the hook, and a larger one is streamed without calling the hook (see [plugin-hooks](plugin-hooks.md));
- the message is gRPC-Web.

A body that is read whole is limited by `max_body_size` (default 254 MiB); a streamed body is not. A buffered HTTP/1.x request over the limit is answered `413 Content Too Large` with `Connection: close`, is not forwarded, and is recorded as an `error` stream with `failure_reason: "request_body_too_large"`. A buffered response over the limit is not delivered to the client, the client connection is closed, and the flow keeps the leading bytes with `metadata.http_anomaly_body_too_large` and ends in `state: "error"`. Whatever is forwarded, the recorded copy is cut at `max_record_body_size` (`body_truncated: true`). The full matrix — truncated bodies, early upstream answers, `Expect: 100-continue`, spill to disk — is in [query](query.md#body-limits).

For the internal design see [RFC-001 §3.2.1 "HTTP body streaming"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#http-body-streaming-usk-1409-usk-1414-usk-1401).

## Headers sent upstream

Headers are relayed byte-for-byte: name casing, order, duplicates and whitespace are kept as the client sent them. The one exception is the plain-HTTP forward proxy: the upstream receives the request as a client talking to the origin directly would send it — origin-form request-target and no `Proxy-Connection` / `Proxy-Authorization` headers. The recording always keeps the request as received. Set [`forward_as_received`](proxy_start.md#forward_as_received-boolean-optional) to relay the request exactly as received. Inside a CONNECT / SOCKS5 tunnel, in transparent mode and on `tcp_forwards` the request is always relayed as received.

## WebSocket upgrade

When the proxy detects a WebSocket upgrade request (`Connection: Upgrade` + `Upgrade: websocket`), the connection switches to [WebSocket](protocol-websocket.md) after the `101` response and is recorded frame by frame. See the WebSocket page for details.

## Request timeout

`request_timeout_ms` (default `60000`) bounds how long a client may take to send each request **head** — the request line and headers. The same bound applies to the CONNECT request and to the client-side TLS MITM handshake, on the forward proxy, CONNECT, and `tcp_forwards` paths. This protects against Slowloris-style attacks where a client trickles bytes to hold a connection slot. The request body is not covered.

On a keep-alive connection, the proxy waits for the first byte of the next request for the longer of [`client_idle_timeout_ms`](proxy_start.md#client_idle_timeout_ms-integer-optional) (default `120000`) and `request_timeout_ms`, then applies `request_timeout_ms` to the rest of the head. An idle keep-alive connection is closed after that wait. `request_timeout_ms: 0` disables the head deadline; see [proxy_start](proxy_start.md#request_timeout_ms-integer-optional).

## Request size limits

Limits are set at browser parity, so real-world requests with very long URLs (for example ad-tech requests with 20+ KiB paths) pass through:

| Limit | Value | When exceeded |
|-------|-------|---------------|
| Request line | 4 MiB | `414 URI Too Long` + `Connection: close` |
| Header section | 4 MiB | `431 Request Header Fields Too Large` + `Connection: close` |

### Recording of rejected request heads

When the proxy itself refuses or closes a connection while reading a request, it records a stream with state `error` so you can see why the client failed. The stream carries a `failure_reason`:

| `failure_reason` | When |
|------------------|------|
| `request_head_timeout` | `request_timeout_ms` expired after some bytes of the request head arrived |
| `request_line_too_long` | the request line exceeded the limit (`414`) |
| `request_header_too_large` | the header section exceeded the limit (`431`) |
| `forward_target_invalid` | a forward proxy request named no routable target (`400`) |
| `request_body_too_large` | a body that had to be read whole exceeded `max_body_size` (`413`) |
| `connect_request_timeout` | `request_timeout_ms` expired while reading a `CONNECT` request |

The stream also carries a `closed_by=proxy` tag, the received raw bytes as a send flow, and the generated response (when one was sent) as a receive flow. `capture_scope` applies.

## Connection limit

Each listener accepts up to `max_connections` concurrent connections (default `512`, sized for a single proxied browser). Connections refused at the cap are surfaced to the agent: `query` with `resource: "status"` reports `connection_rejections`, and refused targets are recorded as error streams with `blocked_by: capacity` (rate-limited to about 10 per second).

## Request-line whitespace

RFC 9112 §3 lets a server split the request line on any whitespace, and many do. The HTTP/1.x parser reads it the same way, so the method, path and version it records are the ones such a server acts on, and the Safety Input Filter, target scope `path_prefix` rules, intercept, transform and plugins judge those:

- Whitespace before the method is skipped.
- The method, request-target and version are separated by any run of space, tab, VT (`0x0B`), FF (`0x0C`) or a bare CR. Other bytes never split, including non-ASCII spaces such as U+00A0 inside the target.
- Such a line is recorded with the `http_anomaly_request_line_whitespace` anomaly (type `RequestLineWhitespace`), whose detail names what was seen (`leading whitespace`, `HTAB separator`, `repeated separator`, `trailing whitespace`, ...). A line with single spaces records nothing. CR / LF bytes before the line are a separate anomaly, `http_anomaly_leading_empty_lines`.
- An unchanged request is forwarded and recorded byte-for-byte. When a rule, intercept or plugin changes the method or path (or a header change makes the proxy rewrite the head), the request line is rewritten with single spaces; the original whitespace is not kept in that modified variant, while the original variant keeps the wire bytes.

## HTTP request smuggling detection

The parser inspects the raw header bytes for smuggling patterns such as:

- Conflicting `Content-Length` and `Transfer-Encoding` headers
- Duplicate `Content-Length` headers with different values
- Obfuscated `Transfer-Encoding` values

Detected patterns are recorded in the message's `metadata` as `http_anomaly_*` keys (for example `http_anomaly_cl_te`, `http_anomaly_duplicate_cl`, `http_anomaly_invalid_te`). The original wire bytes stay intact in the recorded raw bytes so you can inspect the exact byte sequence.

## Plugin hooks

HTTP/1.x requests and responses fire the `http` `on_request` and `on_response` hooks, in both the `pre_pipeline` and `post_pipeline` phases. See [Hook reference](plugin-hooks.md) for the actions each hook supports.

## CONNECT relayed to another proxy

Where yorishiro-proxy relays HTTP/1.x itself — transparent-mode plain HTTP, plain HTTP inside a CONNECT + TLS MITM tunnel (a client talking to an HTTPS proxy through yorishiro-proxy), and `tcp_forwards` with `protocol: "http"` — a client may send its own `CONNECT` to a further proxy:

- The CONNECT's target is checked against the target scope before the request is forwarded; a denied target is answered `403` with `blocked_by: target_scope` and never reaches the other proxy.
- A `2xx` answer turns the connection into a raw byte tunnel. The tunnel is recorded on the same Stream as the CONNECT: the Stream's protocol changes from `http` to `raw`, the tunnel bytes are recorded as raw flows after the CONNECT and its `2xx`, and the `raw` `on_chunk` plugin hooks fire. TLS inside the tunnel is not decrypted.
- A non-2xx answer (for example `407 Proxy Authentication Required`) keeps the connection HTTP/1.x, so the client can retry with `Proxy-Authorization` on the same connection.

For the internal design see [RFC-001 §4.3.1](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#431-http1x-connect-to-an-upstream-proxy-usk-1504).

## Starting an HTTP listener

```json
// proxy_start
{
  "listen_addr": "127.0.0.1:8080"
}
```

The default listener accepts both HTTP and HTTPS (via CONNECT) traffic on the same port, as well as SOCKS5. Protocol detection is automatic.

## Other ways HTTP/1.x reaches the proxy

- **`tcp_forwards`** with `protocol: "http"` (or `"auto"`) proxies HTTP/1.x from a local port to a fixed upstream, with optional TLS on either side. See [proxy_start](proxy_start.md#tcp_forwards-object-optional).
- **Transparent mode** (`transparent_mode: "redirect"`, Linux) proxies plain HTTP/1.x to the connection's original destination, never to the `Host` header, and intercepts TLS that offers `h2` / `http/1.1` (see [HTTPS MITM](protocol-https-mitm.md#transparent-mode)). Server-first traffic, TLS that offers only non-HTTP ALPN values, and other opaque traffic are relayed with metadata only — no payload bytes are recorded. See [proxy_start](proxy_start.md#transparent-mode-egress-gateway).

## Limitations

- **No HTTP/0.9** -- only HTTP/1.0 and HTTP/1.1 are supported

## Related pages

- [protocol-https-mitm](protocol-https-mitm.md) -- how CONNECT tunnels and TLS interception work
- [protocol-websocket](protocol-websocket.md) -- WebSocket upgrade handling within HTTP connections
- [protocol-http2](protocol-http2.md) -- differences between HTTP/1.x and HTTP/2 handling
- [query](query.md#body-limits) -- body size limits in detail
- [security](security.md) -- restricting which hosts the proxy can access
- [intercept](intercept.md) -- pausing and modifying requests in flight
