# HTTP/2

yorishiro-proxy supports HTTP/2 over TLS (h2) and in cleartext (h2c, see [where h2c is supported](#h2c-cleartext-http2)). Each HTTP/2 stream on a connection is proxied and recorded separately.

L7 structured view: yes. L4 raw bytes: yes. The proxy uses its own HTTP/2 frame engine.

## Custom frame engine

The proxy uses its own HTTP/2 frame engine instead of `golang.org/x/net/http2`. This gives the proxy full frame-level control over connection management, header compression, and raw byte recording. The custom implementation consists of:

- **Frame reader/writer** -- reads and writes individual HTTP/2 frames with size enforcement per `SETTINGS_MAX_FRAME_SIZE`
- **HPACK codec** -- custom header compression and decompression per RFC 7541
- **Upstream connections** -- pooled upstream HTTP/2 connections that use the same frame engine (see [Upstream connection](#upstream-connection))

Every frame read from the wire has its raw bytes recorded verbatim, enabling both structured L7 views and raw L4 byte inspection.

## Frame types

The frame engine implements all ten HTTP/2 frame types defined in RFC 9113 Section 6:

| Type | Code | Description |
|------|------|-------------|
| DATA | 0x00 | Carries request/response body data |
| HEADERS | 0x01 | Opens a stream and carries HPACK-compressed headers |
| PRIORITY | 0x02 | Specifies stream priority (dependency and weight) |
| RST_STREAM | 0x03 | Terminates a stream with an error code |
| SETTINGS | 0x04 | Communicates connection-level parameters |
| PUSH_PROMISE | 0x05 | Reserves a server-initiated stream. The proxy advertises `SETTINGS_ENABLE_PUSH = 0` on the client role and no longer ferries push promises end-to-end (server push has been retired) |
| PING | 0x06 | Measures round-trip time and keeps connections alive |
| GOAWAY | 0x07 | Initiates graceful connection shutdown |
| WINDOW_UPDATE | 0x08 | Manages flow control window sizes |
| CONTINUATION | 0x09 | Continues a header block that did not fit in a single HEADERS frame |

Each frame has a 9-byte header (24-bit length, 8-bit type, 8-bit flags, 31-bit stream ID) followed by the payload. The proxy parses typed fields for each frame type -- for example, SETTINGS frames are decoded into key-value pairs, GOAWAY frames expose the last stream ID and error code, and HEADERS frames have their padding and priority fields stripped before HPACK decoding.

## HPACK codec

The proxy includes a custom HPACK implementation (RFC 7541) for header compression and decompression. The codec supports:

- **Static table** -- the 61 pre-defined header fields from RFC 7541 Appendix A
- **Dynamic table** -- per-connection table that grows/shrinks based on `SETTINGS_HEADER_TABLE_SIZE`
- **Huffman coding** -- optional Huffman encoding of string literals for further compression
- **Integer encoding** -- variable-length integer encoding per RFC 7541 Section 5.1

The decoder enforces safety limits to prevent resource exhaustion:

- Maximum header list size: 1 MiB (total decoded header fields per block)
- Maximum string length: 1 MiB (per header name or value)

These limits are above what Chromium (256 KiB) and Firefox (384 KiB) send, so requests with very long `:path` values (20+ KiB ad-tech URLs, for example) are proxied and recorded instead of tearing the connection down.

Both client-to-proxy and proxy-to-upstream connections maintain independent HPACK state, allowing the proxy to fully decode, inspect, and re-encode headers at each hop.

### SETTINGS emitted by the proxy

The proxy is conservative about what it advertises so that it does not silently disagree with operator intent:

- **`SETTINGS_ENABLE_PUSH`** -- omitted toward the client (RFC 9113 §7.2.2 makes the field meaningless from a server) and set to `0` toward the upstream. End-to-end server push is no longer recorded.
- **`SETTINGS_ENABLE_CONNECT_PROTOCOL`** -- when an upstream advertises this in its SETTINGS, the proxy mirrors the value to clients so RFC 8441 extended `CONNECT` (the WebSocket-over-HTTP/2 bootstrap) keeps working end-to-end.
- **`SETTINGS_MAX_HEADER_LIST_SIZE`** -- omitted when the value equals the default (the wire saves a `(k,v)` pair and stays bit-for-bit equivalent to a peer that never sent it).
- **`SETTINGS_MAX_CONCURRENT_STREAMS`** -- defaults to **500**. Override per listener via [`proxy_start.max_concurrent_streams`](proxy_start.md) or globally via the [config file](config-file.md). Range `1..65535`.

The proxy sends its own SETTINGS before it starts reading the peer's frames.

### Upstream fingerprint

On the upstream (client-role) side, the connection preface follows the [`tls_fingerprint`](tls.md#http2-fingerprint) of the listener the connection came in on (its own value, else the global value; resend and fuzz use the global value). With the default `none`, the proxy sends the default SETTINGS and WINDOW_UPDATE, and each request's pseudo-headers in the order the client sent them (`:method :scheme :authority :path` when there is no client order, e.g. an HTTP/1.x client or resend). With `firefox`, the proxy sends Firefox's SETTINGS values and order, its connection-level WINDOW_UPDATE increment, and the `:method :path :authority :scheme` pseudo-header order. With `chrome` or `edge`, it sends Chromium's SETTINGS values and order, its connection-level WINDOW_UPDATE increment, and the `:method :authority :scheme :path` order. Other profiles (`safari`, `random`) use the proxy's historical default SETTINGS and window and `:method :scheme :authority :path`. The client-facing (server-role) side is unaffected, and recorded raw bytes are never modified.

### Connection-specific headers stripped on send

HTTP/2 forbids the HTTP/1.x connection-specific headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `te` with any value other than `trailers`; RFC 9113 §8.2.2). The proxy strips them from every HEADERS frame it sends, toward the upstream and toward the client alike, because a peer rejects a frame that carries them; the recorded message keeps the header and is marked with an anomaly so the attempt stays visible. A received HEADERS frame that carries one is recorded as received, with an anomaly — the proxy does not strip on receive.

## Raw frame recording

Every HTTP/2 frame's raw bytes are preserved as they appear on the wire. This follows the L7-first, L4-capable architecture principle — you get structured headers, methods, and bodies by default, but you can always access the exact bytes.

You can view raw bytes through:

- The **query** tool with `resource: "flow"` — the `raw_bytes` field contains the wire-observed bytes
- The **query** tool with `filter.wire_level: "h2-frame"` — frame-level overlay rows next to the request/response messages
- The **WebUI Raw tab** — displays the hex dump of the wire-observed frames

When a request is modified by an intercept rule, the proxy records two send messages: the original wire-observed bytes (variant `"original"`) and the modified version (variant `"modified"`). The original raw bytes are never altered.

## Body streaming

HTTP/2 request and response bodies are streamed or read whole by the same rules as HTTP/1.x — see [Body streaming](protocol-http.md#body-streaming). A streamed body is forwarded as it arrives, each DATA frame as one DATA frame, trailers after it; when the upstream resets a streamed response mid-body, the client receives the DATA already received and then a reset with the upstream's error code. HTTP/2 differences for a body that is read whole:

- A buffered request over `max_body_size` is answered `413`, the request stream is then reset with `NO_ERROR`, nothing is sent upstream, and the stream is recorded with `failure_reason: "request_body_too_large"`.
- A buffered response over `max_body_size` is not delivered: the client's stream is reset.
- A buffered body is held in memory up to `body_spill_threshold`, then in a temp file under `body_spill_dir`; its recorded raw DATA bytes are capped by `max_record_body_size`.

See [query](query.md#body-limits) for the full matrix.

## Flow control decoupled from Pipeline latency

Connection-level flow-control credit is returned to the peer as DATA arrives. Stream-level credit is returned as the stream's data is consumed, in batches of half the stream's initial window. A stream held by the Pipeline (for example waiting on intercept review) therefore stalls only itself: sibling streams on the same connection keep flowing.

On the send side, DATA that is blocked by the peer's flow-control window is parked per stream instead of blocking the connection's writer, so one stalled stream does not hold up frames for other streams.

## Trailer support

HTTP/2 trailers are fully supported. Trailers are sent as a HEADERS frame with the `END_STREAM` flag set, arriving after all DATA frames for a stream. The proxy records them in the message's own `trailers` field, separate from its `headers`.

This is particularly important for gRPC, which relies on trailers to carry `grpc-status` and `grpc-message`. See the [gRPC page](protocol-grpc.md) for details on trailer handling in gRPC flows.

## h2c (cleartext HTTP/2)

Cleartext HTTP/2 with prior knowledge (the client starts with the connection preface `PRI * HTTP/2.0\r\n`) is proxied and recorded in these places:

- **Directly on the listener** — a client that opens a connection to the proxy's listener (not a transparent one) with the HTTP/2 preface is proxied as h2c, and the upstream leg is h2c too. See [Connecting to the listener directly](#connecting-to-the-listener-directly).
- **On a transparent listener** — a redirected connection that opens with the HTTP/2 preface (`route: h2c`) is proxied as h2c to its original destination. See [below](#on-a-transparent-listener).
- **Inside a CONNECT or SOCKS5 tunnel** — when the first bytes the client sends in the tunnel are the HTTP/2 preface, the tunnel is proxied as h2c (see [HTTPS MITM](protocol-https-mitm.md#connect-tunnel-flow)).
- **`tcp_forwards` with `protocol: "http2"`** — a local port that speaks h2c (or h2 with `tls: true`) to a fixed upstream. See [proxy_start](proxy_start.md#tcp_forwards-object-optional).


### Connecting to the listener directly

An h2c client has no proxy setting of its own, so point its connection at the listener and keep the real host in the URL. With curl and a listener on `127.0.0.1:8080`:

```bash
curl --http2-prior-knowledge --connect-to example.com:80:127.0.0.1:8080 http://example.com/
```

How the upstream is chosen:

- The first stream on the connection decides: its `:authority` (or, without one, its first `host` header), with port 80 when none is given. The proxy dials that host as h2c prior knowledge.
- The second and later streams on the same connection go to that same upstream, whatever their own `:authority`; their `:authority` is relayed unchanged. To reach another host, open a new connection.
- A first stream with no usable target (no `:authority` and no `host`, userinfo in the authority, an invalid port, or a classic `CONNECT`) is reset with `PROTOCOL_ERROR` and the connection is closed. Nothing is recorded.
- A stream whose `:scheme` is not `http` is reset with `REFUSED_STREAM` before any of its bytes go upstream (the connection to the target is still opened), since the upstream leg is always cleartext. The stream is recorded with failure reason `h2c_scheme_not_relayable`.

The connection passes the same entry checks as a [plain-HTTP forward proxy](protocol-http.md#forward-proxy-mode) request: the target scope and the rate limits (global and per-host), checked once per connection rather than per stream, and a later policy change that no longer admits the target closes the connection. A refused connection gets `:status 403` (scope) or `429` (rate limit) on its first stream, then GOAWAY, and is recorded as an error Stream with `tags.via: "h2c-forward"`; the target is never contacted. When the upstream cannot be reached, the first stream gets `:status 502` with body `yorishiro-proxy: upstream dial failed` and the failure is recorded; a target that is the proxy's own listener is not dialled and gets `:status 502` with body `yorishiro-proxy: target is this proxy's own listener`, recorded with `failure_reason: "upstream_is_own_listener"`. Every stream is still checked against the scope, as on any HTTP/2 connection: the pinned target with that stream's path, so path-scoped allow and deny rules apply per stream, and its own `:authority` and `host`. See [security](security.md) for the refusal details.

### On a transparent listener

On a [transparent listener](proxy_start.md#transparent-mode-egress-gateway), h2c is relayed L7 to the original destination and every stream is recorded as an HTTP/2 Stream (`protocol: "http"`, scheme `http`, `tags.original_dst`), with the full Pipeline (scope, safety, plugins, intercept, transform), so resend and fuzz work on it too.

- Every stream of the connection goes to the original destination over one upstream h2c connection, whatever its `:authority`, which is relayed unchanged. A redial after the upstream's GOAWAY goes to the original destination too.
- `:authority` (and any `host` header) is judged as a name, the way `Host` is on the transparent HTTP/1 route: on an original destination an IP allow admits, a denied name blocks its stream; otherwise the first stream's names must match an allow rule and resolve to the original destination (see [Target scope on a transparent listener](proxy_start.md#target-scope-on-a-transparent-listener)). Every later stream is checked the same way.
- A first stream refused by the scope or the rate limit gets `:status 403` or `429`, then GOAWAY, and the target is never contacted; the refusal is recorded with `tags.via: "transparent"` and `tags.route: "h2c"`. A refused later stream gets `403`, and the others continue.
- A stream whose `:scheme` is not `http` is reset with `REFUSED_STREAM` and recorded as `h2c_scheme_not_relayable`, as on the listener.
- When the original destination cannot be reached, the client connection is reset without a response and recorded as `transparent_dial_failed`, as on every transparent route.

## h2 (HTTP/2 over TLS)

HTTP/2 over TLS is handled through HTTPS MITM. The proxy terminates TLS on both the client and upstream sides, forwards the client's ALPN offer to the upstream, and advertises back to the client only the protocol the upstream selected; the connection is proxied as HTTP/2 when that protocol is `h2`. See [HTTPS MITM](protocol-https-mitm.md#alpn-negotiation) for the details. In transparent mode, TLS that offers `h2` is intercepted the same way under the client's SNI.

## Extended CONNECT (WebSocket over HTTP/2)

RFC 8441 extended `CONNECT` is supported in both directions. When a peer advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`, the proxy mirrors the setting to its counterparty so clients can negotiate `CONNECT` with `:protocol = "websocket"` end-to-end. Once the upgrade succeeds, the stream carries [WebSocket](protocol-websocket.md) frames in its DATA frames, and they are recorded, intercepted and passed to plugin hooks as WebSocket messages.

## GOAWAY handling

Upstream HTTP/2 connections are not bound to a single TCP connection. When the current upstream connection goes stale (the peer sends `GOAWAY` or shuts down), the next stream opens on a freshly dialed connection, transparently to the client:

- **Pre-warm** -- a `GOAWAY` on the current upstream connection (including the first one) wakes a worker that dials a replacement in the background, so the next stream does not wait for a dial.
- **Refused retry** -- a stream the upstream refuses before any HEADERS were sent is retried once on a new connection.
- **Held streams** -- when the upstream emits `GOAWAY` while a stream is held in intercept review, the held request is replayed on a fresh connection so that the operator's release/modify decision is honoured rather than failing the flow.
- **REFUSED_STREAM to the client** -- if the upstream still refuses the stream, the client's stream is reset with `REFUSED_STREAM`, which tells the client it is safe to retry.
- **TCP forwards** -- `http2` / `grpc` `tcp_forwards` entries redial the same way and keep the first connection's fingerprint.

On the client-facing side, a received `GOAWAY` only affects streams the proxy itself initiated, a stream whose first HEADERS arrives after the proxy sent `GOAWAY` is refused, and closed streams are retired so long-lived connections do not run out of stream slots.

`query` with `resource: "status"` reports upstream redial counters for troubleshooting: `h2_upstream` (`goaway_observed_prewarm`, `goaway_observed_reactive`, `refused`, `redial_prewarm`, `redial_reactive`, `redial_refused_stream`) and `h1_upstream` for the HTTP/1.x equivalent.

## Stream-level flow recording

Unlike HTTP/1.x where each connection processes requests sequentially, HTTP/2 multiplexes multiple streams over a single connection. Each stream is recorded as a separate flow:

- Plain HTTP/2 traffic is recorded as one request message and one response message per stream
- gRPC streams are recorded by the [gRPC](protocol-grpc.md) handling instead

## Request processing pipeline

Each HTTP/2 request and response runs through the same Pipeline as HTTP/1.x:

1. **HostScope / HTTPScope** -- target scope checks (Send direction)
2. **Budget** -- diagnostic budget accounting
3. **Safety** -- Input Filter on the request
4. **PluginPre** -- `("http", "on_request" / "on_response")` hooks at `pre_pipeline`
5. **Intercept** -- holds the request or response for review if a rule matches
6. **Transform** -- auto-transform rules
7. **PluginPost** -- the same hooks at `post_pipeline`
8. **Record** -- stores the request/response, including the original and modified variants

The message is then re-encoded and sent to the upstream (requests) or client (responses).

## Differences from HTTP/1.x

| Aspect | HTTP/1.x | HTTP/2 |
|--------|----------|--------|
| Multiplexing | Sequential (one request at a time per connection) | Concurrent streams on a single connection |
| Flow recording | One flow per request | One flow per stream |
| Protocol detection | HTTP method prefix (`GET `, `POST `, etc.) | ALPN `h2` after TLS; the connection preface (`PRI * HTTP/2.0`) inside a CONNECT / SOCKS5 tunnel or on a `tcp_forwards` `http2` port |
| Header format | Text-based | Binary (HPACK compressed) |
| Parser | Custom HTTP/1.x parser | Custom frame engine |
| Raw view | Request / response wire bytes | Request / response wire bytes, plus `h2-frame` overlay rows |

## gRPC detection

A stream whose request carries `Content-Type: application/grpc` (or `application/grpc+proto`, `application/grpc+json`, etc.) is handled as [gRPC](protocol-grpc.md): it is still carried over HTTP/2, but it is recorded as gRPC start, data and end messages.

## Upstream connection

Upstream HTTP/2 connections are pooled per destination and TLS settings: streams share an upstream connection only when they go to the same host and port with the same SNI, ALPN, certificate verification, client certificate, CA bundle, TLS fingerprint profile and upstream proxy. Upstream connections support:

- Standard TLS and TLS fingerprint profiles (see [TLS fingerprinting](tls.md#tls-fingerprinting))
- Client certificates (see [mTLS client certificates](tls.md#mtls-client-certificates))
- Dial timeouts (default 30 seconds)

A pooled upstream connection outlives the client connection that opened it and is reused by later client connections; a failed one is evicted.

## Limitations

- **No h2c upgrade from HTTP/1.1** -- the proxy only supports h2c via the connection preface (`PRI`), not the HTTP/1.1 Upgrade mechanism
- **Body size limits** -- a body that has to be read whole is limited by `max_body_size` (default 254 MiB); see [Body streaming](#body-streaming)
- **No CONNECT-UDP** -- only TCP-based HTTP/2 is supported

## Related pages

- [protocol-http](protocol-http.md) -- plaintext HTTP handling and [body streaming](protocol-http.md#body-streaming)
- [protocol-https-mitm](protocol-https-mitm.md) -- TLS interception and ALPN negotiation
- [protocol-grpc](protocol-grpc.md) -- gRPC protocol handling over HTTP/2
- [protocol-grpc-web](protocol-grpc-web.md) -- gRPC-Web rides on HTTP/1.x or HTTP/2
- [intercept](intercept.md) -- pausing and modifying HTTP/2 streams
