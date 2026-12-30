# Flows

A **flow** is the fundamental data unit in yorishiro-proxy. It represents a single recorded exchange between a client and a server -- typically one request and one response, but streaming protocols may contain many messages. This page explains the flow data model, lifecycle, and how flows behave across different protocols.

## What is a flow?

A flow captures the complete lifecycle of a proxied exchange:

- **Connection metadata** -- client address, server address, connection ID, TLS details
- **Protocol information** -- the protocol family (`http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake`) and the transport `scheme`
- **Messages** -- the actual request and response data, including headers, bodies, and raw bytes
- **Timing** -- per-phase timing (send, wait/TTFB, receive) and total duration
- **Tags** -- key-value metadata such as error details or SOCKS5 tunnel info

Every flow has a unique ID and belongs to a connection identified by `conn_id`. You can query flows by protocol, method, URL pattern, status code, host, state, connection, listener, and more using the [`query`](query.md) MCP tool.

## Messages per flow

Flows are not classified by communication pattern: a flow holds as many messages as the exchange produced, and `message_count` reports how many. An HTTP exchange has one `send` message (the request, sequence 0) and one `receive` message (the response, sequence 1), plus variant rows when it was modified. WebSocket, gRPC, SSE, and raw TCP flows have one message per frame, gRPC message, event, or chunk, numbered sequentially, each with a direction (`send` or `receive`).

## Flow lifecycle

Every flow transitions through a simple state machine:

```mermaid
statediagram-v2
    [*] --> active: Request recorded
    active --> complete: Response recorded
    active --> error: Upstream failure
```

| State | Meaning |
|-------|---------|
| `active` | The request has been recorded, but the response has not yet arrived. The flow is in progress. |
| `complete` | The full exchange has been recorded. Both request and response (or all stream messages) are available. |
| `error` | The exchange failed or was refused (e.g., connection refused, TLS error, timeout, a block). The request is preserved; `failure_reason` classifies the failure and `tags.error` usually carries the error text. |

### Progressive recording

yorishiro-proxy uses a **progressive recording** pattern rather than waiting for the complete exchange before writing to the store:

1. **Send phase** -- The request message is recorded and the flow is created with `state: "active"` *before* the request is forwarded upstream. This ensures the request is preserved even if the upstream server never responds.

2. **Receive phase** -- When the response arrives and has been relayed to the client, the response message is appended and the flow is updated to `state: "complete"` with timing data.

3. **Error phase** -- If the upstream connection fails, the flow is updated to `state: "error"` with the failure recorded in `failure_reason` and the flow's tags. The original request remains intact.

This design means you can see in-progress requests in real time by filtering for `state: "active"` flows. It also guarantees that no request data is lost due to upstream failures.

## Messages

Each flow contains one or more **messages**. A message represents a single directional data unit:

| Field | Description |
|-------|-------------|
| `direction` | `"send"` (client to server) or `"receive"` (server to client) |
| `sequence` | Order within the flow (0-based) |
| `headers` | HTTP-style headers (may be nil for non-HTTP protocols) |
| `body` | Message body content |
| `raw_bytes` | Original bytes as captured on the wire, preserving header ordering and whitespace |
| `method` | HTTP method (send messages only) |
| `url` | Request URL (send messages only). The path is kept in wire form — percent-encoding is never decoded; bytes that are not valid UTF-8 are `%XX`-escaped in JSON output |
| `status_code` | HTTP status code (receive messages only) |
| `metadata` | Protocol-specific key-value pairs |

### Raw bytes

The `raw_bytes` field preserves the exact bytes as they appeared on the wire. This is critical for security testing scenarios like HTTP request smuggling analysis, where header ordering, whitespace, and line endings matter. The [`resend_raw`](resend_raw.md) tool uses these bytes to replay requests byte-for-byte.

### Variant messages

When a request or response is modified by intercept rules or auto-transform, the flow records both the original and modified versions as **variant messages**. The variant value (`"original"` or `"modified"`) is stored in each message's `metadata` field. See [Variant recording](#variant-recording) above for details on sequencing and how request and response variants interact.

## Scheme

The `scheme` field records the **wire-observed handshake transport** -- whether the underlying connection was plaintext or TLS. It is intentionally orthogonal to the L7 `protocol` family (USK-848 / USK-864): application-level schemes such as `ws` and `wss` are **not** stored or accepted as filter values. For a WebSocket flow, set `protocol = "ws"` and (when relevant) `scheme = "https"`.

| Scheme | Transport | Example protocols |
|--------|-----------|-------------------|
| `https` | TLS | HTTP/1.x, HTTP/2, gRPC, gRPC-Web, WebSocket, SSE over TLS |
| `http` | Plaintext | HTTP/1.x, HTTP/2, gRPC, gRPC-Web, WebSocket, SSE over plaintext |
| `tcp` | Plaintext | Raw TCP and TLS-handshake passthrough records |

For example, a gRPC flow over TLS has `scheme: "https"` and `protocol: "grpc"`. This separation lets you filter by transport independently of the L7 protocol family.

### Filtering by scheme

Use the `scheme` filter to find flows by transport type. This is especially useful when you want all TLS traffic regardless of the L7 protocol:

```json
// query
{
  "resource": "flows",
  "filter": {"scheme": "https"}
}
```

This returns HTTP/1.x, HTTP/2, gRPC, gRPC-Web, WebSocket, and SSE flows over TLS. Passing `scheme: "ws"` or `"wss"` is rejected -- combine `protocol: "ws"` with `scheme: "https"` to target WS-over-TLS only.

You can combine scheme with other filters:

```json
// query
{
  "resource": "flows",
  "filter": {"scheme": "https", "method": "POST"}
}
```

## HTTP version

`http_version` is recorded per Flow row when known (`http/1.0`, `http/1.1`, `h2`, `h2c`). Pass it as a filter to disambiguate HTTP/1.1 from HTTP/2 traffic, or pass an empty string to match pre-USK-788 rows that lack a recorded version:

```json
// query
{
  "resource": "flows",
  "filter": {"http_version": "h2"}
}
```

## Origin

Each Stream is tagged with its `origin` when written. This separates live MITM traffic from synthetic tool-driven flows:

| Origin | Source |
|--------|--------|
| `proxy` | Live capture (the default for everything observed on a listener) |
| `resend` | Flows produced by `resend_http`, `resend_ws`, `resend_grpc`, `resend_raw` |
| `fuzz` | Variants produced by `fuzz_http`, `fuzz_ws`, `fuzz_grpc`, `fuzz_raw` |

Filter on `origin` to scope analyses to only live capture, or to retrieve everything emitted by a fuzz campaign:

```json
// query
{
  "resource": "flows",
  "filter": {"origin": "fuzz"}
}
```

## Variant recording

When intercept rules or auto-transform modify a request or response, yorishiro-proxy records both the original and modified versions as **variant messages**. This enables you to compare what the client sent versus what the proxy actually forwarded.

### How variants work

A modified message is recorded as two rows with the **same** `sequence` and `direction`:

| Variant | Request (send) | Response (receive) |
|---------|----------------|--------------------|
| `"original"` | As received from the client | As received from the upstream server |
| `"modified"` | As actually sent upstream | As actually relayed to the client |

The variant value is stored in the message's `metadata` field as `metadata.variant`, and the modified row's `metadata.base_flow_id` names the original row. When no modification occurs, a single message is recorded without variant metadata. The `query` `flow` resource shows the modified request and response, with the originals under `original_request` / `original_response`.

### When both request and response are modified

If both send and receive are modified, an HTTP flow contains four messages:

1. Send original (sequence 0, `variant: "original"`)
2. Send modified (sequence 0, `variant: "modified"`)
3. Receive original (sequence 1, `variant: "original"`)
4. Receive modified (sequence 1, `variant: "modified"`)

### Message metadata

Each message has a `metadata` field that holds protocol-specific key-value pairs. Beyond variant tracking, metadata includes:

| Key | Protocol | Description |
|-----|----------|-------------|
| `variant` | All | `"original"` or `"modified"` (only present when variants are recorded) |
| `ws_opcode` | WebSocket | Frame opcode as a decimal string: `1` Text, `2` Binary, `8` Close, `9` Ping, `10` Pong (also `ws_fin`, `ws_compressed`, and `ws_close_code` / `ws_close_reason` on Close frames) |
| `grpc_service` | gRPC | gRPC service name |
| `grpc_method` | gRPC | gRPC method name |
| `grpc_status` | gRPC | gRPC status code (end of call) |
| `grpc_encoding` | gRPC | Compression encoding (e.g., `gzip`) |

## Streaming protocols

### WebSocket

After the HTTP upgrade handshake, each WebSocket frame is recorded as a separate message with metadata including the frame opcode (`ws_opcode`). The `protocol_summary` includes `message_count` and `last_frame_type` (`Text`, `Binary`, `Close`, `Ping`, `Pong`).

### gRPC

gRPC flows are built on top of HTTP/2. Each gRPC call is a separate flow whose messages carry `grpc_service` / `grpc_method` metadata. The `protocol_summary` gives `service`, `method`, `grpc_status`, and `grpc_status_name` without inspecting individual messages.

### Raw TCP

Raw TCP flows capture any traffic that does not match a recognized protocol. Each direction's data chunks are recorded as separate messages with `send_bytes` and `receive_bytes` in the `protocol_summary`. TCP forwarding mappings (`tcp_forwards`) let you route specific local ports to upstream addresses for targeted capture.

## Wire-level overlays

A single application-level flow may also have one or more **wire-level overlay** rows persisted alongside it. The overlays capture the exact wire bytes at a lower protocol layer for forensic inspection -- useful when an HTTP/2 DATA frame, an h1 chunk boundary, or a gRPC LPM frame matters for diagnostics and the semantic envelope has already reassembled them.

| `wire_level` value | Records |
|--------------------|---------|
| `semantic` (default for almost every read path) | The canonical application-level envelope (HTTPMessage, GRPCDataMessage, WSMessage, SSEMessage, ...) |
| `h1-chunk` | One row per HTTP/1.x chunked-transfer chunk boundary (USK-895) |
| `h2-frame` | One row per HTTP/2 DATA frame (USK-897 / USK-899), including WS/SSE-over-h2 paths |
| `grpc-lpm-frame` | One row per gRPC length-prefixed-message frame (USK-896) |
| `grpcweb-base64` | One row per gRPC-Web base64-encoded body chunk |

Overlay rows are excluded from default views: `flow.message_count`, `flow.message_preview`, and `messages` listings only include semantic envelopes unless `filter.wire_level` is set to a specific overlay or to `"all"`. JSONL export honours the same filter, so forensic exports preserve the wire when you ask for it. HAR is a semantic format and always ignores wire-level overlays.

## Flow metadata

### Tags

Tags are key-value string pairs attached to a flow. They carry contextual information that does not fit into the fixed schema:

| Tag | Set by | Purpose |
|-----|--------|---------|
| `error` | Error recording | Upstream failure details |
| `closed_by` | Request-head recorder | `proxy` when the proxy itself closed the connection while reading a request head (with `phase`, `request_timeout_ms`, and `target` tags) |
| `terminated_by` | Layer (SSE/WS/H2) | Side that closed the stream (`"client"`, `"upstream"`) -- e.g. SSE-over-H2 mid-stream cancels record `terminated_by=client` (USK-903) |
| `socks5_target` | SOCKS5 handler | Original target address from SOCKS5 request |
| `socks5_auth_method` | SOCKS5 handler | Authentication method used |
| `socks5_auth_user` | SOCKS5 handler | Authenticated username |
| `original_dst` | Transparent listener | Original destination `ip:port` of a redirected connection |

`failure_reason` is a field of the flow, not a tag: a coarse classification of an `error` flow, such as `client_tls_error` (the client rejected the proxy's MITM certificate, e.g. CA not installed or pinned), `upstream_tls_error` (the proxy -> upstream handshake failed), `upstream_dial_failed`, or the request-head rejections `request_head_timeout`, `request_line_too_long`, `request_header_too_large`. See [query](query.md) for the full list.

### Blocked flows

Requests the proxy refused are recorded as streams with state `error` and a `blocked_by` value, filterable with `query`'s `filter.blocked_by`:

| `blocked_by` | Meaning |
|--------------|---------|
| `target_scope` | Outside the target scope (including an intercept release re-check) |
| `intercept_drop` | Dropped by an `intercept` action |
| `intercept_cancelled` | Held by intercept, but the connection or proxy went away before an action (`proxy_stop`, session teardown) |
| `rate_limit` | Rate limit exceeded |
| `safety_filter` | Blocked by the SafetyFilter Input Filter |
| `budget` | Diagnostic budget exhausted |
| `capacity` | Connection refused because `max_connections` was reached (recorded at most ~10/s; full counts in `query` `status` → `connection_rejections`) |
| `plugin` | A plugin hook stopped the message with `action.DROP` (the flow keeps the messages up to the dropped one) |

### Anomalies

Parser-detected anomalies on the HTTP / WS / gRPC / gRPC-Web / SSE layers are persisted on the flow row and surfaced through the `query` tool's `flow` and `messages` resources under `anomalies[]`. Examples: malformed gRPC-Web base64, gRPC LPM framing errors, SSE missing-data conditions, HTTP header smuggling indicators, `proto_schema_mismatch` when a `.proto`-registered decode fails. Anomalies remain inspectable after the fact -- they are stored alongside the wire bytes, not just logged.

### Timing

Each flow records per-phase timing when available:

| Field | Description |
|-------|-------------|
| `send_ms` | Time to send the request (headers + body) to the upstream server |
| `wait_ms` | Server processing time (time to first byte of response) |
| `receive_ms` | Time to receive the response body from the upstream server |
| `duration_ms` | Total flow duration from start to completion |

These timing fields are useful for identifying slow endpoints, comparing response times across fuzz results, and detecting anomalies.

### Connection info

The `conn_info` object on each flow records network-level details:

| Field | Description |
|-------|-------------|
| `client_addr` | Client's remote address (e.g., `192.168.1.100:54321`) |
| `server_addr` | Upstream server's resolved address (e.g., `93.184.216.34:443`); through an upstream proxy, the proxy's address |
| `upstream_proxy` | The upstream proxy the connection went through, if any |
| `tls_version` | Negotiated TLS version (e.g., `TLS 1.3`) |
| `tls_cipher` | Negotiated cipher suite |
| `tls_alpn` | Negotiated ALPN protocol (e.g., `h2`, `http/1.1`) |
| `tls_server_cert_subject` | Subject DN of the upstream server's TLS certificate |
| `tls_client_ja3` | JA3 fingerprint (MD5 hex) of the client's ClientHello (MITM only) |
| `tls_client_ja4` | JA4 fingerprint of the client's ClientHello (MITM only) |

## Querying flows

You interact with flows through the `query` MCP tool:

```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "http", "scheme": "https", "method": "POST"},
  "limit": 20
}
```

For streaming flows, the `flow` resource returns a `message_preview` with the first 10 messages. Use the `messages` resource with `limit` and `offset` to page through all messages:

```json
// query
{
  "resource": "messages",
  "id": "flow-abc-123",
  "filter": {"direction": "send"},
  "limit": 50,
  "offset": 0
}
```

## Related pages

- [manage](manage.md) -- Exporting flows as JSONL, HAR, or cURL
