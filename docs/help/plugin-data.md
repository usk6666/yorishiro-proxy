# Data map reference

This page documents the `msg` argument shape passed to each hook function. The shape depends on the protocol and event — for example, `http.on_request` receives an `HTTPMessage` view, `ws.on_message` receives a `WSMessage` view.

## Naming convention

Field names are mechanically converted from the underlying Go struct's PascalCase identifier to `snake_case`:

| Go field        | Dict key         |
|-----------------|------------------|
| `Method`        | `method`         |
| `RawQuery`      | `raw_query`      |
| `StatusReason`  | `status_reason`  |
| `EndStream`     | `end_stream`     |
| `ContentType`   | `content_type`   |
| `AcceptEncoding`| `accept_encoding`|

Acronym runs collapse to a single lowercase block (`URL` → `url`, `JA3` → `ja3`); a run followed by a lowercase letter breaks correctly (`HTTPCode` → `http_code`).

## Shared shape conventions

### `headers` / `trailers` / `metadata`

Header-typed fields are exposed as a `headers` value: an order-preserved, case-preserved sequence of `(name, value)` 2-tuples. Iteration and indexing yield 2-tuples; mutation goes through `.append(name, value)`, `.replace_at(i, name, value)`, `.delete_first(name)`, and the read-only `.get_first(name)`. See [Writing plugins → Headers and trailers](plugin-writing.md#headers-and-trailers).

A header field cannot be replaced wholesale: assigning a list of tuples raises `expected headers, got list`. Edit the entries in place.

### `raw`

Every pipeline `msg` exposes a writable `"raw"` key bound to the wire-observed bytes of the envelope. Reads return `bytes`. Assigning `bytes` (at most 16 MiB) injects the new value verbatim onto the wire — see [Writing plugins → `msg["raw"]`](plugin-writing.md#msgraw-byte-injection). Per RFC §9.3 D4, when both `raw` and structured fields are mutated, raw wins. On HTTP/2 HTTP messages and on gRPC / gRPC-Web start messages a raw write cannot be shipped verbatim and is ignored with a log warning; edit the structured fields there.

### `anomalies`

Read-only field on `HTTPMessage`, `WSMessage`, `GRPCStartMessage`, and `SSEMessage`. A frozen list of frozen 2-key dicts (`{"type": str, "detail": str}`) describing parser-detected wire anomalies (CL/TE conflict, malformed framing, etc.). Assigning to it raises an error when the hook runs (counted as `hook_error`); iterate it for read-only inspection.

### Body fields

`body` (HTTP) and `payload` (WS, gRPC data) are `bytes`. An HTTP message whose body is larger than `plugin_max_body_size` (default 1 MiB; see [config-file](config-file.md)), or whose body is streamed rather than buffered, is not handed to the hook at all: the hook is skipped for that message, the message continues unchanged, and the skip is counted as `body_too_large` in `plugin_introspect`. The body is never presented in truncated form, and such a message cannot be changed by a plugin, through `msg["raw"]` either. A plugin with an `http` `on_request` / `on_response` hook makes the proxy buffer bodies up to that size so the hook can see them.

## HTTPMessage (`http.on_request`, `http.on_response`, `ws.on_upgrade`)

| Key             | Type    | Direction  | Description                                                       |
|-----------------|---------|------------|-------------------------------------------------------------------|
| `method`        | string  | request    | HTTP method (`GET`, `POST`, ...).                                 |
| `scheme`        | string  | request    | `"http"` or `"https"`.                                            |
| `authority`     | string  | request    | `Host` header or `:authority` pseudo-header.                       |
| `path`          | string  | request    | URL path.                                                         |
| `raw_query`     | string  | request    | Raw query string without leading `?`.                              |
| `status`        | int     | response   | HTTP status code.                                                 |
| `status_reason` | string  | response   | HTTP/1.x reason phrase (empty for HTTP/2).                        |
| `headers`       | headers | both       | Order- and case-preserved header list.                            |
| `trailers`      | headers | both       | Order- and case-preserved trailer list.                           |
| `body`          | bytes   | both       | Body bytes (`plugin_max_body_size` cap; oversize skips the hook). |
| `anomalies`     | list    | both, RO   | Parser-detected anomalies.                                        |
| `raw`           | bytes   | both       | Wire-observed bytes; writable.                                    |

Request fields (`method`, `scheme`, `authority`, `path`, `raw_query`) are valid when the envelope is a request; response fields (`status`, `status_reason`) are valid when it is a response. Reading a request field on a response envelope yields a zero value (empty string / `0`). `ws.on_upgrade` fires for both the upgrade request and the `101` response; `http.on_request` / `http.on_response` do not fire for that exchange.

## WSMessage (`ws.on_message`)

| Key            | Type   | Description                                                       |
|----------------|--------|-------------------------------------------------------------------|
| `opcode`       | int    | RFC 6455 opcode: `0x0`=continuation, `0x1`=text, `0x2`=binary, `0x8`=close, `0x9`=ping, `0xA`=pong. |
| `fin`          | bool   | Final-fragment bit.                                               |
| `masked`       | bool   | True for client-to-server frames.                                 |
| `mask`         | bytes  | 4-byte masking key (zero bytes when `masked` is false). An assigned value must be exactly 4 bytes. |
| `payload`      | bytes  | Unmasked payload.                                                 |
| `close_code`   | int    | RFC 6455 close status (uint16). Zero for non-Close frames.        |
| `close_reason` | string | Optional UTF-8 close reason.                                      |
| `compressed`   | bool   | RSV1 bit (per-message-deflate, RFC 7692).                         |
| `anomalies`    | list   | Read-only parser anomalies.                                       |
| `raw`          | bytes  | Wire-observed bytes; writable.                                    |

`ws.on_close` delivers a frozen lifecycle dict with the keys `opcode`, `fin`, `masked`, `payload`, `close_code`, `close_reason`, and `compressed` (see [Lifecycle dicts](#lifecycle-dicts)).

## GRPCStartMessage (`grpc.on_start`, `grpc-web.on_start`)

| Key               | Type    | Description                                                    |
|-------------------|---------|----------------------------------------------------------------|
| `service`         | string  | gRPC service name (derived from `:path`).                      |
| `method`          | string  | gRPC method name.                                              |
| `metadata`        | headers | gRPC metadata list. Pseudo-headers are not included here.      |
| `timeout`         | int     | Parsed `grpc-timeout` in nanoseconds. Zero when unset.         |
| `content_type`    | string  | `application/grpc[+proto|+json|...]`.                          |
| `encoding`        | string  | Parsed `grpc-encoding` (`identity`, `gzip`, ...).              |
| `accept_encoding` | list[str] | Parsed `grpc-accept-encoding` list. The list is frozen; assign a new list to change it. |
| `anomalies`       | list    | Read-only parser anomalies.                                    |
| `raw`             | bytes   | Wire-observed bytes. A raw write is ignored here (see [`raw`](#raw)). |

## GRPCDataMessage (`grpc.on_data`, `grpc-web.on_data`)

| Key           | Type   | Description                                                              |
|---------------|--------|--------------------------------------------------------------------------|
| `service`     | string | Read-only; denormalized from the start message.                          |
| `method`      | string | Read-only; denormalized from the start message.                          |
| `compressed`  | bool   | First byte of the 5-byte length-prefixed-message (LPM) prefix.            |
| `wire_length` | int    | uint32 length field of the LPM prefix (compressed-payload length).        |
| `payload`     | bytes  | Decompressed payload bytes regardless of `compressed`.                    |
| `end_stream`  | bool   | Mirrors the wire-level `END_STREAM` flag of the underlying H2 DATA frame. |
| `raw`         | bytes  | Wire-observed bytes (5-byte LPM prefix + payload as on the wire); writable. |

To inject malformed compressed bytes or alternate framing, write `msg["raw"]` directly — `payload` is always presented decompressed.

## gRPC end dict (`grpc.on_end`, `grpc-web.on_end`)

`on_end` is a lifecycle event, so the end status arrives as a frozen dict:

| Key              | Type    | Description                                                  |
|------------------|---------|--------------------------------------------------------------|
| `status`         | int     | uint32 grpc-status code (`0`=OK, `1`=CANCELLED, ...).        |
| `message`        | string  | Percent-decoded `grpc-message` value.                        |
| `status_details` | bytes   | Raw protobuf bytes of `grpc-status-details-bin`, if present. |
| `trailers`       | list    | Remaining trailer metadata after status/message/details are stripped, as a list of `(name, value)` 2-tuples. |

There is no `raw` or `anomalies` key, and the end cannot be changed from a plugin.

## SSEMessage (`sse.on_event`)

| Key         | Type   | Description                                                     |
|-------------|--------|-----------------------------------------------------------------|
| `event`     | string | Parsed event name (`event:` field).                             |
| `data`      | string | Joined `data:` lines, separated by newline.                     |
| `id`        | string | `id:` field (last-event-id).                                    |
| `retry`     | int    | `retry:` field as nanoseconds. Zero when unset.                 |
| `anomalies` | list   | Read-only parser anomalies.                                     |
| `raw`       | bytes  | Wire-observed bytes; writable.                                  |

## RawMessage (`raw.on_chunk`)

| Key     | Type  | Description                                                     |
|---------|-------|-----------------------------------------------------------------|
| `bytes` | bytes | The bytes received in one Read call (or sent in one Write call). |
| `raw`   | bytes | Same as `bytes` for `raw.on_chunk`; writable. (Mutating `bytes` and `raw` follow the same "raw wins" rule.) |

A chunk written through `bytes` or `raw` is capped at 1 MiB; a larger one is refused (`chunk_too_large`) and the original chunk is forwarded.

## Lifecycle dicts

Lifecycle events (phase `none`) deliver a frozen dict instead of a `MessageDict`. There is no `raw` key, and assigning to a key raises an error (counted as `hook_error`) — there is no envelope to commit a change to. See [Hook reference → Lifecycle events in detail](plugin-hooks.md#lifecycle-events-in-detail) for the per-event keys.

## Envelope-level identifiers

Envelope-level fields — `StreamID`, `FlowID`, `Sequence`, `Direction`, `Protocol` — are not exposed as `msg` keys. Group events that belong to the same wire stream — an HTTP request and its response, or the frames of one WebSocket or gRPC stream — by stashing values into `ctx.stream_state` (per `(ConnID, StreamID)`). `ctx.transaction_state` is narrower for HTTP: one message only. See [Writing plugins → The `ctx` argument](plugin-writing.md#the-ctx-argument).

## Related pages

- [plugin-hooks](plugin-hooks.md) — Which event delivers which message shape.
- [plugin-writing](plugin-writing.md) — Mutation API and sandbox modules.
- [plugin-examples](plugin-examples.md) — Ready-to-use plugin samples.
