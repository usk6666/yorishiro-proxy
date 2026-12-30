# gRPC

yorishiro-proxy records gRPC calls carried over HTTP/2. Each call is recorded as a sequence of events on each side:

- a **start** event — the initial HEADERS of that side (request headers, or response headers)
- one **data** event per gRPC message — reassembled from the length-prefixed framing, however the messages are split across HTTP/2 DATA frames
- an **end** event — the trailers that carry `grpc-status`

L7 structured view: yes. L4 raw bytes: yes (via HTTP/2). For the internal design see [RFC-001 §3.2.3 "gRPC Messages"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#323-grpc-messages).

## How gRPC is detected

Each HTTP/2 stream is classified by the `content-type` of its request headers. The check is case-insensitive and ignores parameters:

- `application/grpc` or `application/grpc+<subtype>` (for example `application/grpc+proto`, `application/grpc+json`) — recorded as gRPC
- `application/grpc-web…` — recorded as [gRPC-Web](protocol-grpc-web.md)
- anything else — recorded as plain [HTTP/2](protocol-http2.md)

The decision is made per stream, so one HTTP/2 connection can carry gRPC calls and ordinary HTTP/2 requests side by side.

## Service and method extraction

gRPC encodes the service and method in the URL path following the pattern:

```
/package.ServiceName/MethodName
```

The proxy parses this path and records the service and method as `grpc_service` / `grpc_method` on the start event. For example, a request to `/helloworld.Greeter/SayHello` is recorded with:

- `grpc_service`: `helloworld.Greeter`
- `grpc_method`: `SayHello`

Path parsing is tolerant: a malformed `:path` (missing, empty, no leading slash, no separator, single segment) is recorded with an empty service and method. The malformed path stays visible in the recorded raw bytes — the wire bytes are never altered.

When forwarding, the parsed service and method are authoritative whenever the observed `:path` was parseable (so an intercept or plugin change of service/method takes effect). When it was not parseable, the observed `:path` is forwarded as-is instead of being normalized. A query component on `:path` is kept and forwarded. The upstream `:authority` and `:scheme` are taken from the observed request.

## Blocked calls

When the SafetyFilter Input Filter blocks a native gRPC call, or you `drop` a held request item via intercept, the client receives a Trailers-Only response with `grpc-status: 7` (`PERMISSION_DENIED`) and `grpc-message: blocked by <reason>` (for example `blocked by safety_filter` or `blocked by intercept_drop`), plus `server: yorishiro-proxy` and `x-yorishiro-matched-rules` trailers. If response HEADERS were already relayed, the status arrives as trailers. Any upstream stream that was already opened is closed. The client fails fast instead of waiting for its deadline.

The SafetyFilter `url` and `query` targets cover the gRPC `:path` and its query, so destructive-pattern presets also apply to the RPC target.

## Message framing

gRPC messages use a Length-Prefixed Message (LPM) format with a 5-byte header:

```
+------------------+------------------+-------------------+
| Compressed (1B)  | Length (4B, BE)  |  Payload (N bytes) |
+------------------+------------------+-------------------+
```

- **Compressed flag** (1 byte): `0` = uncompressed, `1` = compressed (per `grpc-encoding` header)
- **Length** (4 bytes): big-endian uint32 indicating the payload size
- **Payload** (N bytes): the serialized Protocol Buffers (or JSON) message

A single message may span many HTTP/2 DATA frames, and one DATA frame may carry many messages. Each complete message is recorded as one data event.

Each data event's raw bytes are the exact wire bytes (the 5-byte prefix plus the payload, compressed if it was compressed on the wire). The body shown is the decompressed payload. The per-message frames are also available as overlay rows with `filter.wire_level: "grpc-lpm-frame"` (see [query](query.md)).

### Message size limit

A single message may be up to `grpc.max_message_size` (default 254 MiB, see [config-file](config-file.md#protocol-limits)). The limit applies to the length on the wire and to the size after decompression. A larger message resets the stream and the flow ends with `state: error`; the bytes received so far are kept as a `grpc-lpm-frame` row marked `grpc_anomaly_lpm_too_large`. If the stream ends in the middle of a message, the partial message is marked `grpc_anomaly_lpm_truncated`.

The number of data events recorded per stream is capped by `grpc.max_messages_per_stream` (see [config-file](config-file.md#protocol-limits)); later messages are still forwarded.

## Progressive recording

Unlike HTTP/1.x flows that are recorded only after the full request/response cycle, gRPC flows are recorded event by event: the start event when the headers arrive, each data event as soon as its message is complete, and the end event when the trailers arrive. Active calls are visible in the flow list before they complete.

All four call patterns — unary, server streaming, client streaming and bidirectional streaming — are recorded the same way. To see which pattern a call used, count its send and receive data events (`message_count` on `resource: "flow"`, or page through `resource: "messages"`).

### Sequence numbering

Each direction is numbered separately: the send events of a call are numbered from 0, and the receive events are numbered from 0. Use `direction` plus `sequence` to order the events of one side.

## Trailer handling

gRPC carries the call status in HTTP/2 trailers. The trailer HEADERS frame is recorded as the end event.

### Standard trailers

In a normal gRPC response, trailers arrive as a HEADERS frame with `END_STREAM` after all DATA frames. The end event records:

- `grpc-status` → `grpc_status`
- `grpc-message` → `grpc_message`
- `grpc-status-details-bin` → `grpc_status_details_bin` (base64)
- all remaining trailers → the message's trailers (order and casing preserved)

### Trailers-only responses

A trailers-only response occurs when the server ends the response in its first HEADERS frame (`END_STREAM`, no DATA frames). This happens for immediate errors like `UNIMPLEMENTED` or `PERMISSION_DENIED`.

Such a response is recorded as a receive start event followed by a receive end event read from the same headers. The end event has no raw bytes of its own (the bytes belong to the start event), so you can tell it apart from trailers observed on the wire. If `grpc-status` is missing from those headers (for example a load balancer's bare `503`), the end event has no `grpc_status` and is marked `grpc_anomaly_missing_status`; if `grpc-status` is not a number, it is marked `grpc_anomaly_invalid_status`.

## Flow recording structure

A gRPC flow is recorded with:

- **Protocol**: `grpc`
- **State**: `active` while the call is open, then `complete`, or `error` with a `failure_reason` when the stream fails
- **protocol_summary** (on `resource: "flow"`): `service`, `method`, `grpc_status` and `grpc_status_name`

### Recorded metadata

| Key | Event | Value |
|-----|-------|-------|
| `grpc_event` | all | `start`, `data` or `end` |
| `grpc_service`, `grpc_method` | start, data | Parsed from `:path` |
| `grpc_content_type` | start | `content-type`, when present |
| `grpc_encoding` | start | `grpc-encoding`, when present |
| `grpc_accept_encoding` | start | `grpc-accept-encoding`, when present |
| `grpc_timeout` | start | `grpc-timeout` as sent on the wire, when present |
| `grpc_compressed`, `grpc_wire_length`, `grpc_end_stream` | data | The compressed flag, the length on the wire, and whether the DATA frame ended the stream |
| `grpc_status`, `grpc_message`, `grpc_status_details_bin` | end | From the trailers (see above) |

The start event's metadata list excludes pseudo-headers (any name beginning with `:`), `content-type`, `grpc-encoding`, `grpc-accept-encoding` and `grpc-timeout`, because those are recorded under the keys above. The end event's trailers exclude `grpc-status`, `grpc-message` and `grpc-status-details-bin` for the same reason. Order and casing of the remaining entries are preserved.

Anomalies the proxy observed are recorded as `grpc_anomaly_*` keys: `grpc_anomaly_lpm_too_large`, `grpc_anomaly_lpm_truncated`, `grpc_anomaly_missing_status`, `grpc_anomaly_invalid_status`, and `grpc_anomaly_duplicate_control_header` (`content-type`, `grpc-encoding`, `grpc-accept-encoding` or `grpc-timeout` appeared more than once; every entry is forwarded, and the anomaly lists the values).

### gRPC status codes

| Code | Name |
|------|------|
| 0 | OK |
| 1 | CANCELLED |
| 2 | UNKNOWN |
| 3 | INVALID_ARGUMENT |
| 4 | DEADLINE_EXCEEDED |
| 5 | NOT_FOUND |
| 6 | ALREADY_EXISTS |
| 7 | PERMISSION_DENIED |
| 8 | RESOURCE_EXHAUSTED |
| 9 | FAILED_PRECONDITION |
| 10 | ABORTED |
| 11 | OUT_OF_RANGE |
| 12 | UNIMPLEMENTED |
| 13 | INTERNAL |
| 14 | UNAVAILABLE |
| 15 | DATA_LOSS |
| 16 | UNAUTHENTICATED |

## Plugin hooks

gRPC calls fire the `grpc` hooks `on_start`, `on_data` and `on_end`. See the [Plugin hook reference](plugin-hooks.md) for their phases and allowed actions, and [plugin-writing](plugin-writing.md#the-ctx-argument) for the state a plugin can keep across the events of one call.

## Querying gRPC flows

Recorded flows have `protocol: "grpc"`:

```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "grpc"}
}
```

## Compression

Only `identity` and `gzip` are supported. A compressed message using any other `grpc-encoding` resets the stream and the flow ends with `state: error`.

## Schema-aware decode and encode

Without a registered schema, `query` shows gRPC payloads with **schemaless decode**: a JSON view keyed by field number, order and inferred wire type (for example `"0001:0000:Varint"`; `body_decoded_encoding="proto-schemaless-json"`). When you register a `.proto` schema for a `(service, method)` pair via the [`grpc_schema`](grpc_schema.md) MCP tool, two paths gain real protobuf awareness:

- **Decode (`query`)** -- matching data events are decoded with real field names, and `body_decoded_encoding="proto-json"` is set on the response. If a payload does not parse against the schema, the schemaless view is used instead and a `proto_schema_mismatch` anomaly is reported.
- **Encode (`resend_grpc`)** -- `body_encoding="proto-json"` parses the payload JSON against the registered input message, encodes it to protobuf wire bytes, and adds the length prefix.

The same decode applies to [gRPC-Web](protocol-grpc-web.md) data events. The schemaless view is lossless for unknown fields and extensions; the schema-aware view is more readable but drops fields not in the descriptor. See [grpc_schema -- Lossy round-trip](grpc_schema.md#lossy-round-trip) for the round-trip semantics.

Schemas can be registered three ways:

| How | When to use |
|-----|-------------|
| `register` with `source: "descriptor_set"` (default, recommended) | Compile `.proto` to a `FileDescriptorSet` with `protoc --include_imports --descriptor_set_out=…` and upload base64. No `protoc` on the proxy host. |
| `register` with `source: "file"` | The proxy invokes a host `protoc` against absolute `.proto` paths (resolved under CWD or `import_paths`). |
| `action: "discover"` | Reflection-based discovery against an upstream that exports `grpc.reflection.v1.ServerReflection`. |

The reflection chatter from `discover` is **not** recorded as a Flow (control-plane traffic); the registered entry's `source_label` is `reflection://<target_addr>` for traceability.

## Limitations

- **HTTP/2 only** -- native gRPC is recognised on HTTP/2 streams only. For browser-style gRPC over HTTP/1.x or HTTP/2 see [gRPC-Web](protocol-grpc-web.md)
- **Compression algorithms** -- only `identity` and `gzip` are supported; other `grpc-encoding` values end the call with an error
- **Message size** -- messages over `grpc.max_message_size` (default 254 MiB) on the wire or after decompression end the call with an error

## Related pages

- [protocol-http2](protocol-http2.md) -- the transport layer for gRPC
- [protocol-grpc-web](protocol-grpc-web.md) -- browser-style gRPC, recorded with the same start / data / end events
- [protocol-https-mitm](protocol-https-mitm.md) -- TLS interception for gRPC over TLS
- [resend_grpc](resend_grpc.md) -- replay or build a gRPC call
- [fuzz_grpc](fuzz_grpc.md) -- mutate and replay gRPC calls
- [grpc_schema](grpc_schema.md) -- register `.proto` schemas for protojson decode/encode
- [plugin-hooks](plugin-hooks.md) -- full hook documentation
