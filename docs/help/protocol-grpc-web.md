# gRPC-Web

yorishiro-proxy records gRPC-Web calls with the same start / data / end events as [native gRPC](protocol-grpc.md), with `protocol: "grpc-web"`. gRPC-Web is the browser-facing variant of gRPC: instead of relying on HTTP/2 trailers (which most browsers cannot reach from JavaScript), it embeds the trailer block as a final length-prefixed frame inside the HTTP body and rides on either HTTP/1.1 or HTTP/2.

L7 structured view: yes. L4 raw bytes: yes (via HTTP/1.x or HTTP/2). Because the events are the same as native gRPC, gRPC intercept rules (`protocol: "grpc"`) and the `query` decode of message payloads apply to gRPC-Web calls too. For the internal design see [RFC-001 §3.2.3 "gRPC Messages"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#323-grpc-messages).

## Why gRPC-Web differs from native gRPC

Native gRPC over HTTP/2 relies on three things browsers cannot do directly:

1. Forcing HTTP/2 from JavaScript
2. Sending arbitrary HTTP/2 frames (e.g. inspecting trailer HEADERS)
3. Reading the final trailer headers attached to a response

gRPC-Web sidesteps all three: it uses regular HTTP requests (which a browser can issue), it carries the binary length-prefixed-message (LPM) framing in the request and response bodies, and it appends the gRPC trailer block as a final LPM frame inside the response body (with the high bit of the flags byte set).

## How gRPC-Web is detected

A request is treated as gRPC-Web when its `content-type` is one of the types listed under [Wire formats](#wire-formats) (case-insensitive, parameters ignored). The check is made for each request: on HTTP/1.x a keep-alive connection can mix gRPC-Web calls and ordinary HTTP requests, and on HTTP/2 each stream is checked on its own, before the [native gRPC](protocol-grpc.md#how-grpc-is-detected) check. Only the content-type decides; the request method is relayed as sent.

## Wire formats

gRPC-Web supports two wire formats discriminated by Content-Type:

| Wire format | Content-Type | Body encoding |
|-------------|---------------|----------------|
| Binary | `application/grpc-web`, `application/grpc-web+<subtype>` (e.g. `+proto`, `+json`) | LPM frames as binary bytes |
| Base64 (text) | `application/grpc-web-text`, `application/grpc-web-text+<subtype>` | LPM frames base64-encoded |

For the binary format, each data and end event's raw bytes are the frame's 5-byte prefix plus payload as sent. For the text format, the raw bytes are kept base64-encoded, exactly as they appeared on the wire, so fuzzing works on the real bytes; `filter.wire_level: "grpcweb-base64"` lists the base64 body chunks as overlay rows (see [query](query.md)).

## Body buffering

The proxy reads each gRPC-Web request and response body in full before it parses and forwards the messages, on HTTP/1.x and HTTP/2 alike. Messages are therefore recorded per body, not streamed as they arrive.

## Embedded trailer frame

On the response side, gRPC-Web encodes the trailer block as a final LPM frame whose flags byte has the high bit set (MSB=1, "trailer flag"). The proxy:

1. Records the preceding LPM frames as data events
2. Detects the trailer-flagged final frame
3. Decodes its text payload as `name: value\r\n` lines
4. Records an end event with `grpc_status`, `grpc_message`, `grpc_status_details_bin` and the remaining trailers

A response with an empty body is recorded as a start and an end event, the end taking `grpc-status` / `grpc-message` from the HTTP headers (a trailers-only response).

On the request side, gRPC-Web bodies must **not** carry an embedded trailer frame; the trailer is a response-side artifact only. If the proxy observes one in a request body, it marks the call with `grpc_anomaly_unexpected_request_trailer` so the malformed bytes remain visible, and forwards the trailer frame upstream rather than dropping it.

## Anomalies

Recoverable wire-format deviations are recorded as metadata keys without ending the call:

| Key | Meaning |
|-----|---------|
| `grpc_anomaly_malformed_base64` | Content-Type advertises `grpc-web-text` but the body is not valid base64. The bytes are kept verbatim as raw bytes. |
| `grpc_anomaly_malformed_lpm` | LPM framing is malformed: incomplete 5-byte header, invalid flags byte, or declared payload length exceeds remaining bytes. |
| `grpc_anomaly_malformed_trailer` | The embedded trailer frame's text payload could not be parsed as `name: value\r\n` lines. |
| `grpc_anomaly_missing_trailer` | A response had no terminating trailer frame. The end event is a placeholder with no raw bytes of its own. |
| `grpc_anomaly_unexpected_request_trailer` | A request body contained an embedded trailer frame. |
| `grpc_anomaly_duplicate_control_header` | `content-type`, `grpc-encoding`, `grpc-accept-encoding` or `grpc-timeout` appeared more than once. |

Anomalous bodies are still forwarded. A body that cannot be parsed is recorded as a start event holding the whole observed body as raw bytes, and then relayed verbatim to the other side, so the peer sees exactly what was sent instead of waiting for a timeout. A response missing its trailer frame is not given a fabricated `grpc-status: 0` trailer on the client wire.

### Body framing headers

When the proxy re-assembles a body from LPM frames (for example after a transform resized a message), it reconciles the framing headers: a mismatching `Content-Length` is rewritten in place (keeping its casing and position), and `Transfer-Encoding` is dropped in favor of `Content-Length`. This prevents a stale length or a `Transfer-Encoding` + `Content-Length` combination from desynchronizing the next hop.

Oversize messages, decompression past the size limit and unsupported encodings are not anomalies: they end the call with an error instead.

## Blocked calls

When the SafetyFilter Input Filter blocks a gRPC-Web request, or you `drop` a held request start or data item via [intercept](intercept.md#drop), the client receives HTTP `200` whose body is a single gRPC-Web trailer frame with `grpc-status: 7` (`PERMISSION_DENIED`) and `grpc-message: blocked by <reason>`, in the request's content-type (base64 for `-text`). No part of the request reaches the upstream.

## Compression

Only `identity` and `gzip` are supported; other `grpc-encoding` values end the call with an error, in both directions. The decompressed size of a message is capped (see [Limitations](#limitations)).

## Recorded protocol and plugin hooks

Flows are recorded as `protocol: "grpc-web"` (filter on it in `query`), with the same `grpc_*` metadata keys as [native gRPC](protocol-grpc.md#recorded-metadata). The start event of the response also records the HTTP status, and the start event of the request records the HTTP method.

Plugins register hooks under the protocol `grpc-web` (`on_start`, `on_data`, `on_end`), separately from `grpc`; see [plugin-hooks](plugin-hooks.md).

## Querying gRPC-Web flows

```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "grpc-web"}
}
```

`query` shows data payloads decoded as protobuf JSON, the same way as for [native gRPC](protocol-grpc.md#schema-aware-decode-and-encode): schemaless by default, or with real field names once a schema is registered with [grpc_schema](grpc_schema.md).

## Limitations

- **Compression algorithms** — only `identity` and `gzip` are supported; other `grpc-encoding` values end the call with an error
- **Message size** — messages larger than 254 MiB (on the wire or after decompression) end the call with an error
- **Replay** — `resend_grpc` and `fuzz_grpc` take native gRPC flows only. To send a gRPC-Web request, build it with [resend_http](resend_http.md): method, URL, a `content-type: application/grpc-web…` header, and a body made of length-prefixed messages

## Related pages

- [protocol-grpc](protocol-grpc.md) — native gRPC over HTTP/2, recorded with the same events
- [protocol-http](protocol-http.md) — one of the underlying transports
- [protocol-http2](protocol-http2.md) — the other underlying transport
- [resend_http](resend_http.md) — send a hand-built gRPC-Web request
- [grpc_schema](grpc_schema.md) — register `.proto` schemas for decode
- [plugin-hooks](plugin-hooks.md) — full hook documentation
