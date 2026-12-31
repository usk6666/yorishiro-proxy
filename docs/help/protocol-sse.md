# SSE (Server-Sent Events)

yorishiro-proxy detects Server-Sent Events (SSE) responses and records them one event at a time: a response whose body is `text/event-stream`, over HTTP/1.x or HTTP/2, is recorded as the response head followed by one message per event.

L7 structured view: yes. L4 raw bytes: yes. Each event is forwarded and recorded as soon as it is complete. For the internal design see [RFC-001 §3.2.5 "SSEMessage"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#325-ssemessage).

## How detection works

SSE detection happens at the HTTP response level. A **2xx** response with `Content-Type: text/event-stream` is handled as SSE. The check is case-insensitive and ignores parameters like `charset`, so `text/event-stream; charset=utf-8` is also detected.

SSE is not a separate transport — it rides on top of [HTTP/1.x](protocol-http.md) or [HTTP/2](protocol-http2.md) (including HTTPS via MITM). The request is proxied as an ordinary HTTP request, and the response switches to event-level streaming.

```
Client ──HTTP Request──> yorishiro-proxy ──HTTP Request──> Upstream Server
       <──SSE Events───                 <──SSE Events───
```

## Event parsing

The proxy parses SSE events according to the [HTML Living Standard](https://html.spec.whatwg.org/multipage/server-sent-events.html). Each event is delimited by a blank line and can contain the following fields:

| Field | Description |
|-------|-------------|
| `event:` | Event type name (default is "message" if omitted) |
| `data:` | Event payload (multiple `data:` lines are joined with newlines) |
| `id:` | Last event ID for reconnection |
| `retry:` | Reconnection interval hint (milliseconds) |

Lines starting with `:` are treated as comments and silently consumed. Unknown fields are ignored per the specification.

### Size limits

- **Single event**: up to `sse.max_event_size` (default 1 MiB of raw bytes, see [config-file](config-file.md#protocol-limits)). A larger event ends the stream: the client receives a final `event: error` whose data is `{"reason":"event-too-large","cap":N,"observed":M}`, that event is recorded marked `sse_anomaly_proxy_event_too_large`, and the flow ends with `state: error`.
- **Events per stream**: up to `sse.max_events_per_stream` (default 100,000) events are recorded per stream; later events are still forwarded to the client but no longer recorded.

## Event-level recording

The response status line and headers are recorded first, as the flow's HTTP response message. Each event is then recorded as its own `receive` message, with the event data as its body and its exact wire bytes (including the trailing blank line) as raw bytes.

### Flow structure

An SSE flow is recorded with:

- **Protocol**: `sse`
- **State**: `active` while the stream is open, `complete` when it ends, `error` when it fails (for example an oversize event or an upstream failure)

### Event message metadata

Each event message includes the following metadata fields:

| Key | Value |
|-----|-------|
| `sse_event` | Event type from the `event:` field (omitted if empty) |
| `sse_id` | Event ID from the `id:` field (omitted if empty) |
| `sse_retry_ms` | Retry value from the `retry:` field, in milliseconds (omitted if absent) |

Anomalies the proxy observed are recorded as extra keys:

| Key | Meaning |
|-----|---------|
| `sse_anomaly_truncated` | Reading from the upstream failed in the middle of an event; the partial event is recorded |
| `sse_anomaly_duplicate_id` | The event carried more than one `id:` line (the last one wins) |
| `sse_anomaly_ignored_id` | An `id:` value was ignored because it contained a NUL character |
| `sse_anomaly_invalid_retry` | A `retry:` value was ignored because it was not made of ASCII digits only |
| `sse_anomaly_proxy_event_too_large` | The proxy-sent `event: error` that replaced an oversize event (see [Size limits](#size-limits)) |

## Intercept support

SSE supports intercept at two levels:

### Response-level intercept

The response head is an ordinary HTTP response, so HTTP intercept rules with `direction` `response` or `both` can hold it before any events are streamed. `release` lets the stream proceed; `drop` answers the client `403 Forbidden` instead.

### Event-level intercept

Individual SSE events can be held with intercept rules that have `protocol: "sse"` and `direction` `receive` or `both`. The conditions go in an `sse` object (see [configure](configure.md#intercept_rules-object-optional)):

| Field | Matches |
|-------|---------|
| `event_pattern` | Regex for the event name |
| `id_pattern` | Regex for the event ID |
| `data_pattern` | Regex for the event data (multi-line data joined with `\n`) |
| `retry_min_ms` / `retry_max_ms` | Inclusive bounds on the event's `retry` value |
| `anomalies` | Anomaly types, any of which matches |

A held event supports all three actions (see [intercept](intercept.md)):

- **Release**: the event is forwarded unchanged
- **Drop**: the event is discarded (not forwarded to the client)
- **Modify**: `modify_and_forward` with `params.sse` (`event`, `id`, `data`, `retry_ms`) changes the event before it is forwarded

### Variant tracking

When an event is modified by intercept or a plugin, both the original and modified versions are recorded at the same sequence number, marked with metadata `variant: original` and `variant: modified`. `query` shows the modified one.

Unmodified events are recorded as a single message without variant metadata.

## Plugin hooks

SSE streams fire the `sse` hook `on_event` for each event. See the [Plugin hook reference](plugin-hooks.md) for its phases and allowed actions.

## Safety filter

SafetyFilter input rules do not act on SSE events, which travel from the server to the client. Output Filter rules mask matching data only in what MCP tools return — `query` results and the intercept queue view included — so the reviewing agent sees masked data. Forwarded and recorded events are never changed. See [security](security.md).

## Auto-transform

`auto_transform` rules do not apply to SSE events.

## Query examples

### Find SSE flows

Recorded flows have `protocol: "sse"`:

```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "sse"}
}
```

### Get SSE flow details

```json
// query
{
  "resource": "flow",
  "id": "flow-abc-123"
}
```

The response includes `message_count` with the total number of recorded messages, and `message_preview` with the first 10 messages.

### Page through SSE events

```json
// query
{
  "resource": "messages",
  "id": "flow-abc-123",
  "limit": 50,
  "offset": 0
}
```

### Filter receive-only messages

```json
// query
{
  "resource": "messages",
  "id": "flow-abc-123",
  "filter": {"direction": "receive"},
  "limit": 50
}
```

## TCP-forward dispatch

SSE is also a valid `protocol` value on a `tcp_forwards` entry. Setting `protocol: "sse"` on a forward declares that the upstream returns a streaming `text/event-stream` response, mirroring `"websocket"` as the declared expectation that the request initiates an RFC 6455 Upgrade. The forwarded connection's events are then recorded the same way as above. See [proxy_start TCP forwards](proxy_start.md#tcp_forwards-object-optional).

## Intercept hold-timeout

The built-in hold-timeout default for `sse` is **60 s**, giving a realistic review window before the upstream's idle timer fires. Configure overrides via [`configure.intercept_queue.protocol_overrides`](configure.md#intercept_queue-object-optional).

## Limitations

- **Server-to-client only** -- SSE carries events from the server to the client; there is nothing for the client to send on the event stream
- **No auto-transform** -- `auto_transform` rules do not apply to SSE events
- **No input SafetyFilter** -- SafetyFilter input rules do not inspect SSE events

## Related pages

- [protocol-http](protocol-http.md) -- the HTTP/1.x transport that SSE rides on
- [protocol-http2](protocol-http2.md) -- SSE over HTTP/2
- [protocol-https-mitm](protocol-https-mitm.md) -- SSE over HTTPS connections
- [intercept](intercept.md) -- intercept rules and the review queue
- [security](security.md) -- output filter rules for PII masking
- [plugin-hooks](plugin-hooks.md) -- detailed hook documentation
