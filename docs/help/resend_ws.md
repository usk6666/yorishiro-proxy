# resend_ws

Resend a single WebSocket frame via a freshly dialled upstream connection. Schema fields mirror `envelope.WSMessage` (opcode/fin/payload/close_code/close_reason/compressed) so AI agents address WebSocket frames by structured field instead of round-tripping an opaque `message_sequence` index.

`resend_ws` is the typed N7/N8 successor to the legacy multi-protocol `resend` tool. It restricts itself to WebSocket flows; non-WS `flow_id`s are rejected with an explicit pointer to `resend_http` / `resend_grpc` / `resend_raw`.

## Pipeline placement (RFC-001 §9.3)

Each resend traverses `PluginStepPost -> RecordStep`. `PluginStepPre` and `InterceptStep` are bypassed.

## Upstream connection

A fresh TCP (+ TLS for `wss`) dial -> HTTP/1.1 Upgrade dance via the http1 Layer (no `net/http`) -> DetachStream -> ws Layer in `RoleClient`. The Layer regenerates a fresh per-frame mask key for client->server frames per RFC 6455 §5.3, so `mask` and `masked` fields on the input are informational only on Send.

## Two operating modes

### Mode A: replay a recorded flow (`flow_id` set)

The recorded WebSocket upgrade Stream is loaded; the original send Flow's URL + Headers populate the upgrade dance (Sec-WebSocket-Protocol echo, Cookie, Authorization, etc.); the receive Flow at sequence 1 supplies the negotiated `Sec-WebSocket-Extensions` value used to enable per-message-deflate. `target_addr` may be supplied to redirect the dial target while preserving the recovered `:authority`.

### Mode B: from-scratch (`flow_id` empty)

`target_addr` and `path` are REQUIRED. No extension negotiation happens; `compressed=true` is rejected because no extension was negotiated.

## What decides the dial in Mode A

The dial (TLS or not, and where to) comes from the recorded upgrade request's URL. How far that URL can be trusted depends on how the WebSocket was opened:

- **HTTP/1.1 Upgrade** — the scheme is the proxy's own record of the connection (the HTTP/1 Layer stamps it from its config). `ws` dials cleartext, `wss` dials TLS.
- **WebSocket over HTTP/2** (RFC 8441 extended `CONNECT`) — the scheme is the client's `:scheme`, recorded as sent. A client on a TLS connection can declare `http`, or none. When the recorded flow is HTTP/2 (`h2` / `h2c`), its scheme is not `wss`, no `scheme` was passed, and the proxy observed a TLS version on that stream's connection, the dial is **upgraded to TLS** (default port 443 when the authority has none). Only the transport changes: the upgrade URL, its scheme, the `Host` header and the recorded flow stay as recorded. The ALPN stays `http/1.1`. A `warnings[]` entry containing `dialling with TLS` reports it.

No observation is never taken as proof of cleartext, and a `wss` recording is never downgraded. Pass `scheme: "ws"` to force a cleartext replay, or `scheme: "wss"` to force TLS.

The host and port always come from the recorded authority, which the client wrote on every HTTP version. Without `target_addr`, `warnings[]` says so (`client-declared authority`); pass `target_addr` to choose the dial yourself. `target_addr` does not turn the TLS upgrade off.

Target scope judges an upgraded resend on both schemes: the upgrade URL on its recorded scheme (`http`), and the dial address and `Host` on the transport actually used (`https`). Both must pass, so an allow list scoped only to `schemes: ["https"]` blocks an upgraded resend on its `http` reading. Pass `scheme: "wss"` in that case.

Known false positive: a `tcp_forwards` HTTP/2 listener with `tls: false` and `upstream_tls: true` records `h2c` with a TLS observation from the upstream side. The upgraded dial then goes TLS to the authority the client wrote, which may not speak TLS. The error names the upgrade and `scheme="ws"`, the way out.

## Parameters

### flow_id (string, optional)
Recorded WebSocket stream id. When set, the upgrade dance inherits URL/headers/extensions from the recorded flow.

### target_addr (string, conditional)
Upstream `host:port`. Overrides the dial target while preserving the recovered `:authority`. REQUIRED when `flow_id` is empty. CR/LF in `target_addr` is rejected (CWE-93). With `flow_id`, it replaces the client-declared authority as the dial target but keeps the TLS decision (see "What decides the dial in Mode A").

### scheme (string, conditional)
`"ws"` or `"wss"`. Required when `flow_id` is empty (defaults to `"ws"`). With `flow_id`, an explicit value wins over the recorded scheme and turns off the TLS upgrade from the observed connection (see "What decides the dial in Mode A").

### path (string, conditional)
Upgrade request path. Required when `flow_id` is empty. CR/LF rejected.

### raw_query (string, optional)
Upgrade request raw query string without the leading `?`. CR/LF rejected.

### opcode (string, REQUIRED)
Frame opcode. One of: `"text"`, `"binary"`, `"close"`, `"ping"`, `"pong"`. Validated at the schema boundary.

### fin (boolean, optional)
FIN bit. Defaults to `true`.

### payload (string, optional)
Frame payload interpreted per `body_encoding`. Empty when omitted unless `payload_set=true`.

### body_encoding (string, optional)
`"text"` (default) or `"base64"`. Required when payload is non-textual.

### payload_set (boolean, optional)
Set to `true` to send an empty payload. Otherwise an empty `payload` field is treated as no override.

### masked (boolean, optional)
Informational. The upstream-facing layer auto-masks per RFC 6455 §5.3 regardless of this value.

### mask (string, optional)
Informational 4-byte mask key (hex or base64 per `body_encoding`). Ignored on Send for client->server frames.

### close_code (integer, optional)
RFC 6455 status code for Close frames.

### close_reason (string, optional)
Optional UTF-8 reason for Close frames.

### compressed (boolean, optional)
Per-message-deflate (RFC 7692). Requires the upgrade to negotiate deflate via `flow_id`.

### timeout_ms (integer, optional)
Per-call timeout covering dial+upgrade+send+receive. Default `30000`.

### tls_fingerprint (string, optional)
Informational v1; per-call selection deferred. The global fingerprint is used (the value `configure` without `name` sets), not a listener's own value.

### tag (string, optional)
Tag stored on the new flow's `Tags` map.

## Result fields

- `stream_id` — new Stream record holding the resend send + every received frame
- `opcode` / `fin` — terminating frame metadata (first non-control frame OR Close)
- `payload` / `payload_encoding` — terminating frame payload
- `compressed` — terminating frame compressed flag
- `close_code` / `close_reason` — populated when the upstream sent Close
- `duration_ms` / `tag`
- `warnings` (array of strings, omitted when empty) — how the dial was derived in Mode A: an upgrade to TLS from the observed connection (`dialling with TLS`), and a dial target taken from the client-declared authority (`client-declared authority`). Recorded values in them are quoted.

## Examples

### Replay a recorded text frame with a different payload
```json
// resend_ws
{
  "flow_id": "ws-abc-123",
  "opcode": "text",
  "payload": "{\"action\":\"subscribe\",\"channel\":\"admin\"}"
}
```

### From-scratch ping
```json
// resend_ws
{
  "target_addr": "ws.target.com:443",
  "scheme": "wss",
  "path": "/socket",
  "opcode": "ping",
  "payload": ""
}
```

### Send a binary frame from scratch
```json
// resend_ws
{
  "target_addr": "ws.target.com:443",
  "scheme": "wss",
  "path": "/binary",
  "opcode": "binary",
  "payload": "AAECAwQF",
  "body_encoding": "base64"
}
```

### Send a close frame with reason
```json
// resend_ws
{
  "flow_id": "ws-abc-123",
  "opcode": "close",
  "close_code": 1000,
  "close_reason": "client requested"
}
```
