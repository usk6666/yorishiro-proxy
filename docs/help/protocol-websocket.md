# WebSocket

yorishiro-proxy intercepts and records WebSocket connections at the frame level. Each WebSocket frame is recorded as one message, with the exact wire bytes (header, extended length, mask key, masked payload) as its raw bytes.

L7 structured view: yes. L4 raw bytes: yes (per frame). Per-message-deflate (RFC 7692) is supported. For the internal design see [RFC-001 §3.2.2 "WSMessage"](https://github.com/usk6666/yorishiro-proxy/blob/main/docs/rfc/envelope.md#322-wsmessage).

## HTTP upgrade detection

WebSocket connections begin as regular HTTP requests with the upgrade mechanism defined in RFC 6455. A connection becomes WebSocket only when both sides agree:

- the request carries an `Upgrade` header with the token `websocket` and a `Connection` header with the token `upgrade` (tokens compared case-insensitively; the headers may list other tokens too), **and**
- the upstream answers `101 Switching Protocols` with the same two tokens.

Until then it is ordinary HTTP: a request that asks for an upgrade but gets any other response stays an HTTP exchange. Over HTTP/2, see [WebSocket over HTTP/2](#websocket-over-http2-rfc-8441-extended-connect).

> [!NOTE]
> The Upgrade request is checked by the HTTP SafetyFilter rules like any other request.

## Connection flow

### WS (plaintext WebSocket)

```
1. Client ──GET /ws (Upgrade: websocket)──> Proxy
2. Proxy ──GET /ws (Upgrade: websocket)──> Upstream
3. Upstream ──101 Switching Protocols──> Proxy
4. Proxy ──101 Switching Protocols──> Client
5. Bidirectional frame relay with recording
```

### WSS (WebSocket over TLS)

For WSS connections, the WebSocket upgrade happens inside an [HTTPS MITM tunnel](protocol-https-mitm.md#connect-tunnel-flow): the proxy completes the TLS handshakes on both sides as described there, and then:

```
1. Client ──GET /ws (Upgrade: websocket)──> Proxy (inside the client TLS session)
2. Proxy ──GET /ws (Upgrade: websocket)──> Upstream (over the upstream TLS session)
3. Upstream ──101 Switching Protocols──> Proxy
4. Proxy ──101 Switching Protocols──> Client
5. Bidirectional frame relay with recording
```

The WSS path uses the configured TLS transport (e.g., uTLS fingerprint) for the upstream connection, and the flow's connection info records the upstream TLS session (`tls_version`, `tls_cipher`, `tls_alpn`, `tls_server_cert_subject`) and the client's fingerprints (`tls_client_ja3`, `tls_client_ja4`).

### Server-first messages

After the upgrade, both directions are relayed from the start. A WebSocket protocol where the server speaks first (a greeting or push message) reaches the client immediately, without waiting for the client to send a frame. If the client goes away while the upstream is idle, the upstream side is torn down; after a client Close frame, the server's Close reply is still delivered (RFC 6455 §7.1.1).

## Frame-per-message recording

Each wire frame is recorded as exactly one message. Control frames (Ping / Pong / Close) and continuation frames are **not** coalesced; plugins, rules and the recording see them individually. The proxy never answers a Ping itself (MITM transparency).

### Text frames (opcode `0x1`)

Recorded with the UTF-8 text as the message body.

### Binary frames (opcode `0x2`)

Recorded with the binary payload as the message body, exactly as received.

### Control frames

Control frames (Close `0x8`, Ping `0x9`, Pong `0xA`) are recorded as their own messages. A Close frame ends the relay in that direction.

### Wire-fidelity bytes

The raw bytes of every message are the frame as it appeared on the wire. The RSV2/RSV3 bits are visible only in those raw bytes. When the proxy writes a frame to the next hop, RSV2/RSV3 are cleared; RSV1 is set only for compressed messages.

## Direction tracking

Every message is recorded with a direction:

- **`send`** -- frames from the client to the server
- **`receive`** -- frames from the server to the client

Each direction is numbered separately. When the upgrade request and response are recorded in the same flow, the frames are numbered after them. Order the conversation by direction and sequence, not by sequence alone.

## Fragment handling

WebSocket allows messages to be split across multiple frames using the fragmentation mechanism:

1. First frame: data opcode (text/binary) with `FIN=0`
2. Continuation frames: opcode `0x0` with `FIN=0`
3. Final frame: opcode `0x0` with `FIN=1`

Each fragment is recorded as its own message. For uncompressed messages, every fragment carries that fragment's payload bytes verbatim. For compressed (permessage-deflate) messages, the FIN frame's message carries the decompressed bytes of the entire reassembled message; the preceding fragments carry the compressed wire bytes for that fragment.

The proxy does not re-fragment: each frame it forwards goes out as one frame.

## Flow structure

A WebSocket flow is recorded with:

- **Protocol**: `ws`
- **State**: `active` while the relay is running, `complete` when the connection closes normally, `error` if a connection error occurs
- **protocol_summary** (on `resource: "flow"`): `message_count` and `last_frame_type`

The flow starts when the WebSocket upgrade succeeds and ends when either side closes the connection or an error occurs.

### Recorded metadata

| Key | Value |
|-----|-------|
| `ws_opcode` | The frame opcode as a number (`1` text, `2` binary, `8` close, ...) |
| `ws_fin` | The FIN bit |
| `ws_compressed` | Whether the message is permessage-deflate compressed |
| `ws_close_code`, `ws_close_reason` | Close frames only |
| `ws_anomaly_decompressed_too_large` | The decompressed message was cut at the size limit (see [Payload size limits](#payload-size-limits)) |

## Plugin hooks

WebSocket connections fire the `ws` hooks `on_upgrade`, `on_message` and `on_close`. Control frames are delivered to `on_message` like any other frame. See the [Plugin hook reference](plugin-hooks.md) for their phases and allowed actions.

## Payload size limits

- **Single frame**: up to `web_socket.max_frame_size` (default 16 MiB, see [config-file](config-file.md#protocol-limits)), in both directions. A larger frame ends the connection; it is neither forwarded nor recorded.
- **Compressed messages**: for a compressed message, the decompressed payload shown and recorded is cut at `max_frame_size` and marked `ws_anomaly_decompressed_too_large`; the frames themselves are forwarded unchanged.

## Safety filter

SafetyFilter input rules check every client-to-server frame, whatever its opcode. Rules can target `payload` (the decompressed payload; `body` is an alias) and `opcode`.

When a frame matches a safety filter input rule:

- **Block action** (default) -- The frame is not forwarded and is not recorded. The flow is marked `blocked_by: "safety_filter"` with `state: error`, and the connection stays open.
- **Log-only action** -- The frame is forwarded normally, and the stream gets the tag `safety_log_only:<rule_id>`.

Output Filter rules mask matching data only in what MCP tools return; recorded and forwarded frames are not changed. See [security](security.md).

## Frame-level intercept

Intercept rules with `protocol: "ws"` (see [configure](configure.md#intercept_rules-object-optional)) match frames on the upgrade request's host and path, the opcode, and the decompressed payload, with `direction` `send`, `receive` or `both`. When a frame matches, it is held in the intercept queue and the relay pauses until you take action.

For the fields of a held frame, see [intercept](intercept.md#intercepted-item-fields). Change it with `modify_and_forward` and `params.ws` (see [intercept](intercept.md)), forward it with `release`, or discard it with `drop`.

### Hold-window keepalive

WebSocket connections often sit idle for many seconds between application frames, and many upstream load balancers tear the socket down before a reviewer finishes inspecting a held frame. If `web_socket.hold_keepalive_enabled` is on (default off, because the Pings are visible on the wire), the proxy sends Ping frames to the upstream every `web_socket.hold_keepalive_interval` (default 5s) while a frame is held, so the upstream sees liveness and does not close the connection. A plugin can turn this off for one connection by setting `ctx.stream_state["ws_hold_keepalive"] = False` in a `ws` `on_upgrade` hook. Combined with the per-protocol hold-timeout default (`60 s` for `ws`, see [`configure.intercept_queue`](configure.md#intercept_queue-object-optional)), this lets long review windows complete without the upstream timing out.

### WebSocket over HTTP/2 (RFC 8441 extended CONNECT)

WebSocket can also be negotiated over an HTTP/2 stream using the extended `CONNECT` method (`:protocol = "websocket"`). The proxy mirrors `SETTINGS_ENABLE_CONNECT_PROTOCOL` end-to-end so clients can drive the upgrade. Once the upstream answers with a 2xx status, the stream's DATA carries WebSocket frames, which are recorded, intercepted and passed to plugins the same way as on HTTP/1.1. See [HTTP/2 -- Extended CONNECT](protocol-http2.md#extended-connect-websocket-over-http2).

## permessage-deflate (RFC 7692)

When the upstream accepts permessage-deflate in the `Sec-WebSocket-Extensions` response header, the proxy decompresses messages for display, rules and plugins:

1. **Wire-faithful raw bytes** — the raw bytes are always the frames as sent on the wire (compressed if compression was used).
2. **Decompressed payload on the FIN frame** — for fragmented compressed messages, the FIN frame's payload is the decompressed bytes of the entire reassembled message. The earlier fragments carry their compressed bytes; a single fragment is rarely a complete deflate stream and should not be decompressed in isolation.
3. **Single-frame compressed messages** — when the first frame has `FIN=1`, its payload is the decompressed bytes directly.

The proxy respects the `server_no_context_takeover` and `client_no_context_takeover` parameters and uses the window bits of the negotiated extension. The negotiated `Sec-WebSocket-Extensions` value is preserved end-to-end, so plugins and the upstream see the exact extension parameters the client negotiated.

## Limitations

- **No subprotocol awareness** -- all WebSocket traffic is treated as opaque frames regardless of the negotiated subprotocol
- **No re-fragmentation** -- each forwarded frame goes out as one frame; a modified frame is not split
- **Mask key regeneration** -- frames written toward the upstream get a fresh random mask key (RFC 6455 §5.3), so the upstream sees a different mask key than the client sent; the recorded raw bytes keep the client's frame
- **Modifying a fragmented compressed message** -- the final frame of a fragmented compressed message can be released unchanged, but a modified one cannot be re-compressed after its earlier fragments were sent, so it ends the connection

## Related pages

- [protocol-http](protocol-http.md) -- the HTTP upgrade mechanism that initiates WebSocket connections
- [protocol-https-mitm](protocol-https-mitm.md) -- WSS connections through TLS tunnels
- [intercept](intercept.md) -- intercept rules and releasing held frames
- [resend_ws](resend_ws.md) -- replay a WebSocket message frame
- [fuzz_ws](fuzz_ws.md) -- mutate and replay WebSocket message frames
- [plugin-hooks](plugin-hooks.md) -- detailed hook documentation
