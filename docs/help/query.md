# query

Unified information query tool. Retrieve flows, flow details, messages, proxy status, configuration, or CA certificate.

## Parameters

### resource (string, required)
The resource to query. One of: `flows`, `flow`, `messages`, `status`, `config`, `ca_cert`, `intercept_queue`, `macros`, `macro`, `fuzz_jobs`, `fuzz_results`.

### id (string, conditional)
Flow ID or macro name. Required for `flow`, `messages`, and `macro` resources.

### fuzz_id (string, conditional)
Fuzz job ID. Required for `fuzz_results` resource.

### filter (object, optional)
Filter options for the `flows`, `messages`, `fuzz_jobs`, and `fuzz_results` resources.
- **protocol** (string): Protocol filter for flows. Canonical values only (`"http"`, `"ws"`, `"grpc"`, `"grpc-web"`, `"sse"`, `"raw"`, `"tls-handshake"`); legacy spellings (`"HTTP/1.x"`, `"HTTPS"`, `"HTTP/2"`, `"WebSocket"`, `"gRPC"`, `"gRPC-Web"`, `"TCP"`, `"SOCKS5+*"`) are rejected as of USK-705. The value is matched exactly against `Stream.Protocol` (no family expansion), so rows recorded under a legacy spelling (from older databases or JSONL imports) are not returned.
- **scheme** (string): `Stream.Scheme` filter — wire-observed handshake transport. Accepted values: `"https"`, `"http"`, `"tcp"`. Use `"https"` to find all TLS flows (HTTP/1.x, HTTP/2, gRPC, WS-over-TLS). To target WebSocket flows use `filter.protocol="ws"`; combine `protocol="ws"` with `scheme="https"` for WS-over-TLS only. Values `"ws"` / `"wss"` are rejected as of USK-864 (per USK-848, Stream.Scheme records the handshake transport, not the application protocol).
- **http_version** (string): HTTP wire-version filter for flows (`"http/1.0"`, `"http/1.1"`, `"h2"`, `"h2c"`). Matches the stream's head HTTP version — the value shown as `flows[].http_version` (a WebSocket / SSE stream matches the version of its Upgrade / request head). Use `""` (explicit empty string) to match streams with no HTTP version — non-HTTP protocols (gRPC, gRPC-Web, raw, tls-handshake), rows recorded before the field existed, and streams with no recorded flows. Mirrors the `manage` tool's filter axis (USK-792).
- **method** (string): HTTP method filter for flows (e.g. `"GET"`, `"POST"`).
- **url_pattern** (string): URL substring match for flows (e.g. `"/api/"`).
- **status_code** (integer): HTTP status code filter for flows and fuzz_results (e.g. `200`, `404`).
- **blocked_by** (string): Filter for blocked flows. One of `"target_scope"`, `"intercept_drop"`, `"intercept_cancelled"`, `"rate_limit"`, `"safety_filter"`, `"budget"`, `"capacity"`, `"plugin"`. `"intercept_cancelled"` streams are intercept holds that ended without an `intercept` action because the connection or proxy went away while held (`proxy_stop`, session teardown, the peer direction failing): state `error`, the Stream `id` equals the held entry's `stream_id`, and — like the other blocked_by values — no Flow rows carry the held content. `"capacity"` streams are connections the proxy refused because `max_connections` was reached: state `error`, no `server_addr` (no upstream socket existed), `tags.target` = the request-target as received (CONNECT authority, HTTP/1.x request-target — a full URL in absolute form — or TCP forward target); on a `transparent_mode` listener they also carry `tags.original_dst` (the original destination, when it could be read); `filter.host` matches both. They are written at most ~10/s and only for targets inside `capture_scope`; the full count is in `status` → `connection_rejections`. `"plugin"` streams hold a message a plugin hook stopped with `action.DROP` (any protocol, either direction): state `error`, `tags.plugin` = the plugin name, `tags.plugin_hook` = `<protocol>.<event>` (e.g. `http.on_request`, `grpc.on_start`), `tags.plugin_phase` = `pre_pipeline` / `post_pipeline`; unlike the other values the Stream **does** carry Flow rows — every message up to and including the dropped one (a response-side drop keeps the request and the dropped upstream response). Exception: in `resend_*` / `fuzz_*` a response-side DROP does not stop anything — the tool still returns what the upstream sent — so that Stream completes normally with the `plugin*` tags and no `blocked_by`; a request-side DROP there is `"plugin"` as above. A plugin `action.RESPOND` / `action.RESPOND_GRPC` that answers instead of forwarding is not a block: no `blocked_by`, the Stream completes normally with the same three `plugin*` tags, and the plugin's response is a receive message whose `metadata.synthetic` is `"true"` (an `http.on_response` RESPOND that replaces the upstream response is recorded as an original / modified variant pair instead, without the tags).
- **origin** (string): Stream origin classification filter (`"proxy"` for live MITM traffic, `"resend"` for resend_* MCP tool streams, `"fuzz"` reserved for fuzz campaigns).
- **state** (string): Flow lifecycle state filter (`"active"`, `"complete"`, `"error"`).
- **conn_id** (string): Connection ID filter for flows (exact match). Use to find all flows from the same client connection. One client connection has one conn_id (a uuid): it is the `conn_id` in the proxy's logs, and it is shared by the connection's normal streams and its passthrough / blocked / TLS-error / request-head audit streams. `tcp_forwards` connections log it on a `tcp forward connection closed` line.
- **listener_name** (string): Listener filter for flows (exact match). Selects the streams accepted by the listener started with `proxy_start` `name` (`"default"` when no name was given); TCP-forward streams carry their parent listener's name. Streams from `resend_*` / fuzz and rows recorded before this field existed have an empty `listener_name` and never match.
- **host** (string): Host filter for flows. Matches against the `server_addr`, the requested destination in `tags.target` (error / audit streams that never reached an upstream socket: `upstream_tls_error`, `client_tls_error`, `upstream_dial_failed`, `upstream_is_own_listener`, proxy-closed request heads, `capacity` rejections), the original destination in `tags.original_dst` (every stream of a `transparent_mode` listener, including `capacity` rejections whose original destination could be read; `ip:port`), or the host portion of the request URL (e.g. `"example.com"`). Because `server_addr` is the upstream socket's peer, a stream reached through an upstream proxy matches the proxy's host here; a transparent-mode stream also matches its original destination IP (`"192.0.2.10"` or `"192.0.2.10:443"`).
- **direction** (string): Message direction filter for the `messages` resource (`"send"` or `"receive"`).
- **body_contains** (string): Response body substring filter (byte-exact, case-sensitive). Matches when the substring appears in either the raw recorded receive body or its Content-Encoding-decoded form (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`). Stacked / unknown codings and bodies that fail to decode (including bodies truncated at storage time) are matched on the raw bytes only. fuzz_results only; rejected on `flows`.
- **outliers_only** (boolean): Return only outlier fuzz results (detected by status_code, body_length, or timing deviation). fuzz_results only; rejected on `flows`.
- **status** (string): Job status filter (`"running"`, `"paused"`, `"completed"`, `"cancelled"`, `"error"`). fuzz_jobs only; rejected on `flows` (use `state` for the flow lifecycle state).
- **tag** (string): Exact-match tag filter (case-sensitive, not trimmed). fuzz_jobs: the job tag. flows: `Stream.Tags["tag"]`, the label `resend_*` / `fuzz_*` record from their `tag` parameter. Attempts that failed before completion may be untagged.

### fields (array of strings, optional)
Controls which fields are returned in the response for `fuzz_jobs` and `fuzz_results` resources.
If omitted, all fields are returned. Metadata fields (`count`, `total`, `summary`) are always included.

### sort_by (string, optional)
Field to sort results by.
- For `flows` resource: `timestamp` (default), `duration_ms`.
- For `fuzz_results` resource: `index_num` (default), `status_code`, `duration_ms`, `response_length`.

### limit (integer, optional)
Maximum number of items to return. Default: 50, max: 1000. Applies to `flows`, `messages`, `fuzz_jobs`, and `fuzz_results`.

### offset (integer, optional)
Number of items to skip for pagination. Must be >= 0. Applies to `flows`, `messages`, `fuzz_jobs`, and `fuzz_results`.

### decode_bodies (boolean, optional, default `true`)
Decode protocol-specific bodies in `flow` and `messages` responses. When `true`, additive `*_body_decoded` / `*_body_encoding_applied` fields are populated alongside the original wire-form `*_body` fields. Set to `false` to skip all decoding.

Three decode paths are supported:

- **HTTP `Content-Encoding`** (`gzip`, `deflate`, `br`, `zstd`): the wire-form body is decompressed into `*_body_decoded` with `*_body_decoded_encoding` set to `text` or `base64`, and `*_body_encoding_applied` set to the codec name (e.g. `gzip`).
- **gRPC schema-aware proto** (USK-923): when the flow's `(grpc_service, grpc_method)` matches a schema registered via the `grpc_schema` tool, gRPC Data envelopes decode via `protoreflect.DynamicMessage` + `protojson` with the original `.proto` field names. `*_body_decoded_encoding="proto-json"`. `*_body_encoding_applied="proto-json"`. The same JSON shape is accepted back by `resend_grpc` (`body_encoding="proto-json"`) — note that `protojson` drops fields not in the schema, so the round-trip is lossy for unknown wire fields (call `docs(topic="grpc_schema")`).
- **gRPC schemaless proto** (USK-922): when no schema matches the flow, gRPC Data envelopes (`metadata.grpc_event="data"`) — including gRPC and gRPC-Web — get a schemaless JSON projection of the proto wire payload via `internal/encoding/protobuf.Decode`. `*_body_decoded` contains JSON with sorted keys formatted as `"<fieldNumber hex>:<ordinal hex>:<wireType>"` (e.g. `"0001:0000:String"`, `"0002:0001:Varint"`, `"0003:0002:embedded message"`). `*_body_decoded_encoding="proto-schemaless-json"`. `*_body_encoding_applied="proto-schemaless"`. The same JSON shape is accepted back by `resend_grpc` (`body_encoding="proto-schemaless-json"`) for round-trip mutation without hand-computing wire bytes.

The original wire-form body is always returned in `*_body` regardless of this flag, preserving wire fidelity for downstream tools and `resend_*`. Decode failures surface a `*_body_decode_anomaly` field; the wire-form body is left intact. Anomaly types include `unknown_encoding`, `malformed`, `size_exceeded`, `chain_rejected`, `truncated_decode` (HTTP path), `proto_malformed` (gRPC schemaless path), and `proto_schema_mismatch` (gRPC schema-aware hit but wire bytes did not parse against the registered descriptor — the response then falls back to schemaless and surfaces this anomaly alongside).

> **Schemaless gRPC heuristic ambiguity**: the proto wire format encodes embedded messages, packed-repeated varints, and raw bytes with the same wire type (length-delimited). The schemaless decoder picks one interpretation heuristically (printable UTF-8 → `String`; otherwise embedded → repeated → bytes); ambiguous payloads may surface as the wrong type. Register a schema via the `grpc_schema` tool to switch the affected service to schema-aware (`proto-json`) decoding; until then, use the raw wire bytes (`body` with `body_encoding="base64"`) when the schemaless projection is ambiguous.

### include_bodies (boolean, optional, default `true`)
Include message body fields in the `flow` and `messages` responses. Set to `false` to suppress every body field (`*_body`, `*_body_encoding`, `*_body_decoded*`, `raw_request`, `raw_response`, and the per-message `raw_bytes` / `raw_bytes_encoding`) and return metadata only. Headers, status, method, URL, timestamps, and the record-time `*_body_truncated` flag are preserved.

Mirrors `manage.export_flows.include_bodies`. Useful when a single flow's body is large enough to push the MCP tool response over the per-tool token limit; the response then advertises that suppression occurred via `*_body_truncated_by_query=true` and `*_body_original_size` for each side, so the caller knows what was elided.

### body_max_bytes (integer, optional, default `0`)
Cap each per-side body — and each per-side decoded body, independently — to at most this many bytes. `0` disables the cap. Truncation is applied to the body **byte slice before base64 encoding** so the response never base64-mid-quadruple-splits.

The same cap applies to the per-message `raw_bytes` of a bodyless message (see [messages](#messages)); `raw_bytes_size` then still reports the stored length.

When the cap fires, the response sets `*_body_truncated_by_query=true` and reports the pre-truncation byte length under `*_body_original_size` (wire-form side) and / or `*_body_decoded_original_size` (decoded side). Headers / metadata are unaffected. Distinct from the record-time `*_body_truncated` flag, which reflects the record-time `max_record_body_size` cap.

The `messages` resource also exposes the same fields (`body_truncated`, `body_truncated_by_query`, `body_original_size`, `body_decoded_original_size`) per message entry. The `body_truncated` field carries the record-time `Flow.BodyTruncated` value regardless of the query-time params.

When the caller does not pass either `include_bodies` or `body_max_bytes` and the response contains a body above 256 KiB, the result includes a one-line `advisory` field suggesting the params.

## Resource Details

### flows
List recorded proxy flows with optional filtering and pagination.

Each flow entry includes a `protocol_summary` field with protocol-specific information (dispatched by canonical `Stream.Protocol`):
- **`ws`**: `message_count`, `last_frame_type` (Text/Binary/Close/Ping/Pong)
- **`grpc`, `grpc-web`**: `service`, `method`, `grpc_status`, `grpc_status_name`
- **`raw`**: `send_bytes`, `receive_bytes`
- **`http`, `sse`, `tls-handshake`**: no protocol_summary entry

Returns: `flows[]` (id, protocol, http_version, state, method, url, status_code, message_count, protocol_summary, timestamp, duration_ms), `count`, `total`.

`http_version` is the wire HTTP version of the head message (`http/1.0`, `http/1.1`, `h2`, `h2c`), identical to the `flow` resource's. WebSocket and SSE streams report the version of their HTTP head. It is absent for non-HTTP streams (gRPC, gRPC-Web, raw, tls-handshake) and for rows recorded before the field existed. Unlike `message_count`, it does not depend on `filter.wire_level`.

### flow
Get full details of a single flow including request/response headers, bodies, and connection info.

Flow state indicates the lifecycle stage:
- `"active"`: In progress (send recorded, awaiting receive)
- `"complete"`: Finished successfully
- `"error"`: Failed (e.g. 502 error, upstream connection failure)

HTTP/1.x request heads (including `CONNECT` requests) the proxy itself closed before the request was complete — and HTTP/1.x or HTTP/2 requests it refused for a body over `max_body_size` — are recorded as `"error"` flows with `tags.closed_by = "proxy"` and one of these `failure_reason` values:
- `request_head_timeout`: the request line + headers did not arrive within `request_timeout_ms` (`tags.request_timeout_ms` is the value in force; never recorded while it is `0`, disabled). A keep-alive connection that closes or goes idle with zero bytes of a next request is not recorded.
- `request_line_too_long`: the request line exceeded the parser limit; the proxy answered `414 URI Too Long`.
- `request_header_too_large`: the header section exceeded the parser limit; the proxy answered `431 Request Header Fields Too Large`.
- `request_body_too_large`: a request body the proxy had to read whole (see `max_body_size` below) exceeded `max_body_size`; the proxy answered `413 Content Too Large` and did not forward the request (`tags.phase = "body"`). Over HTTP/1.x the 413 carries `Connection: close`; over HTTP/2 the request stream is then reset with `NO_ERROR`.

- `connect_request_timeout`: a `CONNECT` request did not arrive within `request_timeout_ms` (`tags.phase = "connect_request"`; no response is sent). A `CONNECT` request line or header section over the parser limit is recorded as `request_line_too_long` / `request_header_too_large` with `tags.phase = "connect_request"`, also without a response (the connection is closed silently, not answered 414 / 431). `tags.target` is set only when the request-target was a complete `host:port`.

`tags.phase` is `request_line` or `headers` (or `connect_request`, above). `raw_request` holds the bytes received, capped at `max_raw_capture_size`; the send message's `metadata.raw_truncated = "true"` marks a capture cut at the cap and `metadata.raw_captured_bytes` gives its length. For 414 / 431 the returned response is in `response_status_code` / `raw_response` (message `metadata.proxy_generated = "true"`); `tags.wrote_response = "false"` means the response could not be written. A plain-HTTP forward request whose first 4000 bytes did not complete the header section within `request_timeout_ms` is recorded as `request_head_timeout` together with the `400 Bad Request` the proxy returned for it (same `raw_response` / `proxy_generated` shape). Such a flow shares `conn_id` with the earlier requests on the same connection. These flows are written even when the client never completes a request, so a client can create them by sending a partial or oversized request head; `capture_scope` (which hosts are recorded) and `max_raw_capture_size` (how many bytes each flow keeps) bound what is stored.

A plain (non-TLS) upstream that could not be dialled — connection refused, name not resolved, dial timeout, or a failed upstream-proxy rotation — on the plain-HTTP forward proxy (answered `502 Bad Gateway`), the plaintext inside a `CONNECT` / SOCKS5 tunnel, or a `tcp_forwards` entry with `upstream_tls: false` (both closed without a response) is recorded as an `"error"` stream with `failure_reason: "upstream_dial_failed"`, no `blocked_by`, no `server_addr` and no Flow rows. Tags: `tags.via` (`http1-forward`, `connect`, `socks5` or `tcp-forward`), `tags.target` (the dial target as requested) and `tags.error` (the dial error verbatim); `tcp_forwards` streams also carry `tags.forward_port` and `tags.forward_protocol`. Only targets inside `capture_scope` are recorded. A TLS upstream that cannot be reached is `upstream_tls_error` instead, and a `transparent_mode` listener records `transparent_dial_failed`; a later request on a forward-proxy keep-alive connection that switches to an unreachable target is recorded on that request's stream.

A plain-HTTP forward or listener h2c request whose target is the proxy's own listener (the same ip:port, or `localhost` / `127.0.0.1` / a local address for a `0.0.0.0` or `::` bind) is not dialled: it is answered `502 Bad Gateway` with body `yorishiro-proxy: target is this proxy's own listener` and recorded like a failed dial, but with `failure_reason: "upstream_is_own_listener"`; a later keep-alive request that switches to it is recorded on its own stream with the same reason. `CONNECT`, SOCKS5, `tcp_forwards` and transparent connections are not checked.

A client-side TLS MITM handshake (CONNECT, SOCKS5 or `tcp_forwards` with `tls: true`) that did not finish within `request_timeout_ms` keeps `failure_reason: "client_tls_error"` and additionally carries `tags.phase = "tls_handshake"`, `tags.closed_by = "proxy"`, `tags.timeout = "request_timeout"` and `tags.request_timeout_ms`. A `client_tls_error` without these tags was ended by the client (e.g. it rejected the MITM certificate). On `tcp_forwards` with `tls: true` a connection that never sends a byte also ends this way, so it is recorded with the timeout tags too.

The top-level fields (`method`, `url`, `request_headers`, `request_body`, `raw_request`, and the `response_*` / `raw_response` counterparts) come from the head message of each direction: the request and the final response of an HTTP exchange (an interim `1xx` response such as `100 Continue` or `103 Early Hints` is skipped; `101` is not), the Upgrade request / `101` (or the `CONNECT` request / `2xx` for WebSocket over HTTP/2) of a WebSocket, the Start message of a gRPC / gRPC-Web stream (`url` = the RPC path, `request_headers` = the request metadata, `response_status_code` = the HTTP `:status`; the protobuf payload is on the Data messages), the request / response head of an SSE stream, and the first chunk of each direction of a Raw TCP stream. Each side's fields come from that one message. Frames, Data messages, events and later chunks are in `message_preview` / `messages`. The `flows` list reports `method` / `url` / `status_code` from the same head messages. `filter.wire_level` does not change the top level: it is always built from semantic messages.

When intercept/transform modifies a head message (an HTTP request or response, a WebSocket Upgrade request / `101`, a gRPC Start), the flow contains a variant pair for it. `original_request` / `original_response` hold the pre-modification message for diff comparison, and the top-level fields show the modified (actually sent) version. `original_request` / `original_response` appear only for such a variant pair; an unmodified flow has neither, however many messages it has. A modified frame, Data message or event is not reflected at the top level: both rows of its pair are in `message_preview` / `messages`, with `metadata.variant = "original"` and `metadata.variant = "modified"` at the same `sequence` and `direction`.

For streaming flows (message_count > 2), the response includes:
- `message_preview`: The first 10 messages with full details (body, metadata, etc.)
- `message_count`: Total number of messages in the flow
- `protocol_summary`: Protocol-specific summary information

Use the `messages` resource with `limit`/`offset` to page through all messages.

Requires: `id` (flow ID).

Returns: id, conn_id, protocol, http_version (wire version of the head message; absent for non-HTTP streams), state, listener_name, method, url, request/response headers and bodies, raw bytes (base64), connection info, protocol_summary, message_preview (for streaming), original_request / original_response (only when a head message was modified), timestamps.

Connection info (`conn_info`) on live streams:
- `client_addr`: the peer address of the client socket the listener accepted.
- `server_addr`: the peer address of the upstream socket the proxy actually connected — never a requested hostname. When `upstream_proxy` is set this is the upstream proxy's address, not the final destination (the destination is in `url`, and on a `transparent_mode` listener the original destination IP:port is in `tags.original_dst`). It is filled as soon as the stream is handed to an upstream socket, so a stream whose upstream accepted the request but never answered (timeout, silent disconnect, client gave up) still shows where it went; a raw TCP stream gets it when the relay ends. A stream that was never handed to an upstream socket (dial failure such as `upstream_dial_failed`, blocked before forwarding, `upstream_tls_error`, `client_tls_error`, proxy-closed request heads, `capacity` rejections) has none; for those error / audit streams the requested destination is `tags.target`.
- `upstream_proxy`: the upstream proxy the connection went through, as `scheme://host:port` with credentials removed; absent for a direct connection.
- `tls_version`, `tls_cipher`, `tls_alpn`, `tls_server_cert_subject`: the TLS session the proxy negotiated with the upstream — version (`"TLS 1.2"`, `"TLS 1.3"`), cipher suite name (e.g. `"TLS_AES_128_GCM_SHA256"`), the ALPN protocol the upstream selected (absent when none was), and the subject DN of the upstream's certificate. Taken from the upstream side, not from the MITM certificate presented to the client, and written when the first message is received from the upstream, so a stream that never got an upstream answer has none of them. Absent for a plaintext upstream.
- `tls_client_ja3`, `tls_client_ja4`: the JA3 and JA4 fingerprints of the client's TLS ClientHello, as the proxy read it before the MITM handshake. Absent when the client did not speak TLS or the ClientHello could not be read or parsed (for example, it was larger than the peek limit).

`listener_name` (also on each `flows[]` entry) is the name of the listener that accepted the connection — the `proxy_start` `name`, or `"default"`. On live streams it comes from configuration, not from the traffic, so a client cannot change it. Streams brought in with `manage` `import_flows` keep whatever `listener_name` / `upstream_proxy` the imported file contains.

The `url` field (here, in `flows[]`, in `messages[]` and in `original_request`) carries the request path in wire form — percent-encoding exactly as sent, not decoded. A JSON string cannot carry bytes that are not valid UTF-8, so any such path or query bytes are shown `%XX`-escaped (upper-case hex, e.g. the wire byte `0xFF` appears as `%FF`); every other byte is verbatim. `resend_http` with `flow_id` still replays the original wire bytes, not the escaped text.

When `decode_bodies` is `true` (the default) and the body is decodable, the response also includes `request_body_decoded` / `response_body_decoded` (plaintext / proto-json / proto-schemaless JSON after Output Filter masking), `request_body_decoded_encoding` / `response_body_decoded_encoding` (`text`, `base64`, `proto-json`, or `proto-schemaless-json`), and `request_body_encoding_applied` / `response_body_encoding_applied` (codec name — `gzip` / `br` / `deflate` / `zstd` for HTTP `Content-Encoding`, `proto-json` for schema-aware gRPC Data envelopes, or `proto-schemaless` for schemaless gRPC Data envelopes). On decode failure, `request_body_decode_anomaly` / `response_body_decode_anomaly` carry `{type, detail}`: HTTP path uses `unknown_encoding`, `malformed`, `size_exceeded`, `chain_rejected`, `truncated_decode`; gRPC path uses `proto_malformed` or `proto_schema_mismatch` (schema-aware path hit but wire bytes failed to parse — schemaless fallback still runs). gRPC Data envelopes are not head messages, so their decoded forms appear on the `message_preview` / `messages` entries (`body_decoded`, `body_decoded_encoding`, `body_encoding_applied`, `body_decode_anomaly`), not at the top level.

### messages
Get paginated messages within a flow. Supports direction filtering for streaming protocols.

Requires: `id` (flow ID). Supports `limit`, `offset`, and `filter.direction`.

Returns: `messages[]` (id, sequence, direction, method, url, status_code, headers, body, body_encoding, metadata, timestamp, body_truncated, optionally raw_bytes / raw_bytes_encoding / raw_bytes_size for a bodyless message, optionally body_truncated_by_query / body_original_size / body_decoded_original_size when `include_bodies` / `body_max_bytes` apply), `count`, `total`, optional `advisory`.

- **body**: The L7 body only — never the raw wire bytes. A message without a body (an HTTP/1.x or HTTP/2 `GET`, a WebSocket upgrade or `101`, gRPC Start / End, a WebSocket frame with an empty payload) has `body=""` and no `body_original_size`. Raw TCP chunks carry their bytes in `body`.
- **body_encoding**: `"text"` for UTF-8 safe bodies, `"base64"` for binary content.
- **raw_bytes** / **raw_bytes_encoding** / **raw_bytes_size**: Present only on a message that has no body but has recorded wire bytes. `raw_bytes` is the recorded wire bytes, always base64 (`raw_bytes_encoding="base64"`) — e.g. the HTTP/1.x request head, or the HPACK-encoded HEADERS block for HTTP/2 / gRPC. `raw_bytes_size` is the recorded length. Wire-level overlay rows (`filter.wire_level` = `h2-frame` / `h1-chunk` / `grpc-lpm-frame` / `grpcweb-base64`) carry their frame bytes here, not in `body`. Body-bearing messages do not repeat their wire bytes. `include_bodies=false` omits `raw_bytes` (keeps `raw_bytes_size`); `body_max_bytes` caps it and sets `body_truncated_by_query=true`. Output Filter masking applies (call `docs(topic="security")`). The same fields appear on `flow`'s `message_preview` entries.
- **metadata**: Protocol-specific fields (e.g. WebSocket `opcode`, gRPC `service`/`method`/`grpc_status`). `synthetic: "true"` marks a message the proxy generated rather than observed on the wire — today, a plugin RESPOND's response.
- **body_truncated**: Record-time truncation flag mirrored from `Flow.BodyTruncated` — set when the record-time `max_record_body_size` cap fired (see "Body limits" under `config`).
- **body_truncated_by_query**: Response-time truncation flag set when `include_bodies=false` or `body_max_bytes=N` capped the bytes returned to the caller. Distinct from `body_truncated`.

### status
Get current proxy status and health metrics. No additional parameters.

Returns: running, listen_addr, active_connections, total_flows, db_size_bytes, uptime_seconds, ca_initialized, tls_fingerprint (the global value, which resend and fuzz use), export_dir (the directory `manage` export_flows / import_flows file paths are confined to), connection_rejections (connections refused because `max_connections` was reached, counted since server start: `total`, `last_at`, `by_kind` {http1, connect, socks5, http2, tcp, unknown}, `recent[]` newest first (at, listener, forward_port, remote_addr, detected_kind, method, target, target_truncated, original_dst (transparent listeners only, when resolvable), wrote_503, max_connections, recorded), `unrecorded` (audit streams shed by the write rate cap or a full recorder queue), `out_of_scope` (not recorded because `capture_scope` excludes the target, or the target names no host while a hostname exclude rule is set)), flow_sink (only when the config file sets `flow_sink`: `dir`, `run_id`, `emitted` lines, `dropped_events` / `dropped_bytes` lost to a full queue, `write_errors`; see `manage` → "Flow sink files").

- **`listeners`** (array; one entry per running listener): `name`, `listen_addr`, `active_connections`, `uptime_seconds`, `upstream_proxy` (a fixed upstream proxy URL), `upstream_proxy_template` and `upstream_proxy_rotation_policy` (present only while the listener rotates its upstream proxy; see `proxy_start` → `upstream_proxy`), `upstream_proxy_rules` (present only while the listener has per-destination rules: each `hosts`, `direct`, or `upstream_proxy` / `upstream_proxy_template` + `upstream_proxy_rotation_policy`, in match order; see `proxy_start` → `upstream_proxy_rules`), `transparent_mode` (`"redirect"` for a transparent listener), `tls_fingerprint` (the value this listener's upstream dials use: its own value from `proxy_start` or `configure` with `name`, else the global value; the top-level `tls_fingerprint` is the global value, which resend and fuzz use). Passwords in `upstream_proxy` / `upstream_proxy_template`, including those inside `upstream_proxy_rules`, are shown as `xxxxx`. The top-level `upstream_proxy` is the `default` listener's fixed URL.
- **`h1_upstream`** (object): HTTP/1.x upstream reconnect counters, cumulative since the server started.
  - `stale_detected_healthcheck`: a kept-alive upstream connection was found closed before the next request was sent on it.
  - `write_epipe`: the upstream closed the connection while the first bytes of a request were being written.
  - `redial_healthcheck` / `redial_write_epipe`: successful reconnects after each of those two events; `redial_failed_healthcheck` / `redial_failed_write_epipe`: reconnects that failed (the request then fails).
  - `replay_success`: requests sent again on the new connection after `write_epipe`, successfully. Not sent again: `replay_fail_nonidempotent` (the request was not safe to repeat, e.g. a `POST` whose body was not buffered), `replay_fail_body_consumed` (its body had already been streamed), `replay_fail_redial` (the reconnect failed); `replay_fail_redial_replay`: sent again, but the new connection failed too.
  - `chain_generation_max`: the most reconnects any one client connection's upstream has needed; `chain_generation_live`: reconnects summed over the client connections still open.
- **`h2_upstream`** (object): HTTP/2 upstream reconnect counters, cumulative since the server started.
  - `goaway_observed_prewarm`: the background worker picked up an upstream connection's GOAWAY, to dial its replacement before the next request needs it. Counted whether or not a replacement is then dialled; `redial_prewarm`, `redial_failed_prewarm` and `prewarm_suppressed` say what happened next. `goaway_observed_reactive`: a request found its upstream connection stale (GOAWAY sent or received, or the connection shut down) and the proxy went to dial a new one before sending it (if a concurrent request has already replaced it, that one is used instead).
  - `redial_prewarm` / `redial_reactive`: successful dials for those two cases; `redial_failed_prewarm` / `redial_failed_reactive`: dials that failed. `prewarm_suppressed`: background dials skipped because the connection that got GOAWAY was itself an unused background connection (stops an endless dial loop against an upstream that sends GOAWAY on every connection).
  - `refused`: the proxy could not open a new stream on the chosen upstream connection on its first attempt, because that connection had shut down or exchanged GOAWAY after it was chosen; nothing had been sent on the stream yet. The proxy then dials a fresh connection and tries once more. Not counted when the first attempt's own reconnect had already failed (that is counted once, as `redial_failed_reactive`, and the request fails). A `REFUSED_STREAM` reset sent by the upstream is not counted here. `redial_refused_stream` / `redial_failed_refused_stream`: the reconnect for that second attempt succeeded / failed (the names refer to this retry path, not to a `REFUSED_STREAM` frame). Outcome of the second attempt: `retry_success`, `retry_fail_redial` (no new connection was obtained), `retry_fail_redial_retry` (the new connection failed too). The three `retry_*` counters add up to `refused`.
  - `chain_generation_max` / `chain_generation_live`: as for `h1_upstream`.
  - Each counter is read separately, so totals taken while traffic is flowing may be off by requests still in progress.

### config
Get current configuration including upstream proxy, TLS passthrough, TCP forwards, and runtime knobs. No additional parameters.

Returns: upstream_proxy, tls_passthrough (patterns, count), tcp_forwards (port->target map), socks5_enabled, client_cert, safety_filter (enabled, input_rules, output_rules), max_connections, peek_timeout_ms, request_timeout_ms, client_idle_timeout_ms (both `0` when disabled), tls_fingerprint (the global value; per-listener values are in `status` `listeners[]`), capture_scope (includes, excludes), export_dir (the directory `manage` export_flows / import_flows file paths are confined to), and the resolved body limits `max_body_size`, `max_record_body_size`, `plugin_max_body_size` (see "Body limits" below), alongside the other per-protocol caps (`max_raw_capture_size`, `body_spill_threshold`, `body_spill_dir`, `ws_max_frame_size`, `grpc_max_message_size`, `sse_max_event_size`, `grpc_max_messages_per_stream`, `sse_max_events_per_stream`).

`intercept_queue` has the same shape as the `configure` result's: `timeout_ms`, `timeout_behavior`, `queued_items` (the number of items waiting in the intercept queue right now; list them with the `intercept_queue` resource), and `protocol_overrides` (per-protocol `timeout_ms` / `timeout_behavior`, resolved; omitted when there is none).

> Note: `target_scope` (transmission gate) is intentionally NOT echoed here — it is owned by the `security` MCP tool and queried via `security` with `action: "get_target_scope"`. `capture_scope` (recording-only filter, USK-776) IS echoed here.

#### Body limits
Three config-file keys (top level of the `-config` JSON) bound HTTP message bodies. Each is in bytes; `0` or omitted selects the default; a negative value or one above 1 GiB (1073741824) is rejected at startup.

| Key | Default | What it limits |
|-----|---------|----------------|
| `max_body_size` | 254 MiB | The largest body the proxy reads whole before forwarding it (HTTP/1.x, HTTP/2, gRPC). Not applied to a streamed HTTP/1.x or HTTP/2 request or response body. |
| `max_record_body_size` | 254 MiB | The most body bytes recorded per message. Recording only — never what is forwarded. |
| `plugin_max_body_size` | 1 MiB | The largest HTTP body handed to a plugin hook. Applies to every plugin. |

- **Streamed vs buffered**: an HTTP/1.x response body is forwarded while it arrives (streamed: long downloads, chunked / NDJSON streams and long-poll responses reach the client as the upstream sends them, chunk framing and trailers byte-for-byte) unless something needs it whole: an intercept rule matching the response, a `replace_body` transform rule matching it, or a plugin with an `http` `on_response` hook (then a body up to `plugin_max_body_size` — or just under `max_body_size` when that is smaller — is read whole and handed to the hook; a larger one is streamed without calling the hook, and so is a chunked body whose wire bytes reach twice `max_body_size` before its end — for example one-byte chunks or long chunk extensions — whatever its decoded size). Responses to gRPC-Web stay buffered. An HTTP/1.x request body is streamed the same way (large uploads and slow POSTs reach the upstream as the client sends them) unless an intercept rule matches the request, a `replace_body` rule matches it, the Safety input filter has any rule targeting the body (`safety_filter` input rules with a `body` target, e.g. the `destructive-sql` preset: the whole body is then read and judged first, as before), or a plugin has an `http` `on_request` hook — then a request body up to `plugin_max_body_size` is read whole and handed to the hook and a larger one is streamed past it, as is a chunked request body whose wire bytes reach twice `max_body_size` before its end, so to slow-POST through a proxy that runs such a hook, unload it or keep the body above `plugin_max_body_size`. gRPC-Web requests stay buffered. When such a buffered HTTP/1.1 request carries `Expect: 100-continue`, the proxy answers `100 Continue` itself (it must read the body before forwarding anything), still forwards the `Expect` header, and relays any upstream 100 too, so the client may see two; the send message then has `metadata.http_anomaly_proxy_continue` and its raw bytes are the client's bytes only. HTTP/2 request and response bodies follow the same rules and hooks: a streamed HTTP/2 body is forwarded DATA frame by DATA frame as it arrives, trailers included, and a body a rule or hook needs whole is read whole first. gRPC bodies are forwarded message by message by their own layer. A buffered body is held in memory up to `body_spill_threshold`, then in a temp file under `body_spill_dir`. A streamed response's flow is recorded once its body ended; until then the stream stays `active` and has no receive message. Likewise a streamed request: until its body ended the stream is `active` with no send message, and a `url_pattern` filter (which matches the recorded request) does not find it yet. Over HTTP/1.x, a streamed request the client cut mid-body (closed or reset the connection) is forwarded as far as it was sent, the upstream connection is half-closed, the send message keeps the partial body with `metadata.http_anomaly_truncated_body`, and the stream ends `complete` only when a complete response still reached the client (otherwise `error`). An HTTP/1.x upstream that answers before the request body was fully sent (for example a 413) and then closes or resets the connection still has its response delivered and recorded, and the stream ends `complete` (`error` when it closed without answering). If that early response carries `Connection: close` (or is HTTP/1.0 without keep-alive) while a streamed request body is still uploading, the proxy stops forwarding the body once the response reached the client and then closes the client connection; an early response that keeps the connection open lets the rest of the body through. Over HTTP/1.x, a streamed request the proxy refuses (target scope, safety filter — a plugin hook never sees a streamed request) is answered without reading its body, and the client connection is then closed. Over HTTP/1.x, a streamed response the upstream cut mid-body reaches the client as far as it was sent, the client connection is closed, the flow keeps the partial body with `metadata.http_anomaly_truncated_body` (set when the upstream closed or reset the connection), and the stream ends in `state: "error"`. Over HTTP/2 a streamed response the upstream reset (RST_STREAM) mid-body reaches the client as far as it was sent and is then reset with the upstream's own error code; a streamed request the client reset mid-body is reset toward the upstream (CANCEL); both flows keep the partial body with `metadata.http_anomaly_truncated_body` and the stream ends in `state: "error"`. An HTTP/2 response buffered because a rule or hook needs it whole, cut by the upstream before its end (a reset with any code, or the connection closing), is not delivered: the client gets only a reset (the upstream's code, or CANCEL when it closed or reset with NO_ERROR); the receive message keeps the partial body with `metadata.http_anomaly_truncated_body` and the stream ends in `state: "error"`. `resend_http` to such an upstream over HTTP/2 returns the partial response. An HTTP/2 upload the proxy refuses is answered without reading its body and the request stream is then reset with NO_ERROR (the response stays valid). An HTTP/2 upstream that answers a streamed upload early (for example a 413) and then resets the request stream with NO_ERROR stops the upload: the proxy reads no more of the client's body after its next DATA, delivers the response, resets the client's request stream with NO_ERROR, and the stream ends `complete` with the send message holding the bytes read.
- **`max_body_size`**: a buffered body larger than `max_body_size` is not forwarded. A buffered response fails and its flow ends in `state: "error"`; an HTTP/1.x buffered request (one a rule or hook above needs whole) is answered `413 Content Too Large` with `Connection: close`, is not forwarded, and is recorded as an `error` stream with `failure_reason: "request_body_too_large"`, `tags.phase = "body"`, `tags.closed_by = "proxy"` and `tags.wrote_response`; its send message keeps the header section and the leading `max_body_size` body bytes (`body_truncated: true`, `metadata.http_anomaly_body_too_large = "max_body_size=N"`, plus `metadata.http_anomaly_raw_body_truncated` when the raw capture was cut), and its receive message is the 413 (`metadata.proxy_generated = "true"`). No further request on that connection is read. An HTTP/2 buffered request over the limit (gRPC-Web included) is refused the same way: the proxy answers `413` (`content-type: text/plain; charset=utf-8`, body `request body too large`), resets the request stream with `NO_ERROR`, sends nothing upstream, and records an `error` stream with `failure_reason: "request_body_too_large"`, `tags.phase = "body"`, `tags.closed_by = "proxy"` and `tags.wrote_response`; its send message keeps the head and the leading `max_body_size` body bytes (`metadata.http_anomaly_body_too_large = "max_body_size=N"`, raw bytes = every DATA byte received), and its receive message is the 413 (`metadata.synthetic = "true"`; not recorded when the 413 could not be written, `tags.wrote_response = "false"`, and the stream is then reset with `INTERNAL_ERROR`). A streamed request or response body is not limited by it.
- **`max_record_body_size`**: a forwarded body (buffered within `max_body_size`, or streamed) is forwarded in full even when it is larger than this limit; only the recorded copy is cut. The recording keeps the leading bytes, the message carries `body_truncated: true`, and when the recorded raw bytes are cut too, `metadata.http_anomaly_raw_body_truncated` is set. It applies to traffic through the proxy listeners; the copies `resend_*` / `fuzz_*` record keep the 254 MiB default. The same limit bounds the payload bytes recorded across a stream's HTTP/2 `h2-frame` overlay rows (`filter.wire_level: "h2-frame"`), separately per stream and direction: the DATA frame that crosses it keeps its leading bytes and gets `metadata.http_anomaly_raw_body_truncated`, later DATA frames in that direction get no `h2-frame` row (the frames are still forwarded), and the stream gets `tags.records_truncated = per_stream_cap_reached` — the tag also set when the per-stream row-count cap is reached. When the frames fill the limit exactly, no row is cut or marked: the later non-empty DATA frames simply get no `h2-frame` row, and the stream's `records_truncated` tag is the only signal. Memory cost: while a streamed request or response is forwarded, its recorded copies (the decoded body and its raw bytes) are each held in memory up to `body_spill_threshold` and then in a temp file under `body_spill_dir`, so a transfer costs about twice the threshold of memory however large this limit is. When the body ended, a spilled copy is read back into memory (up to this limit each) for the save and the temp file is removed; for a chunked HTTP/1.x response that happens before the last chunk reaches the client. If the temp file cannot be written, the body is still forwarded in full; the recording keeps the bytes held so far with `body_truncated: true` and a `metadata.http_anomaly_raw_body_truncated` note ending in `(body spill write failed)`, and a WARN is logged.
- **`plugin_max_body_size`**: a hook is not called for a message whose body is larger than this (or is streamed); the message continues unchanged, and the skip is counted in `plugin_introspect`'s fail-open stats. A plugin never sees a truncated body.
- **`http_anomaly_raw_body_truncated`** marks any cut in the recorded raw bytes: the record limit above, or the HTTP/1.x raw capture limit (the wire bytes of a body, chunk framing included, can exceed `max_body_size` even when the decoded body does not). In every case the leading bytes are kept.

### ca_cert
Get the CA certificate PEM, metadata, and persistence state. No additional parameters.

Returns: pem, fingerprint, subject, not_after, persisted, cert_path, install_hint.

- **persisted** (boolean): Whether the CA certificate is saved to disk.
- **cert_path** (string): File path of the persisted CA certificate (empty if ephemeral).
- **install_hint** (string): Guidance for installing the CA certificate into the trust store (empty if ephemeral).

### intercept_queue
List intercepted requests, responses, and WebSocket frames currently waiting in the intercept queue.

Supports `limit` for limiting the number of returned items.

Each item has a `protocol` field (`"http"` or `"websocket"`) and a `phase` field (`"request"`, `"response"`, or `"websocket_frame"`).

Returns for HTTP items: `items[]` (id, phase, protocol, method, url, status_code, headers, body, body_encoding, timestamp, matched_rules), `count`.

Returns for WebSocket items: `items[]` (id, phase, protocol, opcode, direction, flow_id, upgrade_url, sequence, body, body_encoding, timestamp, matched_rules), `count`.

## Usage Examples

### List all flows
```json
// query
{"resource": "flows"}
```

### Filter flows by protocol
```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "ws"}
}
```

### Filter gRPC flows
```json
// query
{
  "resource": "flows",
  "filter": {"protocol": "grpc"}
}
```

### Filter flows by method and URL
```json
// query
{
  "resource": "flows",
  "filter": {"method": "POST", "url_pattern": "/api/login"},
  "limit": 10
}
```

### Filter flows by state (e.g. active or error)
```json
// query
{
  "resource": "flows",
  "filter": {"state": "error"}
}
```

### Filter flows by connection ID
```json
// query
{
  "resource": "flows",
  "filter": {"conn_id": "abc-conn-123"}
}
```

### Filter flows by listener
```json
// query
{
  "resource": "flows",
  "filter": {"listener_name": "worker-a"}
}
```

### Filter flows by host
```json
// query
{
  "resource": "flows",
  "filter": {"host": "example.com"}
}
```

### Filter flows by scheme (TLS flows)
```json
// query
{
  "resource": "flows",
  "filter": {"scheme": "https"}
}
```

### Filter blocked flows
```json
// query
{
  "resource": "flows",
  "filter": {"blocked_by": "intercept_drop"}
}
```

### Get flow details
```json
// query
{"resource": "flow", "id": "abc-123"}
```

### Get flow messages with pagination
```json
// query
{"resource": "messages", "id": "abc-123", "limit": 20, "offset": 0}
```

### Filter messages by direction (send only)
```json
// query
{
  "resource": "messages",
  "id": "abc-123",
  "filter": {"direction": "send"},
  "limit": 50
}
```

### Check proxy status
```json
// query
{"resource": "status"}
```

### Get current config
```json
// query
{"resource": "config"}
```

### Export CA certificate
```json
// query
{"resource": "ca_cert"}
```

### List intercepted requests
```json
// query
{"resource": "intercept_queue"}
```

### List intercepted requests with limit
```json
// query
{"resource": "intercept_queue", "limit": 5}
```

### macros
List all stored macro definitions with summary information.

Returns: `macros[]` (name, description, step_count, created_at, updated_at), `count`.

### macro
Get full details of a single macro definition including all steps, extraction rules, and guards.

Requires: `id` (macro name).

Returns: name, description, steps[], initial_vars, timeout_ms, created_at, updated_at.

### List all macros
```json
// query
{"resource": "macros"}
```

### Get macro details
```json
// query
{"resource": "macro", "id": "auth-flow"}
```

### fuzz_jobs
List fuzz jobs with optional filtering by status and tag.

Supports `filter.status`, `filter.tag`, `fields`, `limit`, and `offset`.

Returns: `jobs[]` (id, flow_id, status, tag, total, completed_count, error_count, created_at, completed_at), `count`, `total`.

### fuzz_results
Get results for a specific fuzz job with filtering, sorting, pagination, aggregate statistics, and outlier detection.

Requires: `fuzz_id` (fuzz job ID). Supports `filter.status_code`, `filter.body_contains`, `filter.outliers_only`, `fields`, `sort_by`, `limit`, and `offset`.

`filter.body_contains` searches every receive flow of the result's stream, raw and Content-Encoding-decoded (gzip / deflate / br / zstd), so a payload reflected in a compressed response is found. When it is set, `total`, `summary`, and `outliers_only` are all computed over the body-matched results.

The match runs against the recorded bytes (raw and decoded) **before** Output Filter masking, so a `body_contains` hit can confirm content that `query` output shows masked; the masking applies only to returned data, not to the filter predicate.

Cost: with `body_contains`, every candidate's receive bodies are read and decoded (up to 16 MiB each) on every call, including each page of a paginated listing. Narrow the candidate set with `filter.status_code` where possible.

The `summary` includes:
- **total_results**: Total number of matching results.
- **statistics**: Aggregate statistics with `status_code_distribution` (map of status code to count), `body_length` and `timing_ms` distributions (each with `min`, `max`, `median`, `stddev`).
- **outliers**: Result IDs that deviate from the baseline:
  - `by_status_code`: Results with a status code different from the most frequent one.
  - `by_body_length`: Results with body length outside median +/- 2 standard deviations.
  - `by_timing`: Results with timing outside median +/- 2 standard deviations.

Use `filter.outliers_only: true` to return only outlier results.

Returns: `results[]` (id, fuzz_id, index, flow_id, payloads, status_code, response_length, duration_ms, error), `count`, `total`, `summary` (total_results, statistics, outliers).

### List fuzz jobs
```json
// query
{"resource": "fuzz_jobs"}
```

### List running fuzz jobs
```json
// query
{"resource": "fuzz_jobs", "filter": {"status": "running"}}
```

### Get fuzz results with filtering
```json
// query
{
  "resource": "fuzz_results",
  "fuzz_id": "fuzz-789",
  "filter": {"status_code": 200, "body_contains": "admin"},
  "fields": ["index", "flow_id", "payloads", "status_code", "duration_ms"],
  "sort_by": "status_code",
  "limit": 50,
  "offset": 0
}
```

### Get fuzz results with aggregate statistics and outliers
```json
// query
{
  "resource": "fuzz_results",
  "fuzz_id": "fuzz-789"
}
```

### Get only outlier fuzz results
```json
// query
{
  "resource": "fuzz_results",
  "fuzz_id": "fuzz-789",
  "filter": {"outliers_only": true}
}
```
