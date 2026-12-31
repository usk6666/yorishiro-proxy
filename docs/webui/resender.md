# Resend

The Resend page lets you edit and resend captured flows over HTTP, WebSocket, gRPC, and raw TCP. Each send goes through the matching typed MCP tool: `resend_http`, `resend_ws`, `resend_grpc`, or `resend_raw` (the HTTP **Raw** editor and TCP Replay also use `resend_raw`).

![Resend](images/webui_resender.png)

## Loading a flow

To start resending, you need to load a captured flow:

1. Enter a flow ID in the "Enter flow ID..." field, or click **Resend** on a flow's [detail page](flows.md#flow-detail-view), which opens `/resend/{id}`
2. Click **Load** (or press Enter)

The editor populates with the flow's request data. The interface adapts to the flow's protocol: WebSocket flows show a frame editor, gRPC and gRPC-Web flows a gRPC editor, raw TCP flows a TCP editor, and every other flow the HTTP editor. Sending from the HTTP editor is only possible for HTTP flows; for any other protocol, **Send** shows an "Unsupported protocol for HTTP resend" error.

The panel header shows badges for the loaded flow: the first 8 characters of its ID, and the HTTP version (`RAW` in the Raw editor), `WebSocket`, the gRPC protocol, or `TCP`.

Two page mode tabs sit at the top of the page:

- **Resend** -- The editor described on this page
- **Compare** -- Shown as "Response Comparison (suspended)"; the view is disabled. To compare a response with the original, use the **Diff** tab of the HTTP response viewer

## HTTP mode

When you load an HTTP flow, the editor presents a split-panel layout with the **Request** editor on the left and the **Response** viewer on the right.

### Editor modes

Two editor mode tabs let you switch between:

- **Structured** -- Form-based editor with separate fields for method, URL, headers, and body
- **Raw** -- Full raw HTTP message editor for direct text editing

For HTTP/2 flows, the Raw editor reconstructs an HTTP/1.1 representation and shows a notice that header casing and order may differ from the original.

### Structured editor

The structured editor provides:

#### Method and URL

A dropdown for the HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS) and a text input for the URL.

#### Tag

An optional tag field to label the resent request for later identification.

#### Request tabs

Three tabs organize the request editing:

- **Headers** -- Key-value editor for request headers. Add, modify, or remove individual headers.
- **Body** -- Textarea for the request body content.
- **Body Patches** -- Patch editor for applying targeted modifications to the request body without rewriting it entirely. See [Body Patches](#body-patches).

#### Body Patches

Each patch row has a mode selector, and the two modes are mutually exclusive:

| Mode | Fields | Description |
|------|--------|-------------|
| **JSON path + value** | JSON path (e.g., `$.path.to.field`), new value (JSON) | Replace the value at a JSON path |
| **Regex + replace** | Regex pattern, replace string | Replace every regex match in the body |

Switching modes clears the row's fields. A row with an empty `json_path` (or empty `regex` in regex mode) shows an inline validation error, and the **Send** button stays disabled until every row is valid.

#### Hooks

When macros are defined, a **Hooks (optional)** section appears in both the Structured and the Raw editor. It is marked as suspended and shown greyed out; its values are not sent. To run a macro around a resend, call the [`macro`](../help/macro.md) tool.

#### Actions

- **Send** -- Sends the request via `resend_http`. Disabled while any body patch is invalid
- **Default dry-run (suspended)** -- Disabled checkbox

### Raw editor

The raw editor provides:

- **Target address** -- `host:port` field (e.g., `example.com:443`)
- **TLS** -- Checkbox to enable TLS for the connection
- **Tag** -- Optional tag field
- **Raw HTTP text** -- Full editable HTTP message including request line, headers, and body
- **Send Raw** button, sent via `resend_raw`, with the disabled **Default dry-run (suspended)** checkbox

### Response viewer

The right panel displays the response after sending, with a status code badge (color-coded by class) and the duration in milliseconds. The Structured editor's response has three tabs:

- **Body** -- Response body with syntax highlighting
- **Headers** -- Response headers
- **Diff** -- Line-by-line comparison with the original flow's response

After a **Send Raw**, the panel shows the TCP response viewer instead (see [TCP response viewer](#tcp-response-viewer)). When no response is available yet, a placeholder message is shown.

## WebSocket mode

When you load a WebSocket flow, the **WebSocket Frame** editor sends a single frame through `resend_ws`:

- **Target** -- `host:port`. Optional; recovered from the flow when left blank
- **Scheme** -- `wss` or `ws`
- **Path** -- The upgrade path (e.g., `/ws/path`)
- **Opcode** -- `text`, `binary`, `ping`, `pong`, or `close`
- **FIN** -- Prefilled from the loaded flow's first client frame (`ws_fin` metadata), so a fragmented frame (FIN=0) is not silently resent as FIN=1
- **Compressed** -- Mark the frame as per-message-deflate (RFC 7692) compressed. Shown for `text` and `binary` only
- **Payload (text | base64)** -- Frame payload, with a selector for its encoding. It starts empty
- **Close frame** -- `close_code` (1000--4999) and `close_reason` fields, shown for `close` frames
- **Tag** -- Optional tag field

Click **Send**. The response panel shows the `stream_id`, the received frame's opcode, close details when the server closed, and the **Payload**.

## gRPC mode

When you load a gRPC or gRPC-Web flow, the **gRPC Request** editor sends a call through `resend_grpc`. gRPC flows always use this editor, never the Structured / Raw HTTP editor.

- **Target** -- `host:port`. Optional; recovered from the flow when left blank
- **Scheme** -- `https` or `http`
- **Service** -- Fully qualified service name (`package.Service`)
- **Method** -- Method name
- **Metadata** -- Key-value rows sent as request metadata
- **Message payload (text)** -- Plaintext message body
- **Tag** -- Optional tag field

Click **Send**. The response panel shows the `stream_id` and `status`, **Start metadata**, the received **Messages**, and **Trailers**, plus any warnings the tool returned.

## TCP mode

When you load a raw TCP flow, the **TCP Request** editor switches to TCP mode with a different set of controls.

### TCP mode tabs

- **Resend Raw** -- Resend raw bytes with optional patches
- **TCP Replay** -- Resend the recorded client bytes

### TCP controls

- **Target address** -- `host:port` for the TCP connection target
- **TLS** -- Checkbox to enable TLS
- **Tag** -- Optional tag field

### Resend Raw

In Resend Raw mode, two tabs are available:

- **Messages** -- Read-only list of the original TCP messages. Each row shows `#N`, `SEND` or `RECV`, the size in bytes, a content preview and the time
- **Raw Patches** -- Editor for applying byte-level patches to the raw TCP data before resending

Each raw patch row has a mode selector:

| Mode | Description |
|------|-------------|
| **Offset + Data (base64)** | Overwrite bytes at a byte offset with base64-encoded data |
| **Find/Replace (base64)** | Find and replace by base64-encoded bytes |
| **Find/Replace (text)** | Find and replace by plain text |

The offset field is validated as you type: it must be a non-negative integer, and an empty, fractional, or negative value shows an inline error and disables **Send Raw**. Only offset patches are sent to `resend_raw` (its `patches` parameter is offset-based); find/replace rows are kept in the editor but not applied.

Action: **Send Raw**, with the disabled **Default dry-run (suspended)** checkbox.

### TCP Replay

TCP Replay shows the message list and sends the flow's recorded send-direction bytes, joined into one payload, verbatim to the target address. No patching is applied. Click **Replay All** to send.

### TCP response viewer

The TCP response viewer shows the response with its byte count and duration, in three tabs: **Decoded**, **Hex Dump**, and **Raw (base64)**.

## Send History

Below the editor on the **Resend** tab, the **Send History** list shows resend operations recorded server-side, not just from the current browser session: it is backed by `query("flows")` filtered to `origin: "resend"`, so the list survives a browser reload and opening the WebUI on a different machine surfaces the same history. Each entry shows:

- Status code badge (`---` when there is no status, e.g. raw TCP)
- Protocol badge
- Method (`RAW` / `REPLAY` for raw sends, the opcode for WebSocket frames) and target URL or address
- Tag (if set)
- Duration
- Timestamp

Click an entry to open the corresponding flow on the [Flow detail](flows.md#flow-detail-view) page. The list shows 50 entries per page and pages server-side with **Prev** / **Next** buttons, so deep histories stay responsive.

## Related pages

- [resend_http](../help/resend_http.md), [resend_ws](../help/resend_ws.md), [resend_grpc](../help/resend_grpc.md), [resend_raw](../help/resend_raw.md) -- typed per-protocol resend MCP tools
