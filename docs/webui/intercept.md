# Intercept

The Intercept page ("Intercepted items waiting for review.") lets you review, modify, and control the requests, responses, WebSocket frames and other messages held by your intercept rules. It operates as a queue where you can inspect each held item and decide what to do with it.

![Intercept](images/webui_intercept.png)

## Tabs

The page has two tabs:

- **Queue** -- Shows held items waiting for your action
- **Rules** -- Explains where intercept rules are managed

The page title carries a badge with the current queue count, highlighted in yellow when items are pending.

## Intercept queue

The Queue tab displays a table of all currently held items. The queue polls every second while items are pending and backs off to every 5 seconds while it is empty. Polling pauses entirely while the browser tab is hidden and refreshes immediately when you return to it. Each row shows:

| Column | Description |
|--------|-------------|
| **ID** | First 8 characters of the intercept entry ID |
| **Kind** | Color-coded badge for the kind of held item (see below) |
| **Method / Status** | HTTP method (requests), status code (responses), opcode and an arrow for the direction (WebSocket frames), `status N` (gRPC end), or a direction arrow (other kinds) |
| **Target** | Authority, path and query for requests; `service/method` for gRPC start and data; `[Flow <id>]` for the rest |
| **Rules** | Badges showing which intercept rules matched this item |
| **Time** | Time the item was held |

### Kind column

| Kind | Held item |
|------|-----------|
| `Request` (blue) | HTTP request before it is sent to the upstream server |
| `Response` (green) | HTTP response from the upstream server, before it is returned to the client |
| `WS Frame` (yellow) | A WebSocket frame |
| `gRPC Start`, `gRPC Data`, `gRPC End` | A gRPC stream's start, a message, or its end |
| `SSE Event` | A Server-Sent Events event |
| `Raw` | A chunk of a raw TCP stream |
| `Unknown` | Anything else |

When the queue is empty, the tab shows "No intercepted requests" and a prompt to configure intercept rules.

## Working with held items

Click a row in the queue to select it. The detail panel opens below the queue table. Its header repeats the kind, method or status and target, and holds the action buttons; the body shows editable fields for the item's kind.

### Request editing

When the selected item is a **request**, the detail panel provides:

- **Method** -- Free-text input with suggestions for the common methods
- **Scheme**, **Authority** -- Text inputs for the request's scheme and authority
- **Path** and **Raw query** -- Text inputs; the query is entered without the leading `?`
- **Headers** -- Key-value editor where you can:
    - Edit existing header names and values
    - Remove headers with the **x** button
    - Add new headers with **+ Add Header**
- **Body** -- Textarea for editing the request body. The title reads **Body (base64)** when the held body is binary and shown as base64

### Response editing

When the selected item is a **response**, the detail panel shows:

- **Status** -- Number input with suggestions for common status codes
- **Reason phrase (HTTP/1.x)** -- Text input for the status line's reason phrase
- **Headers** -- Key-value editor for response headers (same add/edit/remove controls as request headers)
- **Body** -- Textarea for editing the response body

### WebSocket frame editing

When the selected item is a **WS Frame**, the detail panel shows read-only metadata and an editable payload:

- **Opcode** -- Frame opcode badge (e.g., `text`, `binary`)
- **FIN** -- `1` or `0`
- **Direction** -- `Client → Server` or `Server → Client`
- **Flow** -- The WebSocket flow this frame belongs to
- **Payload** -- Textarea for editing the frame payload (**Payload (base64)** for binary payloads)

### Raw TCP editing

When the selected item is a **Raw** chunk, the detail panel shows the raw bytes editor instead of fields. Its title shows the payload size ("(N bytes)"), and it has two sub-modes:

- **Hex** -- A hex dump editor showing offset, hex values, and ASCII representation. You can edit the hex values directly. Changes are parsed back to bytes when you click away from the editor (on blur); a malformed dump shows "Invalid hex dump format".
- **Text** -- A plain text editor that interprets the raw bytes as UTF-8 text.

The editor has performance-related limits:

| Threshold | Behavior |
|-----------|----------|
| > 64 KB | A warning is shown that hex editing may be slow |
| > 1 MB | Hex editor is disabled; you must use the Text sub-mode instead |

### gRPC, SSE and other holds

gRPC, SSE and unknown holds are shown as read-only JSON under "Held item (read-only; Modify & Forward is not available for this hold type)". For these items **Modify & Forward** is disabled; use **Release** or **Drop**.

### Masked content warning

When the Output Filter has rules (see [Security](security.md#safety-filter)), the held item you see may contain masked values such as `[MASKED:...]`. If the item you are about to send carries headers, a body, a payload or bytes, the detail panel shows a warning: the values are sent exactly as shown in the editor, masked text included, so check them before forwarding. The Output Filter itself only changes what the Web UI and other MCP clients see; see [security](../help/security.md#safetyfilter-output-filter).

### Actions

Three action buttons appear in the detail header. While an action is in flight, all three buttons are disabled so a double click can't act on the same item twice; after the action completes, the selection is cleared once the queue has been refetched. A toast confirms the action ("Request released", "Request modified and forwarded", "Request dropped", with the item's kind).

- **Release** -- Forwards the held item as it is, without applying any of your edits.
- **Modify & Forward** -- Sends the fields you changed and forwards the modified item. Fields you did not change keep their held values. When you change the headers, the whole header list is sent in the order shown in the editor, as a replacement for the held list.
- **Drop** -- Discards the held item.

What the proxy does with each action, per protocol, is described in [intercept](../help/intercept.md#actions).

## Rules tab

The Rules tab explains that intercept rules are managed through the MCP `configure` tool and that the config query does not return individual rule details.

> [!TIP]
> On the [Settings](settings.md#intercept-rules) page, the **Intercept Rules** tab adds rules and enables, disables or removes a rule by its Rule ID.

## Related pages

- [intercept tool](../help/intercept.md) -- intercept rules and the MCP tool reference
- [Settings: Intercept Rules](settings.md#intercept-rules) -- Add, enable, disable and remove intercept rules
