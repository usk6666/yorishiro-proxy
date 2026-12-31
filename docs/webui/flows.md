# Flows

The Flows page is the primary interface for browsing captured network traffic. It displays the flows of every protocol -- HTTP/1.x, HTTP/2, gRPC, gRPC-Web, WebSocket, SSE, raw TCP and TLS handshakes -- in a paginated, filterable table.

![Flows](images/webui_flows.png)

## Flow list

The main table shows one row per captured flow with the following columns:

| Column | Description |
|--------|-------------|
| **ID** | First 8 characters of the flow's unique identifier |
| **Protocol** | Color-coded protocol badge (`http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake`), followed by a badge with the wire HTTP version (such as `h2`) and an `SSE` badge for event streams |
| **State** | `active`, `complete`, or `error` |
| **Method** | HTTP method (GET, POST, etc.) or blank for non-HTTP protocols |
| **URL** | Full request URL |
| **Status** | HTTP response status code, color-coded by class (2xx/3xx/4xx/5xx) |
| **Messages** | Message count |
| **Duration** | Request-response round-trip time |
| **Time** | Timestamp when the flow was captured |

Click any row to navigate to the flow detail view. With no flows, the table area shows "No flows captured yet."

## Filtering

Click the **Filters** button in the toolbar to reveal the filter panel. You can filter by:

- **Protocol** -- Radio buttons for All, `http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake`
- **HTTP Version** -- Dropdown for `h2`, `h2c`, `http/1.1`, `http/1.0`. HTTP/2 flows have the protocol `http`, so this is how you narrow to them
- **Method** -- Dropdown for GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS
- **Status** -- Dropdown for 200 OK, 301 Redirect, 400 Bad Request, 500 Server Error
- **Flow State** -- Dropdown for active, complete, or error
- **Scheme** -- Dropdown for `https`, `http`, `tcp`
- **Blocked By** -- Dropdown for `target_scope`, `intercept_drop`, `intercept_cancelled`, `rate_limit`, `safety_filter`, `budget`, `capacity`, `plugin`
- **Host** -- Text input to filter by target hostname (debounced)
- **URL Pattern** -- Text input with debounced search (300ms delay)
- **Tag** -- Exact match on the tag a resend or fuzz run gave the flow

Filters are applied in combination. When any filter changes -- dropdowns and radio buttons as well as text inputs -- the pagination resets to page 1 and the selection is cleared. Other filters of the [query](../help/query.md) tool are not in the panel.

### Connection filter

**Flows on this connection** on a flow's detail page opens the list filtered to that flow's client connection. The filter shows as a "Connection: <id>" chip above the table, even while the filter panel is closed; click its **×** to remove it.

## Auto-refresh

The flow list supports configurable auto-refresh polling. Use the **Auto** dropdown in the toolbar to set the polling interval:

- Off (manual refresh only)
- 1s, 2s, 5s, or 10s

The default polling interval is 2 seconds. You can also click **Refresh** to manually reload the list.

## Sorting

Click the **Duration** or **Time** column headers to sort the flow list by that field. Click again to clear the sort. A downward arrow indicator appears next to the active sort column.

## Selecting flows

Each row has a checkbox for multi-select. Use the header checkbox to toggle select-all for the current page. When flows are selected, a bulk actions bar appears with the following options:

- **Export HAR** -- Export selected flows as a HAR file
- **Delete** -- Delete selected flows (with confirmation dialog)
- **Clear** -- Clear the selection

## Flow detail view

Clicking a flow row navigates to the detail page (`/flows/{id}`). Its header has **← Flows** to return to the list, the title "Flow Detail" with the short flow ID, the method and URL, and these buttons:

- **Resend** -- Open the flow in the [Resend](resender.md) page (`/resend/{id}`)
- **Copy as cURL** -- Copy a cURL command that reproduces the request
- **Export HAR** -- Download the flow as a single-entry HAR file
- **Delete** -- Delete the flow (with confirmation dialog)
- **Refresh** -- Reload the flow

Below the header, a metadata row shows **Protocol**, **HTTP version**, **Status**, **Duration**, **Timing**, **Timestamp**, **State**, **Blocked By** and **Messages** (each when it applies), and **Connection** with the client connection ID and a **Flows on this connection** link. Then come any **Anomalies** detected while parsing, the flow's tags, a protocol summary, and the **Client**, **Server**, **TLS** and **ALPN** of the connection.

The rest of the page depends on the protocol, as described below.

### Request and response panels

HTTP flows -- and the HTTP side of WebSocket, gRPC, gRPC-Web and SSE flows -- show a **Request** and a **Response** panel, each with **Headers** and **Body** tabs, plus a **Raw** tab when raw bytes were recorded. HTTP/2 pseudo-headers are not listed in the Headers tab: their values are in the method, URL and status.

The body viewer offers the modes that fit the content: **Raw**, **Pretty** (JSON), **Hex**, and **Preview** (images). When the body was decoded from a `Content-Encoding`, a **Decoded** / **Original** toggle switches between the decoded body and the wire bytes, and a decode anomaly is shown as a warning. When a body was truncated at recording time, the viewer shows "Body was truncated. The full content may not be shown." instead of presenting the partial body as complete.

When a flow has no response, the Response panel shows a **No Response** badge and the reason: still active, ended with an error, dropped by an intercept rule, dropped by a plugin, or held by an intercept rule when the connection or proxy went away.

When an intercept or transform modified the request or response, the page shows **Request Modification (Original vs Modified)** or **Response Modification (Original vs Modified)** with the original and the modified version side by side.

### Raw tab

The **Raw** tab shows the wire-observed bytes as captured on the network. Toggle between **Hex** and **Text** display modes. Hex mode shows a standard hex dump with offset, hex values, and ASCII representation, and stops after the first 8 KB with a note of how many bytes were left out.

### WebSocket messages

For WebSocket flows, a **Messages** section lists the frames above the request and response panels. Each frame row displays:

- **Sequence number** -- `#1`, `#2`, etc.
- **Direction arrow** -- green upward arrow for send (client-to-server), blue downward arrow for receive (server-to-client)
- **Opcode badge** -- color-coded by frame type:

    | Opcode | Badge color |
    |--------|-------------|
    | Text | Green (success) |
    | Binary | Blue (info) |
    | Close | Red (danger) |
    | Ping | Yellow (warning) |
    | Pong | Yellow (warning) |

- **Size** -- human-readable byte size
- **Timestamp** -- time with millisecond precision
- **Content preview** -- truncated payload preview

Click a message row to expand its detail panel, which provides:

- **Binary messages** -- Toggle between **Hex** dump and **Base64** display modes
- **Text messages** -- Automatic JSON detection with **Pretty** / **Raw** toggle for JSON payloads
- **Close frames** -- **Status Code** with its description (e.g., `1000 (Normal Closure)`) and the **Reason** text
- **Metadata** -- All frame metadata (opcode, masked, fin, etc.) displayed as key-value pairs

### gRPC and gRPC-Web

gRPC flows show a **gRPC Details** panel (**gRPC-Web Details** for gRPC-Web) with the service and method, **gRPC Status**, **Status Name**, **Encoding** and **Trailers**, a **gRPC Metadata** table, and the **Protobuf Payload** of the request and response body. A **Messages** section lists the messages with their direction (`SEND` / `RECV`), service, method, content, time and status.

### SSE

SSE flows show an **SSE Events** section listing each event. When no event was recorded, the section says the response body was streamed directly to the client and only the upgrade headers are available.

### Raw TCP and TLS handshake

Raw TCP flows and other flows without an L7 view (such as `tls-handshake`) show a **Messages** list and two panels, **Send (Raw Bytes)** and **Receive (Raw Bytes)**, with the same Hex / Text viewer as the Raw tab.

### Message lists

Message lists show 50 messages per page. Click a row to expand its metadata, headers, body and raw bytes. Below the list, "Showing N--M of T" and **Prev** / **Next** move between pages.

### Export from the detail view

**Copy as cURL** and **Export HAR** both drop HTTP/2 pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`, `:status`, matched case-insensitively) from the header list. The method, URL, and status come from the flow's top-level fields instead. HAR entries report `httpVersion` as `HTTP/1.1` or `HTTP/1.0` for HTTP/1.x and as the recorded version (for example `h2` or `h2c`) for HTTP/2.

## Exporting flows

The toolbar provides two export options:

- **Export JSONL** -- Asks the server to export all flows as JSONL. See [manage](../help/manage.md#export_flows) for where the file is written
- **Export HAR** -- Downloads selected flows (or all visible flows if none selected) as a HAR file directly in the browser

## Importing flows

Click **Import** to open the import dialog. It imports a JSONL file stored on the server:

1. Enter the **File path**. See [manage](../help/manage.md#file-paths-output_path--input_path) for which paths the server accepts
2. Choose a **Conflict policy**:
    - **Skip (keep existing)** -- Keep existing flows when IDs conflict
    - **Replace (overwrite existing)** -- Overwrite existing flows
3. Click **Import**

The dialog displays import results including counts of imported, skipped, and errored entries.

## Pagination

Below the table, pagination controls let you:

- Navigate between pages with **Prev** / **Next** buttons
- See the current page position (e.g., "1 / 5")
- Change the number of rows per page (25, 50, or 100)
- See the total flow count and current range

## Related pages

- [Concepts: Flows](../help/flows.md) -- Understanding the flow data model
- [Flow export & import](../help/manage.md) -- Detailed export/import documentation
- [query tool](../help/query.md) -- MCP tool used by this page
