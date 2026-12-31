# Fuzz

The Fuzz page ("Fuzz testing jobs and campaigns.") lets you start fuzz campaigns over HTTP, WebSocket, gRPC and raw TCP, list their jobs, and analyze the results. A campaign runs through the matching typed MCP tool: `fuzz_http`, `fuzz_ws`, `fuzz_grpc`, or `fuzz_raw`.

![Fuzz](images/webui_fuzzer.png)

## Tabs

The page has two tabs:

- **Jobs** -- List of fuzz jobs with their status
- **New Campaign** -- Form for starting a new fuzz campaign

## Jobs list

The Jobs tab displays a paginated table of fuzz jobs:

| Column | Description |
|--------|-------------|
| **ID** | First 8 characters of the fuzz job ID |
| **Flow** | First 8 characters of the base flow ID |
| **Status** | Color-coded badge: running (blue), completed (green), paused (yellow), cancelled/error (red) |
| **Progress** | Visual progress bar with count and percentage (e.g., "150/500 (30%)") |
| **Errors** | Error count, highlighted in red when non-zero |
| **Tag** | Optional campaign tag |
| **Created** | Creation timestamp |

With no jobs, the tab shows "No fuzz jobs found." Below the table, **Prev** / **Next** and a **Rows** selector (25, 50, 100) page through the list.

### Toolbar

The toolbar provides:

- **Status filter** -- Dropdown to filter by job status (All statuses, running, completed, paused, cancelled, error)
- **Tag filter** -- Text input to filter by tag
- **Refresh** -- Manual refresh button
- **Auto** -- Polling interval selector (Off, 1s, 2s, 5s). Default is 2 seconds.

Click any job row to navigate to the results page for that campaign.

## Creating a campaign

The **New Campaign** tab is a single form. What each field means for the tool is described in the topic of the matching tool ([fuzz_http](../help/fuzz_http.md), [fuzz_ws](../help/fuzz_ws.md), [fuzz_grpc](../help/fuzz_grpc.md), [fuzz_raw](../help/fuzz_raw.md)).

### Protocol

- **Target Protocol** -- HTTP / HTTPS / HTTP-2, WebSocket, gRPC, or Raw TCP. The rest of the form changes with this choice
- **Tag (optional)** -- Label for the campaign
- **Timeout (ms)** -- Per-variant timeout (placeholder `30000`)

### Base Flow (optional)

**Flow ID** of a recorded flow to seed the base request. Leave it empty to build the base request from the fields below alone.

### Base request

The section depends on the target protocol:

- **HTTP Base** -- Method, Scheme, Authority, Path, Raw Query; **Headers**; **Body** with **Body Encoding**
- **WebSocket Base** -- Target Addr, Scheme, Path, Raw Query; **Frame** with Opcode, Payload Encoding, Payload, Close Code and Close Reason
- **gRPC Base** -- Target Addr, Scheme, Service, Method, grpc-encoding; **Metadata**; **Request Message (messages[0])** with Encoding and payload
- **Raw TCP Base** -- Target Addr, SNI, **Use TLS**; **Override Bytes** with Encoding

### Payload Positions

Each position says where to inject payloads and which payloads to use. Click **Add Position** to add more, and **Remove** on a position to delete it (shown when there is more than one). Above the list, a help line gives the path syntax for the selected protocol (for example `method | scheme | authority | path | raw_query | body | headers[N].name | headers[N].value` for HTTP). Each position has:

- **Path** -- Where to inject (e.g., `path` or `headers[0].value`)
- **Encoding** -- How the payloads are encoded
- **Payloads (one per line)** -- The values to inject

### Stop Condition

One checkbox, depending on the protocol:

- HTTP: **Stop on first 5xx response**
- WebSocket: **Stop on first Close frame from upstream**
- gRPC: **Stop on first non-OK gRPC status**
- Raw TCP: **Stop on first failure (network error, timeout, or pipeline drop)**

### Starting the campaign

Click **Start Fuzz Campaign**. The button reads "Running..." until the tool call returns, which is when every variant has been sent. A toast then reports the result (for example "fuzz_http: 48/50 variants"), and the page switches to the Jobs tab.

## Results page

Click a job row to navigate to the results page (`/fuzz/{id}`), titled "Fuzz Results" with the short job ID and a **Back** button.

### Job stats

The top of the results page shows:

- **Status** -- Current job status badge
- **Progress** -- Visual progress bar with percentage
- **Errors** -- Error count
- **Avg Duration** -- Average response time across all results
- **Status Distribution** -- Breakdown of response status codes (e.g., "200: 450, 404: 30, 500: 20")
- **Tag** -- Campaign tag if set

### Results table

A filterable, paginated table shows individual fuzz results:

| Column | Description |
|--------|-------------|
| **#** | Result index number |
| **Status** | Response status code, color-coded |
| **Length** | Response body length |
| **Duration** | Response time |
| **Payloads** | Key-value pairs showing which payload was used at each position |
| **Error** | Error message if the request failed (truncated to 40 characters) |

Below the table, **Prev** / **Next** and a **Rows** selector (25, 50, 100) page through the results.

### Filtering and sorting

- **Status code** -- Filter by specific status code
- **Body contains** -- Search within response bodies
- **Outliers only** -- Show only the results marked as outliers
- **Sort** -- Default, Status Code, Duration, or Body Length
- **Refresh** -- Reload the results

Results refresh every 2 seconds while the job is active and stop polling once it has finished.

### Result detail panel

Click a result row to open the **Result #N** panel (**Close** hides it), showing:

- **Payloads** -- Full payload key-value pairs used for this request
- **Error** -- Full error message if applicable
- **Response Headers** -- Complete response header listing
- **Response Body** -- Full response body with content-type-aware syntax highlighting

## Related pages

- [fuzz_http](../help/fuzz_http.md), [fuzz_ws](../help/fuzz_ws.md), [fuzz_grpc](../help/fuzz_grpc.md), [fuzz_raw](../help/fuzz_raw.md) -- typed per-protocol fuzz MCP tools
