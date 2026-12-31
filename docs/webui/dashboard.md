# Dashboard

The Dashboard page provides a real-time overview of proxy status, traffic statistics, and operational metrics. All widgets refresh every 5 seconds; **Refresh** in the page header reloads them at once.

![Dashboard](images/webui_dashboard.png)

## Summary cards

The top of the dashboard displays six summary cards:

### Proxy Status

Shows whether the proxy is **Running** or **Stopped**, along with the listener count and uptime when running.

### Active Connections

Displays the current number of active connections against the configured maximum (e.g., "12 / 1000 max").

### Total Flows

Shows the total count of captured flows across all protocols.

### Intercept Queue

Displays the number of items pending in the intercept queue. The count highlights in yellow when items are waiting.

### Running Fuzz Jobs

Shows the number of currently active fuzz campaigns. The count highlights in blue when jobs are running.

### Database Size

Displays the current size of the flow database (formatted as B, KB, MB, or GB).

## Listeners

When the proxy is running, the Listeners section shows each active listener with:

- Listener name and listen address
- Active connection count
- Uptime

## TCP Forwards

If TCP forward rules are configured, this section shows each mapping from the local port to the upstream target (e.g., `:3306 -> db.internal:3306`), followed by a badge with the forward's protocol (`auto` when none is set) and a `TLS` badge when the forward terminates TLS.

## Flows by Protocol

A horizontal bar chart breaks down captured flows by protocol, one color-coded bar with a count per row. The rows are the protocol names used in the Flows filter -- `http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake` -- plus `http (h2)` and `http (h2c)`, which count the HTTP/2 share of `http` (so they overlap the `http` row).

Only rows with at least one flow are shown. Before any flow is captured, the section shows "No flows captured yet."

## Diagnostic Budget

The Diagnostic Budget widget shows budget usage when budget limits are configured:

- **Requests** -- Requests used vs. maximum allowed, with a progress bar that changes color at 80% (warning) and 95% (danger), and the number remaining
- **Duration Limit** -- Maximum session duration if configured
- **Stopped** -- The stop reason, shown when the proxy has been stopped because the budget ran out

When no budget limits are set, the widget shows "No limit".

## Rate Limits

The Rate Limits widget displays the effective rate limiting configuration:

- **Global RPS** -- Maximum requests per second across all targets
- **Per-Host RPS** -- Maximum requests per second to any single host

When no rate limits are configured, the widget shows "No limit".

## Configuration

The Configuration section summarizes key proxy settings:

| Setting | Description |
|---------|-------------|
| Listen Address | Address the proxy is listening on |
| Upstream Proxy | Upstream proxy URL or "Direct" |
| Max Connections | Maximum concurrent connections |
| Peek Timeout | Protocol detection timeout (ms) |
| Request Timeout | Client request timeout |
| Client Idle Timeout | Idle timeout on client connections |
| CA Initialized | Whether the TLS CA certificate is ready |
| SOCKS5 | `Enabled` (with the authentication method) or `Disabled` |
| TLS Fingerprint | The TLS ClientHello profile, shown only when one is set |

## Safety Filter

When the configuration has a safety filter, the last section shows its **Status** (`Enabled` / `Disabled`) and the number of **Input Rules** and **Output Rules**. See [Security](security.md#safety-filter) for the rules themselves.

## Related pages

- [Settings](settings.md) -- Configure proxy settings
- [Security](security.md) -- Manage rate limits and budgets
