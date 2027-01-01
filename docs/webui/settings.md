# Settings

The Settings page shows "Proxy configuration and listener management." in a set of tabs. It reads the current state with the `query` tool (`config`, `status` and `ca_cert`) and applies changes with `configure`, `proxy_start`, `proxy_stop`, `grpc_schema` and `manage` (`regenerate_ca_cert`).

![Settings](images/webui_settings.png)

## Tabs

The page has 12 tabs, in this order:

| Tab | Description |
|-----|-------------|
| **Proxy** | Listener status, start and stop, and the Safety Filter summary |
| **Capture Scope** | Include and exclude rules for what is recorded |
| **TLS Passthrough** | Hosts that bypass MITM |
| **TCP Forwards** | Port forwarding mappings |
| **gRPC Schemas** | `.proto` schemas for schema-aware gRPC decode |
| **Intercept Rules** | Intercept rules and the intercept queue timeout |
| **Auto-Transform** | Automatic request and response modifications |
| **SOCKS5 Auth** | SOCKS5 authentication credentials |
| **TLS Fingerprint** | The upstream TLS ClientHello profile |
| **Client Certificate** | mTLS client certificate for upstream servers |
| **Connection** | Connection limits, timeouts and the per-listener upstream proxy |
| **CA Certificate** | The proxy's CA certificate |

## Proxy

The **Proxy Status** card shows a **Running** or **Stopped** badge with the number of listeners, active connections and flows. Below it, each running listener is listed with its name, listen address, active connection count and uptime, and a **Stop** button. With no listener running, the card shows "No active listeners".

- **Stop** asks for confirmation in a **Stop Listener** dialog before stopping that listener.
- **Stop All** appears while the proxy is running and stops every listener, after the same confirmation.
- **New Listener** opens the **Start New Listener** form (the button then reads **Cancel**).

The **Start New Listener** form has these fields:

- **Name** -- Optional listener name (placeholder `default`)
- **Listen Address** -- Address and port to bind (placeholder `127.0.0.1:8080`)
- The [upstream proxy editor](#upstream-proxy-editor) -- An optional upstream proxy for this listener

Click **Start** to start the listener with `proxy_start`. See the [proxy_start tool](../help/proxy_start.md).

When the configuration includes a Safety Filter, a **Safety Filter** card below shows its **Status** (Enabled or Disabled) and the number of **Input Rules** and **Output Rules**. The rules themselves are listed on the [Security](security.md#safety-filter) page.

### Upstream proxy editor

The **Start New Listener** form and the [Connection](#connection) tab use the same editor. A radio group switches between two modes:

- **Simple URL** -- One upstream proxy URL in **Upstream Proxy URL** (e.g., `http://host:port` or `socks5://host:port`)
- **Rotation template** -- A URL template expanded on each resolution, with a rotation policy:
    - **Rotation URL Template** -- e.g., `http://session-§__nonce§:pass@proxy:8080`. `§__nonce§` expands to a fresh UUID on each resolution; other `§var§` macros are also accepted
    - **Rotation Policy** -- When a new URL is resolved: **Per request**, **Per connection**, **Per target host** or **Sticky**

On save, a warning toast appears for a URL or template that does not start with `http://`, `https://` or `socks5://`, or for a rotation template that contains no `§var§` macro (every resolution then returns the same URL).

See [Upstream proxy](../help/upstream-proxy.md) for rotation semantics.

## Capture scope

Two cards, **Include Rules** and **Exclude Rules**, list the rules that decide which traffic is recorded. With no include rules the card reads "No include rules (all requests captured)".

Each card's **Add** button opens a form (**Add Include Rule** or **Add Exclude Rule**) with these fields. At least one field is required:

- **Hostname** -- e.g., `example.com` or `*.example.com`
- **URL Prefix** -- e.g., `/api/`
- **Method** -- e.g., `GET`

Click **Add** to save the rule, or **Cancel** to close the form. Each listed rule has a **Remove** button.

## TLS passthrough

The **TLS Passthrough Patterns** card lists the hosts whose connections bypass TLS interception (no MITM). The title shows the number of patterns. Use this for:

- Certificate-pinned applications
- Hosts you don't need to inspect
- Services that break under MITM

Type a pattern such as `pinned-service.com` or `*.googleapis.com` and click **Add** or press Enter. Each pattern has a **Remove** button.

## TCP forwards

The **TCP Forward Mappings** card lists the configured forwards; its title shows how many there are. **Add Forward** opens the **New TCP Forward** form:

- **Local Port** -- The port to listen on (1--65535)
- **Upstream Host** -- The target hostname (e.g., `db.example.com`)
- **Upstream Port** -- The target port (1--65535)
- **Protocol** -- Protocol hint for L7 parsing:

    | Value | Description |
    |-------|-------------|
    | `auto` | Peek-based protocol detection (default) |
    | `raw` | No L7 parsing, forward raw bytes |
    | `http` | Force HTTP/1.x parsing |
    | `http2` | Force HTTP/2 parsing |
    | `grpc` | Force gRPC parsing (over HTTP/2) |
    | `websocket` | Force WebSocket frame parsing |
    | `sse` | Force Server-Sent Events parsing |

- **TLS Termination** -- **Enable TLS MITM** checkbox. When checked, the proxy terminates the client-side TLS using the target hostname for certificate generation, then applies L7 parsing to the decrypted traffic.
- **Upstream TLS** -- **Dial upstream over TLS** checkbox. When checked, the proxy connects to the upstream target over TLS, independently of the client-side setting.

TCP forwards are listener start-time configuration. Clicking **Add** calls `proxy_start` with the updated mapping set, so an **Apply TCP Forward** dialog asks for confirmation first: applying resets the listener's in-session settings (intercept rules, transform rules, capture scope, TLS fingerprint, connection limits) and may interrupt in-flight connections on that listener. The tab has no remove button; to remove a forward, restart the proxy with the desired configuration.

Each forward in the list shows:

- A port badge (e.g., `:3306`)
- The upstream target (`host:port`)
- A protocol badge -- green for an explicit protocol, gray for `auto`
- A **TLS** badge when TLS termination is enabled
- An **Upstream TLS** badge when the upstream is dialed over TLS

## gRPC schemas

The **Registered gRPC Schemas** card lists the registered services, with the count in its title. Registered schemas drive schema-aware decode in `query` (`body_decoded_encoding: "proto-json"`) and accept `body_encoding: "proto-json"` on `resend_grpc`; a flow that no schema matches is decoded schemaless.

Each listed service shows its methods as `Name(Input) → Output` (collapsed behind "N methods (expand)" when there are more than five), its source label, its registration time and an **Unregister** button, which asks for confirmation. With no schema registered the card shows "No gRPC schemas registered".

The card header has three buttons:

- **Upload .desc** -- Opens **Upload FileDescriptorSet (.desc)**: a **Descriptor file** (`.desc` / `.pb` / `.bin`, at most 16 MiB), **Source label (optional)** and **Service filter (optional, one per line)**. Click **Register**.
- **Discover** -- Opens **Discover from reflection endpoint**: **Target address**, **Scheme** (`https (TLS + ALPN h2)` or `http (h2c)`), a service filter, optional metadata rows (**+ Add metadata**) and **Timeout (ms, optional)**. Click **Discover** to probe the target's server reflection service and register every discovered service.
- **Clear all** -- Removes every registered schema, after confirmation.

The **Advanced** card holds a **Compile from .proto files (advanced)** disclosure. It takes **Proto paths (one absolute path per line)**, optional **Import paths**, a source label and a service filter, and **Compile and register** has the proxy run its host `protoc` on those paths.

See the [grpc_schema tool](../help/grpc_schema.md).

## Intercept rules

The **Intercept Rules** card does not list the rules: the `config` query does not return individual rule details. Instead, type a **Rule ID** and click **Enable**, **Disable** or **Remove** to act on that rule.

**Add Rule** opens the **Add Intercept Rule** form:

- **Rule ID** -- Required
- **Direction** -- `request`, `response` or `both`
- **Host Pattern (regex)** -- e.g., `.*\.example\.com`
- **Path Pattern (regex)** -- e.g., `/api/.*`
- **Methods (comma-separated)** -- e.g., `POST, PUT, DELETE`

Click **Add Rule** to save it. Held items appear in the [Intercept](intercept.md) page queue. See [intercept rules](../help/configure.md#intercept_rules-object-optional) on the configure tool.

### Intercept queue

The **Intercept Queue** card on the same tab sets what happens to an item that waits in the queue too long:

- **Timeout (ms)** -- How long an item is held before the timeout behavior applies. Leave it empty for the default
- **Timeout Behavior** -- **Auto Release** (forward unchanged) or **Auto Drop**

The form is prefilled from the running configuration. Click **Save Queue Settings** to apply.

## Auto-transform

The **Auto-Transform Rules** card works like the Intercept Rules card: it does not list the rules, and a **Rule ID** field with **Enable**, **Disable** and **Remove** acts on one rule by its ID.

**Add Rule** opens the **Add Auto-Transform Rule** form:

- **Rule ID** and **Priority**
- **Direction** -- `request`, `response` or `both`
- **URL Pattern (regex)** and **Methods (comma-separated)**
- **Action Type** -- `add_header`, `set_header`, `remove_header` or `replace_body`
- For the header actions, **Header Name**, plus **Header Value** except for `remove_header`
- For `replace_body`, **Search Pattern (regex)** and **Replacement**

Click **Add Rule** to save it. See [auto_transform](../help/configure.md#auto_transform-object-optional) on the configure tool.

## SOCKS5 auth

The **SOCKS5 Authentication** card sets the credentials that SOCKS5 clients must present:

- **Authentication** -- **Disabled (no authentication)** or **Enabled (username/password)**
- **Username** and **Password** -- Shown when authentication is enabled; **Show** / **Hide** toggles the password

Click **Save** to apply. When SOCKS5 is not available, the card shows "SOCKS5 is not available. Start the proxy to configure SOCKS5 authentication." instead of the form.

## TLS fingerprint

The TLS fingerprint makes the proxy's upstream TLS ClientHello mimic a browser (uTLS), which helps avoid JA3/JA4-based detection by WAFs or bot protection.

- **Current Profile** -- A badge with the active profile and its description
- **Preset Selection** -- Click a preset to select it: **None (Default Go TLS)**, **Chrome (Latest)**, **Firefox (Latest)**, **Safari (Latest)**, **Edge** or **Random**

**Reset** returns the selection to the current profile and **Apply** sets the selected one. While the proxy is running, a **Change TLS Fingerprint** dialog asks for confirmation first; the new profile applies to new connections only. The proxy defaults to `none` (Go's standard TLS). See [TLS configuration](../help/tls.md).

## Client certificate

The **Current Status** card shows **Configured** or **Not Configured**, and when configured, the **Certificate** and **Private Key** paths. The proxy presents this certificate to upstream servers that require client certificate verification.

The **Configure Client Certificate** card takes the server-side paths of the PEM-encoded files:

- **Certificate Path** -- e.g., `/path/to/client.crt`
- **Private Key Path** -- e.g., `/path/to/client.key`

Click **Apply** to set them. **Clear**, shown when a certificate is configured, removes it.

## Connection

The Connection tab has three cards.

**Connection & Timeouts** -- Edit the connection limits and click **Save**:

- **Max Connections** -- Maximum concurrent connections (must be positive)
- **Peek Timeout (ms)** -- Protocol detection timeout (at least 100 ms)
- **Request Timeout (ms, 0 = disabled)** -- `0`, or between 100 and 600000 ms
- **Client Idle Timeout (ms, 0 = disabled)** -- `0`, or between 100 and 600000 ms

**Upstream Proxy** -- Route outgoing traffic through an upstream HTTP or SOCKS5 proxy, per listener:

- **Listener (scope)** -- Select `default` or any running listener. The editor below is prefilled from that listener's current setting: its rotation template if one is set, otherwise its literal upstream proxy, otherwise the global default
- The [upstream proxy editor](#upstream-proxy-editor) -- Simple URL or rotation template. Leave the URL empty to disable the upstream proxy

Click **Save** to apply the value to the selected listener. The confirmation toast redacts credentials in the URL as `xxxxx`, and does not echo a rotation template.

**Intercept Queue** -- A pointer only: the queue timeout and behavior are set on the [Intercept Rules](#intercept-queue) tab.

## CA certificate

The **CA Certificate** card shows the proxy's root CA:

- **Subject**, **Fingerprint (SHA-256)** and **Valid Until**
- **Persisted** -- **Yes**, or **No (ephemeral)**
- **File Path** -- When the certificate is stored on disk

**Download PEM** downloads the certificate for your trust store. **Regenerate** opens a **Regenerate CA Certificate?** dialog; confirming generates a new CA.

> [!WARNING]
> Regenerating the CA certificate invalidates the current one. Certificates issued under it are no longer trusted, and you need to install the new CA certificate on every device again.

The **Installation Instructions** card has expandable steps for macOS, Windows, Linux (Ubuntu/Debian), Firefox, Chrome / Edge (which use the OS store) and curl / CLI tools. See [CA certificate](../help/ca-certificate.md).

## Plugins

Plugins are not configured in Settings. The read-only [Plugins](plugins.md) page lists the loaded plugins.

## Related pages

- [CLI flags](../help/cli.md) -- Command-line configuration reference
- [Config file](../help/config-file.md) -- Configuration file reference
- [TLS configuration](../help/tls.md) -- TLS setup guide
- [CA certificate](../help/ca-certificate.md) -- CA certificate installation guide
- [proxy_start tool](../help/proxy_start.md) -- MCP tool for starting listeners
- [configure tool](../help/configure.md) -- MCP tool for configuration changes
