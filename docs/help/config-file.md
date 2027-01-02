# Config file

yorishiro-proxy can load proxy defaults from a JSON config file. Keys shared with the `proxy_start` tool (such as `listen_addr`, `tls_passthrough`, `tcp_forwards`) take the same JSON shape there, so you can reuse them in runtime MCP tool calls. Some keys exist only in the config file (`target_scope_policy`, `safety_filter`, the protocol limits, `flow_sink`, `plugins`), and some `proxy_start` parameters are not read from it (see [Not read from the config file](#not-read-from-the-config-file)).

## Loading a config file

Pass the config file path using the `-config` flag or `YP_CONFIG` environment variable. The file is parsed and validated at startup; an invalid value stops the server with an error.

```bash
yorishiro-proxy -config proxy.json
```

```bash
YP_CONFIG=proxy.json yorishiro-proxy
```

## File structure overview

The config file is a single JSON object. The most common top-level sections are shown below; every key is described in the sections that follow.

```json
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "",
  "tls_fingerprint": "none",
  "tls_passthrough": [],
  "intercept_rules": [],
  "intercept_queue": {},
  "auto_transform": [],
  "tcp_forwards": {},
  "max_body_size": 266338304,
  "client_cert": "",
  "client_key": "",
  "host_tls": {},
  "socks5_auth": "none",
  "socks5_username": "",
  "socks5_password": "",
  "target_scope_policy": {},
  "safety_filter": {},
  "plugins": []
}
```

All fields are optional. Only include the sections you need.

## Proxy core settings

### `listen_addr`

The TCP address the proxy listens on.

| Type | Default |
|------|---------|
| `string` | `"127.0.0.1:8080"` |

```json
{
  "listen_addr": "127.0.0.1:9090"
}
```

### `upstream_proxy`

Upstream proxy for proxy chaining on the live MITM data path. Supports HTTP and SOCKS5 proxy URLs. The value is either a plain URL string or a structured object that enables per-listener IP rotation.

| Type | Default |
|------|---------|
| `string` or `object` | `""` (direct connection) |

**String form** -- a single static upstream:

```json
{
  "upstream_proxy": "http://proxy.corp.example:3128"
}
```

**Object form** -- static URL or rotating template:

| Field | Type | Description |
|-------|------|-------------|
| `url` | `string` | Literal upstream URL (`http://` or `socks5://`). Mutually exclusive with `url_template`. `rotation` is not allowed with `url` |
| `url_template` | `string` | URL template expanded by the macro engine. `§__nonce§` expands to a fresh UUID per resolution (useful for residential-proxy session rotation). Requires `rotation` |
| `rotation.policy` | `string` | How often the template is re-expanded: `per_request` (every outbound dial), `per_connection` (once per inbound client connection), `per_target_host` (once per upstream `host:port`), `sticky` (once for the listener's lifetime) |

```json
{
  "upstream_proxy": {
    "url_template": "http://user-session-§__nonce§:pass@gw.residential.example:8000",
    "rotation": {"policy": "per_target_host"}
  }
}
```

The template is probe-expanded at load time, so a malformed template (wrong scheme, missing port, CR/LF) fails at startup rather than at the first dial. See [Upstream proxy](upstream-proxy.md#ip-rotation) for details.

### `upstream_proxy_rules`

Per-destination upstream proxy rules for the listener — the default that every `proxy_start` call which omits `upstream_proxy_rules` inherits, just as it inherits `upstream_proxy`. Rules are evaluated in order against the host of the dial target (the port is ignored); the **first matching rule wins and is final** — a `direct` rule does not fall through to `upstream_proxy`. A target that matches no rule uses `upstream_proxy` as before. Rules do not apply to `resend_*` / `fuzz_*`.

| Type | Default |
|------|---------|
| `array` of rule objects | `[]` (no rules) |

| Field | Type | Description |
|-------|------|-------------|
| `hosts` | `string[]` | Required. Hostname or IP literal (exact match), or `*.domain`: every subdomain of `domain` at **any depth** (`a.b.domain` too), never `domain` itself and never an IP or a host whose last label is a number (`x.foo.123`). This differs from `host_tls`, where `*.` matches one label only. No port, no trailing dot. A pattern that repeats an earlier one fails the load |
| `upstream_proxy` | `object` | Upstream for matching targets, in the object form of `upstream_proxy` above: `url`, or `url_template` + `rotation`. Each template rule rotates on its own. Mutually exclusive with `direct` |
| `direct` | `boolean` | `true` dials matching targets without any upstream proxy. Mutually exclusive with `upstream_proxy` |

```json
{
  "upstream_proxy": "http://proxy.corp.example:3128",
  "upstream_proxy_rules": [
    {"hosts": ["api.example.com"], "direct": true},
    {"hosts": ["*.example.com", "198.51.100.7"], "upstream_proxy": {"url": "socks5://127.0.0.1:1080"}},
    {
      "hosts": ["*.shop.example"],
      "upstream_proxy": {
        "url_template": "http://user-country-jp-session-§__nonce§:pass@gw.residential.example:8000",
        "rotation": {"policy": "per_target_host"}
      }
    }
  ]
}
```

Put specific exceptions before broad patterns: a broad `direct` rule such as `*.example.com` sends every subdomain, however deep, from the real source IP. In transparent mode the dial target is the original destination IP, so only IP rules match. See [Upstream proxy](upstream-proxy.md#per-destination-rules).

### `tls_fingerprint`

TLS ClientHello fingerprint profile for upstream HTTPS connections — the global value. It applies to every listener that has no value of its own and to `resend_*` / `fuzz_*`; `proxy_start` `tls_fingerprint` gives one listener its own value. A browser name uses uTLS to mimic that browser's TLS fingerprint, evading JA3/JA4-based bot detection. The upstream HTTP/2 connection preface (SETTINGS, WINDOW_UPDATE, pseudo-header order) follows the same profile.

| Type | Default | Valid values |
|------|---------|-------------|
| `string` | `"none"` | `none`, `firefox`, `chrome`, `safari`, `edge`, `random` |

Empty or omitted resolves to `none`: Go's standard `crypto/tls`, and HTTP/2 request pseudo-headers in the order the client sent them. Name a browser to opt in to spoofing; `firefox` was the default before and still gives the Firefox shape. Values are case-insensitive; an unknown value fails config load. See [TLS](tls.md#http2-fingerprint).

```json
{
  "tls_fingerprint": "chrome"
}
```

### `tls_passthrough`

List of domain patterns that bypass TLS interception (MITM). Connections to matching hosts are forwarded without decryption.

| Type | Default |
|------|---------|
| `string[]` | `[]` |

Supported patterns:

- Exact match: `"example.com"`
- Wildcard: `"*.example.com"` (matches any subdomain)

```json
{
  "tls_passthrough": ["*.google.com", "*.googleapis.com"]
}
```

### `intercept_rules`

An array of intercept rules in the same shape as [`proxy_start` `intercept_rules`](proxy_start.md#intercept_rules-array-of-intercept-rules-optional); they become the rules of the listener `proxy_start` starts.

### `intercept_queue`

Hold-queue defaults for intercepted envelopes. Supports a global timeout / behavior pair and a per-protocol override map (USK-855).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `timeout_ms` | integer | `300000` | Global hold-timeout in ms (min `1000`) |
| `timeout_behavior` | string | `"auto_release"` | Global behavior on timeout (`auto_release` or `auto_drop`) |
| `protocol_overrides` | object | | Per-protocol overrides keyed by canonical envelope.Protocol (`http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake`). The literal `"http2"` is rejected -- HTTP/1 and HTTP/2 both envelope as `"http"` |

Built-in per-protocol defaults set the WS / SSE / gRPC hold-timeouts to `60000` ms (60 s) so multi-second intercept review windows on long-lived streams fit. To keep a WebSocket upstream alive during a long hold, opt in to synthetic keepalive pings with `web_socket.hold_keepalive_enabled` (see [Protocol limits](#protocol-limits)).

```json
{
  "intercept_queue": {
    "timeout_ms": 300000,
    "timeout_behavior": "auto_release",
    "protocol_overrides": {
      "ws":  {"timeout_ms": 120000},
      "sse": {"timeout_ms": 60000, "timeout_behavior": "auto_drop"}
    }
  }
}
```

### `auto_transform`

An array of auto-transform rules in the same shape as [`proxy_start` `auto_transform`](proxy_start.md#auto_transform-array-of-transform-rules-optional) (the `configure` tool's rule format).

### `tcp_forwards`

Maps local listen ports to upstream forwarding configurations. Each value can be a string (legacy format) or a ForwardConfig object with protocol detection and TLS options.

| Type | Default |
|------|---------|
| `object` | `{}` |

**String format (legacy)** -- forwards raw bytes without L7 parsing:

```json
{
  "tcp_forwards": {
    "5432": "db.internal:5432",
    "6379": "redis.internal:6379"
  }
}
```

**ForwardConfig object format** -- enables protocol detection and TLS MITM:

```json
{
  "tcp_forwards": {
    "50051": {
      "target": "api.internal:50051",
      "protocol": "grpc"
    },
    "8443": {
      "target": "backend.internal:443",
      "protocol": "auto",
      "tls": true
    },
    "5432": "db.internal:5432"
  }
}
```

ForwardConfig fields:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `target` | `string` | (required) | Upstream `host:port` address |
| `protocol` | `string` | `"auto"` | L7 protocol: `auto`, `raw`, `http`, `http2`, `grpc`, `websocket`, `sse` (USK-913) |
| `tls` | `bool` | `false` | Enable client-side TLS MITM termination on the forwarded listen port |
| `upstream_tls` | `bool` | `false` | Wrap the upstream-dial connection in TLS (USK-911 / USK-916). Independent of `tls` |
| `upstream_insecure_skip_verify` | `bool` | inherit `-insecure` | Per-entry override for upstream TLS certificate verification when `upstream_tls=true`: `true` to skip verification on this entry, `false` to enforce, or omit to inherit the global flag (USK-918) |

#### TLS × UpstreamTLS matrix

`tls` controls the listener-side handshake; `upstream_tls` controls the upstream-side handshake. They are independent and never inferred from `target`'s scheme/port:

| `tls` | `upstream_tls` | Client wire | Upstream wire | Typical use case |
|-------|----------------|-------------|---------------|------------------|
| `false` | `false` | plaintext | plaintext | Raw L4/L7 forwarding (default) |
| `true` | `false` | TLS | plaintext | TLS termination only (downstream offload) |
| `false` | `true` | plaintext | TLS | Plaintext client -> TLS-only upstream |
| `true` | `true` | TLS | TLS | Full MITM: terminate then re-encrypt upstream |

Both formats can be mixed in the same object. Legacy string values are equivalent to `{"target": "host:port", "protocol": "raw"}`.

## Listener and connection settings

Each of these sets the boot value; see the linked topic for the full behavior.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `transparent_mode` | `string` | `""` (off) | `"none"` or `"redirect"` (Linux only; not with `tcp_forwards` or `socks5_auth: "password"`). See [proxy_start](proxy_start.md#transparent-mode-egress-gateway) |
| `transparent_peek_timeout_ms` | `integer` | `1000` | Range `100`-`600000`. See [proxy_start](proxy_start.md#transparent_peek_timeout_ms-integer-optional) |
| `forward_as_received` | `bool` | `false` | Relay plain-HTTP forward requests exactly as received. See [proxy_start](proxy_start.md#forward_as_received-boolean-optional) |
| `request_timeout_ms` | `integer` | `60000` | Client request-head deadline; `0` disables, else `100`-`600000`. See [configure](configure.md#request_timeout_ms-integer-optional) |
| `client_idle_timeout_ms` | `integer` | `120000` | Client idle bound; `0` disables, else `100`-`600000`. See [configure](configure.md#client_idle_timeout_ms-integer-optional) |
| `raw_passthrough_hosts` | `string[]` | `[]` | `host:port` targets relayed as raw bytes without L7 parsing (no wildcards). See [security](security.md) |
| `flow_sink` | `object` | off | Stream every committed record to rotating JSONL files. See [manage](manage.md) |

## Body and stream limits

Bodies up to 10 MiB stay in memory; the surplus is spilled to a temp file. Each cap below is in bytes; `0` or omitted selects the default, and values above `1073741824` (1 GiB) are rejected.

| Key | Default | Description |
|-----|---------|-------------|
| `max_body_size` | `266338304` (254 MiB) | Per-message body cap shared by HTTP/1.x, HTTP/2, gRPC, gRPC-Web, WebSocket, and SSE. Exceeding it surfaces a per-protocol stream error rather than silently truncating |
| `max_record_body_size` | `266338304` (254 MiB) | Record-only cap: traffic is still forwarded in full; the recorded body keeps its leading bytes and the flow is marked `body_truncated` |
| `plugin_max_body_size` | `1048576` (1 MiB) | Largest HTTP body a plugin hook is handed; for a larger body the hook is skipped |

### Protocol limits

| Key | Default | Description |
|-----|---------|-------------|
| `web_socket.max_frame_size` | `16777216` (16 MiB) | Per-frame payload cap, both directions; also caps a decompressed message |
| `web_socket.deflate_enabled` | `true` | Accepted, but currently has no effect: permessage-deflate (RFC 7692) is always handled as the upstream negotiated it. See [protocol-websocket](protocol-websocket.md#permessage-deflate-rfc-7692) |
| `web_socket.hold_keepalive_enabled` | `false` | Send synthetic Ping frames upstream while a frame is held by intercept (wire-observable, so opt-in) |
| `web_socket.hold_keepalive_interval` | `"5s"` | Ping interval during a hold (duration string) |
| `grpc.max_message_size` | `266338304` (254 MiB) | gRPC Length-Prefixed-Message cap, on the wire and after decompression. Does not apply to gRPC-Web, which always uses the default |
| `grpc.max_messages_per_stream` | `10000` | Data messages recorded per stream; later ones are forwarded but not recorded |
| `sse.max_event_size` | `1048576` (1 MiB) | Single SSE event cap |
| `sse.max_events_per_stream` | `100000` | Events recorded per stream; later ones are forwarded but not recorded |
| `grpc_schema.protoc_binary` | `"protoc"` (on `PATH`) | protoc used by [`grpc_schema`](grpc_schema.md) `register` with `source="file"` |

```json
{
  "web_socket": {"max_frame_size": 33554432, "hold_keepalive_enabled": true, "hold_keepalive_interval": "10s"},
  "grpc": {"max_messages_per_stream": 50000},
  "sse": {"max_events_per_stream": 200000},
  "grpc_schema": {"protoc_binary": "/usr/local/bin/protoc"}
}
```

### SOCKS5 authentication

Configure SOCKS5 proxy authentication.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `socks5_auth` | `string` | `"none"` | Authentication method: `none` or `password` |
| `socks5_username` | `string` | `""` | Username for password authentication |
| `socks5_password` | `string` | `""` | Password for password authentication |

```json
{
  "socks5_auth": "password",
  "socks5_username": "user",
  "socks5_password": "secret"
}
```

## Client TLS (mTLS)

### Global client certificate

Configure a global mTLS client certificate for upstream connections. Both `client_cert` and `client_key` must be provided together.

| Field | Type | Description |
|-------|------|-------------|
| `client_cert` | `string` | Path to PEM-encoded client certificate |
| `client_key` | `string` | Path to PEM-encoded client private key |

```json
{
  "client_cert": "/path/to/client.crt",
  "client_key": "/path/to/client.key"
}
```

### Per-host TLS (`host_tls`)

Configure TLS settings for specific hosts. Supports per-host client certificates, custom CA bundles, and TLS verification control. Wildcard patterns (e.g., `*.example.com`) are supported.

Each entry supports:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `client_cert` | `string` | -- | PEM-encoded client certificate path |
| `client_key` | `string` | -- | PEM-encoded client private key path |
| `tls_verify` | `bool\|null` | `null` (use global) | TLS verification: `true` = enforce, `false` = skip, `null` = global setting |
| `ca_bundle` | `string` | -- | PEM-encoded CA bundle file path |

```json
{
  "host_tls": {
    "api.internal.corp": {
      "client_cert": "/path/to/api-client.crt",
      "client_key": "/path/to/api-client.key"
    },
    "*.staging.example.com": {
      "tls_verify": false
    },
    "private-ca.example.com": {
      "ca_bundle": "/path/to/custom-ca.pem",
      "tls_verify": true
    }
  }
}
```

## SafetyFilter (`safety_filter`)

The SafetyFilter engine blocks or masks destructive payloads. This is a Policy Layer setting -- once loaded from a config file, it cannot be modified at runtime via MCP tools.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `bool` | `false` | Enable the SafetyFilter engine |
| `input` | `object` | -- | Input (request) filter rules |
| `output` | `object` | -- | Output (response) filter rules |

### Input filter rules

Input rules inspect outgoing requests and can block destructive payloads.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `action` | `string` | `"block"` | Default action: `block` or `log_only` |
| `rules` | `array` | `[]` | List of filter rules |

### Output filter rules

Output rules inspect incoming responses and can mask sensitive data.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `action` | `string` | `"mask"` | Default action: `mask` or `log_only` |
| `rules` | `array` | `[]` | List of filter rules |

### Rule definition (`rules`)

Each rule is either a **preset reference** or a **custom rule**. The two are mutually exclusive.

| Field | Type | Description |
|-------|------|-------------|
| `preset` | `string` | Built-in preset name (e.g., `destructive-sql`). Mutually exclusive with `pattern` |
| `id` | `string` | Unique identifier. Required for custom rules |
| `name` | `string` | Human-readable label. Optional |
| `pattern` | `string` | Regular expression pattern. Mutually exclusive with `preset` |
| `targets` | `string[]` | Parts to inspect, case-insensitive. Input: `body`, `url`, `query`, `header` (each header value on its own), `headers` (all headers together); `header:<name>` is rejected for input. Output: `body`, `header:<name>`, `headers` |
| `replacement` | `string` | Override replacement string for output preset rules |

### SafetyFilter example

```json
{
  "safety_filter": {
    "enabled": true,
    "input": {
      "action": "block",
      "rules": [
        {"preset": "destructive-sql"},
        {"preset": "destructive-os-command"},
        {
          "id": "block-drop-api",
          "name": "Block dangerous API calls",
          "pattern": "DELETE\\s+/api/v[0-9]+/(users|accounts)",
          "targets": ["url"]
        }
      ]
    },
    "output": {
      "action": "mask",
      "rules": [
        {"preset": "credit-card"},
        {"preset": "email"},
        {
          "id": "mask-internal-ip",
          "name": "Mask internal IPs",
          "pattern": "10\\.\\d+\\.\\d+\\.\\d+",
          "targets": ["body"]
        }
      ]
    }
  }
}
```

## Target scope policy (`target_scope_policy`)

Target scope policy rules control which network targets the proxy is allowed to access. These rules are part of the Policy Layer: MCP tools cannot change them. Only the operator can replace them at runtime, by editing the source file and sending `SIGHUP` to the server (see [Signals](cli.md#signals)).

> [!NOTE]
> When a dedicated policy file is specified via `-target-policy-file` / `YP_TARGET_POLICY_FILE`, the `target_scope_policy` section in the config file is ignored. It is still validated at load.

### Structure

| Field | Type | Description |
|-------|------|-------------|
| `allows` | `array` | Rules that permit network access. When non-empty, only matching targets are allowed |
| `denies` | `array` | Rules that block network access. Deny rules take precedence over allow rules |
| `rate_limits` | `object` | Rate limiting configuration |
| `budget` | `object` | Diagnostic session budget |

### Target rule fields (`allows` / `denies`)

All non-empty fields must match for a rule to apply (AND logic).

| Field | Type | Description |
|-------|------|-------------|
| `hostname` | `string` | Target hostname (case-insensitive). Supports `*.example.com` wildcard, IPv4 literals, and IPv6 literals bare (`::1`) or bracketed (`[::1]`). Empty = any host |
| `ports` | `int[]` | Restrict to specific port numbers (`1`-`65535`). Empty = all ports |
| `path_prefix` | `string` | Case-sensitive prefix of the URL path (not a glob). Must start with `/`. Compared against every reading of the path an upstream may apply (percent-decoding, `\`, `;` parameters, `//`, dot-segments); see `yorishiro-proxy docs security`, "How a path is read". Empty = all paths |
| `schemes` | `string[]` | `http` (plaintext) or `https` (TLS), case-insensitive. WebSocket and raw TCP traffic is scoped as `http` / `https` too. Empty = all schemes |

Rules are validated at load. A rule that could never match — which would silently turn a deny into a no-op — is rejected with an error:

- `hostname` with a trailing dot (`internal.corp.`), a port (`host:443`), a URL, or a wildcard over an IP literal (`*.10.0.0.1`)
- `path_prefix` without a leading `/`, or containing `*`, `?`, or `#` (write `/api/`, not `/api/*`)
- `schemes` values other than `http` / `https`, including `""`
- negative `rate_limits` or `budget` values

### Rate limits (`rate_limits`)

Rate limiting for AI agent request throttling. These are Policy Layer limits that the Agent Layer cannot exceed.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_requests_per_second` | `float` | `0` (unlimited) | Global rate limit (requests per second) |
| `max_requests_per_host_per_second` | `float` | `0` (unlimited) | Per-host rate limit (requests per second) |

### Budget (`budget`)

Diagnostic session budgets to prevent runaway AI agents.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_total_requests` | `int` | `0` (unlimited) | Maximum number of requests in the session |
| `max_duration` | `string` | `""` (unlimited) | Maximum session duration (e.g., `"30m"`, `"1h"`) |

### Target scope policy example

```json
{
  "target_scope_policy": {
    "allows": [
      {"hostname": "*.target.com"},
      {"hostname": "api.example.com", "ports": [443], "schemes": ["https"]}
    ],
    "denies": [
      {"hostname": "*.internal.corp"},
      {"hostname": "*.target.com", "path_prefix": "/admin"}
    ],
    "rate_limits": {
      "max_requests_per_second": 50,
      "max_requests_per_host_per_second": 10
    },
    "budget": {
      "max_total_requests": 10000,
      "max_duration": "1h"
    }
  }
}
```

You can also store target scope policy in a separate file and load it with `-target-policy-file`. The file format is the same as the `target_scope_policy` section. Decoding is strict: the file must be a single JSON object, and an unknown key (for example a misspelled `"denys"`) is rejected instead of loading as an empty, allow-all policy.

```json
{
  "allows": [
    {"hostname": "*.target.com"}
  ],
  "denies": [
    {"hostname": "*.internal.corp"}
  ],
  "rate_limits": {
    "max_requests_per_second": 50
  }
}
```

## Plugins (`plugins`)

Configure Starlark-based plugins for the proxy pipeline. Each entry names a script; the script registers its own hooks with `register_hook()`. Plugins are executed in order. The entry fields (`name`, `path`, `vars`, `on_error`, `max_steps`, `redact_keys`) are described in [plugins](plugins.md).

```json
{
  "plugins": [
    {
      "path": "/path/to/plugin.star",
      "on_error": "skip"
    }
  ]
}
```

## Configuration examples

### Minimal configuration

A minimal config file that sets just the listen address:

```json
{
  "listen_addr": "127.0.0.1:8080"
}
```

### Standard assessment configuration

A typical configuration for a vulnerability assessment engagement:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "tls_fingerprint": "chrome",
  "tls_passthrough": ["*.google.com", "*.googleapis.com"],
  "target_scope_policy": {
    "allows": [
      {"hostname": "*.target.com"}
    ],
    "denies": [
      {"hostname": "*.internal.corp"}
    ],
    "rate_limits": {
      "max_requests_per_second": 50,
      "max_requests_per_host_per_second": 10
    },
    "budget": {
      "max_total_requests": 10000,
      "max_duration": "2h"
    }
  },
  "safety_filter": {
    "enabled": true,
    "input": {
      "action": "block",
      "rules": [
        {"preset": "destructive-sql"},
        {"preset": "destructive-os-command"}
      ]
    },
    "output": {
      "action": "mask",
      "rules": [
        {"preset": "credit-card"},
        {"preset": "email"}
      ]
    }
  }
}
```

### Larger configuration

A configuration combining many sections:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "http://proxy.corp.example:3128",
  "tls_fingerprint": "firefox",
  "tls_passthrough": ["*.google.com"],
  "tcp_forwards": {
    "5432": "db.internal:5432",
    "50051": {
      "target": "api.internal:50051",
      "protocol": "grpc"
    }
  },
  "client_cert": "/path/to/client.crt",
  "client_key": "/path/to/client.key",
  "host_tls": {
    "api.internal.corp": {
      "client_cert": "/path/to/api-client.crt",
      "client_key": "/path/to/api-client.key"
    },
    "*.staging.example.com": {
      "tls_verify": false
    }
  },
  "socks5_auth": "password",
  "socks5_username": "user",
  "socks5_password": "secret",
  "target_scope_policy": {
    "allows": [
      {"hostname": "*.target.com"}
    ],
    "denies": [
      {"hostname": "*.internal.corp"}
    ],
    "rate_limits": {
      "max_requests_per_second": 50,
      "max_requests_per_host_per_second": 10
    },
    "budget": {
      "max_total_requests": 10000,
      "max_duration": "1h"
    }
  },
  "safety_filter": {
    "enabled": true,
    "input": {
      "action": "block",
      "rules": [
        {"preset": "destructive-sql"},
        {"preset": "destructive-os-command"}
      ]
    },
    "output": {
      "action": "mask",
      "rules": [
        {"preset": "credit-card"},
        {"preset": "email"}
      ]
    }
  },
  "plugins": [
    {
      "path": "/path/to/plugin.star",
      "on_error": "skip"
    }
  ]
}
```

## Not read from the config file

`capture_scope` is a `proxy_start` / `configure` parameter only (see [proxy_start](proxy_start.md#capture_scope-object-optional)). The HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` value is set with the `-max-concurrent-streams` flag (see [cli](cli.md)) or the `proxy_start` / `configure` `max_concurrent_streams` parameter.

## Related pages

- [cli](cli.md) -- Command-line flags reference
- [tls](tls.md) -- TLS interception and certificate configuration
- [upstream-proxy](upstream-proxy.md) -- Proxy chaining configuration
- [security](security.md) -- SafetyFilter, target scope and rate limiting details
