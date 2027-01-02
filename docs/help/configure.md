# configure

Configure runtime proxy settings including TLS passthrough, intercept rules, and auto-transform. Supports incremental (merge) and full replacement (replace) operations.

## Parameters

### operation (string, optional)
How the configuration should be applied.
- `"merge"` (default): Apply incremental add/remove changes to existing config.
- `"replace"`: Replace entire configuration sections with new values.

### upstream_proxy (string or object, optional)
Upstream proxy URL. Set to a proxy URL to route traffic, set to `""` (empty string) to disable (direct connection). If omitted, the current setting is not changed.
- Supported schemes: `http://host:port`, `socks5://host:port`
- Authentication: `http://user:pass@host:port`, `socks5://user:pass@host:port`
- Applies to the listener named by the top-level `name` field (default `"default"`), which must be running. `name` scopes `upstream_proxy` and `tls_fingerprint`; every other section is process-wide.

The same two forms as `proxy_start` are accepted (call `docs(topic="proxy_start", section="upstream_proxy (string or object, optional)")` for the details):
- **String**: a fixed URL, or `""` for direct. `""` also removes a rotation.
- **Object**: `{"url": "<URL>"}` for a fixed URL, or `{"url_template": "<template>", "rotation": {"policy": "<policy>"}}` to rotate. `url` and `url_template` are mutually exclusive; `rotation` is required with `url_template` and rejected with `url`. `§__nonce§` in the template becomes a fresh UUID each time a URL is minted. The policy is one of `per_request` (every outbound TCP connection), `per_connection` (once per client connection), `per_target_host` (once per upstream `host:port`, kept for 1 hour) or `sticky` (once for the listener).

Setting a fixed URL removes a rotation, and setting a rotation removes the fixed URL. Each call replaces the rotation and forgets every URL minted so far, so the next dial mints a new one; open connections keep the URL they have.

When `upstream_proxy` is given, the result reports the listener's state afterwards:
- `upstream_proxy`: the fixed URL, password shown as `xxxxx`. `""` when the listener dials direct or uses a rotation.
- `upstream_proxy_template`: the rotation template, password shown as `xxxxx`. Present only while a rotation is set.
- `upstream_proxy_rotation_policy`: the rotation policy. Present only while a rotation is set.

`query` `status` → `listeners[]` reports the same three fields for every listener.

### tls_passthrough (object, optional)
Controls which domains bypass TLS interception.

**Merge operation fields:**
- **add** (array of strings): Patterns to add (e.g. `["*.googleapis.com"]`).
- **remove** (array of strings): Patterns to remove.

**Replace operation fields:**
- **patterns** (array of strings): Full replacement of all passthrough patterns. Pass `[]` (with `operation: "replace"`) to clear all patterns.

**Field/operation alignment is enforced.** Supplying `patterns` while
`operation` is `merge` (default), or supplying `add` / `remove` while
`operation` is `replace`, returns a structured error and applies no
mutation. To clear all passthrough patterns, use
`{"operation":"replace","tls_passthrough":{"patterns":[]}}`.

## Usage Examples

### Add TLS passthrough patterns
```json
// configure
{
  "tls_passthrough": {
    "add": ["*.googleapis.com", "accounts.google.com"]
  }
}
```

### Replace all TLS passthrough patterns
```json
// configure
{
  "operation": "replace",
  "tls_passthrough": {
    "patterns": ["*.googleapis.com"]
  }
}
```

### intercept_rules (object, optional)
Configures intercept rules for matching requests/responses.

**Merge operation fields:**
- **add** (array of intercept rules): Rules to add.
- **remove** (array of strings): Rule IDs to remove.
- **enable** (array of strings): Rule IDs to enable.
- **disable** (array of strings): Rule IDs to disable.

**Replace operation fields:**
- **rules** (array of intercept rules): Full replacement of all intercept rules. Pass `[]` (with `operation: "replace"`) to clear all rules.

**Field/operation alignment is enforced.** Supplying `rules` while
`operation` is `merge` (default), or supplying `add` / `remove` /
`enable` / `disable` while `operation` is `replace`, returns a
structured error and applies no mutation. To clear all intercept
rules, use `{"operation":"replace","intercept_rules":{"rules":[]}}`.

Each intercept rule has:
- **id** (string): Unique rule identifier.
- **enabled** (boolean): Whether the rule is active.
- **protocol** (string, optional): `"http"` (default), `"ws"`, `"grpc"`, or `"sse"`. Selects which conditions object below the rule needs.
- **direction** (string): `"request"`, `"response"`, or `"both"` for HTTP rules; `"send"`, `"receive"`, or `"both"` for WebSocket and gRPC rules; `"receive"` or `"both"` for SSE rules.

The conditions go in the object named after `protocol`, which is required. Fields that are set are AND-ed:

- **http** (object), when `protocol` is `"http"` or omitted:
  - **host_pattern** (string): Regex for hostname matching (port excluded).
  - **path_pattern** (string): Regex for URL path matching. The path is the wire form on both HTTP/1.x and HTTP/2 — percent-encoding is not decoded (`/a%3Fb` is matched as those bytes), and the query string is excluded.
  - **methods** (array of strings): HTTP method whitelist (case-insensitive).
  - **header_match** (object): Header name to regex mapping (AND logic).
- **ws** (object), when `protocol` is `"ws"`. Each WebSocket frame is matched on its own:
  - **host_pattern** (string): Regex for the hostname of the upgrade request.
  - **path_pattern** (string): Regex for the path of the upgrade request.
  - **opcode_filter** (array of strings): Opcodes to match: `"text"`, `"binary"`, `"close"`, `"ping"`, `"pong"`, `"continuation"`.
  - **payload_pattern** (string): Regex for the decompressed frame payload.
- **grpc** (object), when `protocol` is `"grpc"`:
  - **service_pattern** (string): Regex for the gRPC service name.
  - **method_pattern** (string): Regex for the gRPC method name.
  - **header_match** (object): Metadata name to regex mapping.
  - **payload_pattern** (string): Regex for the decompressed message payload.
- **sse** (object), when `protocol` is `"sse"`:
  - **event_pattern** (string): Regex for the event name.
  - **id_pattern** (string): Regex for the event ID.
  - **data_pattern** (string): Regex for the event data (multi-line data joined with `\n`; use `(?m)` to match per line).
  - **retry_min_ms** / **retry_max_ms** (integer): Inclusive bounds on the event's `retry` value. Events without one do not match.
  - **anomalies** (array of strings): Anomaly types, any of which matches (e.g. `"SSETruncated"`).

## Usage Examples

### Add TLS passthrough patterns
```json
// configure
{
  "tls_passthrough": {
    "add": ["*.googleapis.com", "accounts.google.com"]
  }
}
```

### Replace all TLS passthrough patterns
```json
// configure
{
  "operation": "replace",
  "tls_passthrough": {
    "patterns": ["*.googleapis.com"]
  }
}
```

### Add intercept rules (merge)
```json
// configure
{
  "intercept_rules": {
    "add": [
      {
        "id": "target-host",
        "enabled": true,
        "protocol": "http",
        "direction": "request",
        "http": {
          "host_pattern": "httpbin\\.org"
        }
      },
      {
        "id": "admin-api",
        "enabled": true,
        "protocol": "http",
        "direction": "request",
        "http": {
          "host_pattern": "api\\.target\\.com",
          "path_pattern": "/api/admin.*",
          "methods": ["POST", "PUT", "DELETE"],
          "header_match": {"Content-Type": "application/json"}
        }
      }
    ]
  }
}
```

### Disable/enable intercept rules (merge)
```json
// configure
{
  "intercept_rules": {
    "disable": ["admin-api"],
    "enable": ["target-host"]
  }
}
```

### Remove intercept rules (merge)
```json
// configure
{
  "intercept_rules": {
    "remove": ["admin-api"]
  }
}
```

### Add WebSocket intercept rules (merge)
```json
// configure
{
  "intercept_rules": {
    "add": [
      {
        "id": "ws-chat",
        "enabled": true,
        "protocol": "ws",
        "direction": "both",
        "ws": {
          "path_pattern": "/ws/chat.*"
        }
      },
      {
        "id": "ws-subscribe",
        "enabled": true,
        "protocol": "ws",
        "direction": "send",
        "ws": {
          "host_pattern": "ws\\.target\\.com",
          "opcode_filter": ["text"],
          "payload_pattern": "\"action\":\"subscribe\""
        }
      }
    ]
  }
}
```

### Replace all intercept rules
```json
// configure
{
  "operation": "replace",
  "intercept_rules": {
    "rules": [
      {
        "id": "new-rule",
        "enabled": true,
        "protocol": "http",
        "direction": "both",
        "http": {
          "path_pattern": "/api/.*"
        }
      }
    ]
  }
}
```

### auto_transform (object, optional)
Configures auto-transform rules for automatic request/response modification.

**Merge operation fields:**
- **add** (array of transform rules): Rules to add.
- **remove** (array of strings): Rule IDs to remove.
- **enable** (array of strings): Rule IDs to enable.
- **disable** (array of strings): Rule IDs to disable.

**Replace operation fields:**
- **rules** (array of transform rules): Full replacement of all auto-transform rules. Pass `[]` (with `operation: "replace"`) to clear all rules.

**Field/operation alignment is enforced.** Supplying `rules` while
`operation` is `merge` (default), or supplying `add` / `remove` /
`enable` / `disable` while `operation` is `replace`, returns a
structured error and applies no mutation. To clear all auto-transform
rules, use `{"operation":"replace","auto_transform":{"rules":[]}}`.

Each auto-transform rule has:
- **id** (string): Unique rule identifier.
- **enabled** (boolean): Whether the rule is active.
- **priority** (integer): Execution order (lower values applied first).
- **direction** (string): `"request"`, `"response"`, or `"both"`.
- **host_pattern** (string, optional): Regex for hostname matching.
- **path_pattern** (string, optional): Regex for URL path matching.
- **methods** (array of strings, optional): HTTP method whitelist (case-insensitive).
- **action_type** (string): Transformation to apply: `"add_header"`, `"set_header"`, `"remove_header"`, or `"replace_body"`.
- **header_name** (string): Header name (for header actions).
- **header_value** (string): Header value (for `add_header` / `set_header`).
- **body_pattern** (string): Search regex (for `replace_body`).
- **body_replace** (string): Replacement (for `replace_body`; `$1`, `$2` insert capture groups).

The matching fields that are set are AND-ed; a rule with none of them applies to every message in its `direction`.

### Add auto-transform rules (merge)
```json
// configure
{
  "auto_transform": {
    "add": [
      {
        "id": "add-auth",
        "enabled": true,
        "priority": 10,
        "direction": "request",
        "path_pattern": "/api/.*",
        "action_type": "set_header",
        "header_name": "Authorization",
        "header_value": "Bearer <token>"
      },
      {
        "id": "remove-csp",
        "enabled": true,
        "priority": 20,
        "direction": "response",
        "action_type": "remove_header",
        "header_name": "Content-Security-Policy"
      }
    ]
  }
}
```

### Replace body content (merge)
```json
// configure
{
  "auto_transform": {
    "add": [
      {
        "id": "replace-host",
        "enabled": true,
        "priority": 10,
        "direction": "request",
        "action_type": "replace_body",
        "body_pattern": "production-host",
        "body_replace": "staging-host"
      }
    ]
  }
}
```

### Replace all auto-transform rules
```json
// configure
{
  "operation": "replace",
  "auto_transform": {
    "rules": [
      {
        "id": "only-rule",
        "enabled": true,
        "priority": 0,
        "direction": "both",
        "action_type": "add_header",
        "header_name": "X-Proxy",
        "header_value": "yorishiro"
      }
    ]
  }
}
```

### tls_fingerprint (string, optional)
Sets the TLS ClientHello fingerprint profile for upstream connections at runtime.
- Valid values: `"chrome"`, `"firefox"`, `"safari"`, `"edge"`, `"random"`, `"none"` (standard crypto/tls).
- If omitted, the current setting is not changed.
- **Without `name`**: changes the global value, which `resend_*` / `fuzz_*` and every listener without its own value use. If the `default` listener has its own value, it is set to the same value. Other running listeners with their own value (from `proxy_start` or a named `configure`) keep it; the result lists them in `tls_fingerprint_unchanged_listeners`.
- **With `name`**: changes only that listener's own value. The listener must be running. The global value, resend and fuzz are not changed; the result carries a `warnings` entry saying so.
- `query` `status` shows each listener's value in `listeners[].tls_fingerprint`; the top-level `tls_fingerprint` is the global value.

### Change TLS fingerprint profile
```json
// configure
{
  "tls_fingerprint": "firefox"
}
```

### Change one listener's TLS fingerprint
```json
// configure
{
  "name": "browser",
  "tls_fingerprint": "chrome"
}
```

### Disable TLS fingerprinting (use standard TLS)
```json
// configure
{
  "tls_fingerprint": "none"
}
```

### socks5_auth (object, optional)
Configures SOCKS5 authentication at runtime.

- **method** (string, required): `"none"` or `"password"`.
- **username** (string): Username for password authentication. Required when method is `"password"`.
- **password** (string): Password for password authentication. Required when method is `"password"`.

### Enable SOCKS5 password authentication
```json
// configure
{
  "socks5_auth": {
    "method": "password",
    "username": "proxyuser",
    "password": "proxypass"
  }
}
```

### Disable SOCKS5 authentication
```json
// configure
{
  "socks5_auth": {
    "method": "none"
  }
}
```

### budget (object, optional)
Configures diagnostic session budget limits at runtime. Uses merge semantics by default — only provided fields are updated, others remain unchanged. In replace mode, omitted fields reset to 0.

For full-replace semantics, use the `security` tool's `set_budget` action instead.

- **max_total_requests** (integer): Maximum total requests for the session. `0` means no limit.
- **max_duration** (string): Maximum session duration as a Go duration string (e.g. `"30m"`, `"1h"`). `"0s"` means no limit.

### Set diagnostic budget
```json
// configure
{
  "budget": {
    "max_total_requests": 1000,
    "max_duration": "30m"
  }
}
```

### intercept_queue (object, optional)
Configures the intercept queue behavior.

- **timeout_ms** (integer): Timeout in milliseconds for blocked requests (minimum 1000).
- **timeout_behavior** (string): Action when timeout is reached: `"auto_release"` (forward as-is, default) or `"auto_drop"` (discard).
- **protocol_overrides** (object, optional): Per-protocol hold-timeout / timeout-behavior overrides (USK-855). Valid keys are canonical envelope.Protocol strings: `http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake`. The literal `"http2"` is NOT valid — HTTP/1 and HTTP/2 both envelope as `"http"`. Each value is `{timeout_ms?, timeout_behavior?}`; pointer-optional sub-fields inherit the global per-field. On `"merge"`, each entry overwrites the keyed override; a JSON `null` value removes the key. On `"replace"`, the entire map atomically replaces the existing per-protocol override set; missing keys clear any prior override. Built-in defaults seed `ws=60000ms`, `sse=60000ms`, `grpc=60000ms` to provide a human-review window for AI-agent intercept loops (query intercept_queue → reason → intercept modify_and_forward typically takes 4–10s). The earlier 8s edge-idle safety margin is no longer required because USK-854's hold-window keepalive injection keeps the upstream alive during a hold, so the ~10s upstream edge-idle window (e.g. Fly.io edge) no longer races human-review latency (USK-863).

When `intercept_queue` is given, the result's `intercept_queue` object reports the settings now in effect: `timeout_ms`, `timeout_behavior`, `queued_items` (the number of items waiting in the queue right now) and `protocol_overrides` (each override's resolved `timeout_ms` / `timeout_behavior`; omitted when there is none). `query` `config` returns the same object.

### max_connections (integer, optional)
Dynamically changes the maximum number of concurrent proxy connections. Range: 1-100000.
Connections refused at the cap are reported in `query` `status` → `connection_rejections` and as flows with `blocked_by: "capacity"`.
Keep the cap within the process's file-descriptor limit (`RLIMIT_NOFILE`); see the proxy_start help's "Connection cap and file descriptors".

### max_concurrent_streams (integer, optional)
Dynamically changes the HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` advertised to clients on the inbound (proxy-acting-as-server) Layer. Range: 1-65535. Default (when neither `configure` nor the config file sets it): `500` (USK-862).

**Next-connection semantics**: the new value affects only newly accepted H2 connections. Already-established H2 connections retain the cap captured at their stack-assembly time — the proxy does NOT reissue a mid-stream SETTINGS frame on existing connections (RFC 9113 §6.5.3 allows it but a runtime override surface that broadcasts to live conns is out of scope; restart listeners via `proxy_stop` + `proxy_start` if you need every connection to observe the change immediately).

Streams beyond this cap are rejected with `RST_STREAM(REFUSED_STREAM)` per RFC 9113 §5.1.2 — so re-tightening to a low value (e.g. 50) is the explicit way to reproduce the legacy 100-stream cap behaviour for testing.

### peek_timeout_ms (integer, optional)
Dynamically changes the protocol detection timeout in milliseconds. Range: 100-600000.

### request_timeout_ms (integer, optional)
Dynamically changes the request-head timeout in milliseconds. Range: `0` (disabled) or 100-600000.

It bounds, per client connection:
- each HTTP/1.x request's request line + header section, counted from the request's first byte (every request on a keep-alive connection, plain HTTP, MITM HTTPS and `tcp_forwards` alike);
- the `CONNECT` request itself;
- the client-side TLS MITM handshake;
- the plain-HTTP forward target peek and the CONNECT / SOCKS5 inner first-byte peek.

The request body is not covered. A client that misses the deadline is disconnected — without a response, except the plain-HTTP forward target peek, which answers `400 Bad Request`. These closes are recorded with `state: "error"` (see `query`): an HTTP/1.x request head or forward-peek that had received some bytes as `failure_reason: "request_head_timeout"` with the received bytes (and the 400, for the forward peek), a `CONNECT` request that had received some bytes as `connect_request_timeout`, and a TLS MITM handshake as `client_tls_error` with `tags.phase = "tls_handshake"` and `tags.timeout = "request_timeout"`. The CONNECT / SOCKS5 inner first-byte peek is not recorded. Separately, an idle client keep-alive connection (no byte of the next request) is closed after `client_idle_timeout_ms` (default 120 seconds), or after `request_timeout_ms` if that is longer. Changes apply to the next request / next connection.

`0` disables these deadlines (including the inner and forward peeks, which would otherwise fall back to their own 5 s / 30 s defaults) and, on the transparent plain-HTTP route, the fixed 30 s pre-dial read of the first request head. A disabled bound lets a slow or silent client hold its connection slot indefinitely, up to `max_connections`. `peek_timeout_ms` (protocol detection) is separate and stays in force — if you type requests by hand (e.g. `nc`), raise it too. These deadlines do not cover HTTP/2 connections (idle HTTP/2 connections are bounded by `client_idle_timeout_ms`). A value set here is kept by a later `proxy_start` that omits it.

### client_idle_timeout_ms (integer, optional)
How long an HTTP/1.x client keep-alive connection waits for the first byte of the next request, and how long an HTTP/2 client connection may stay open with no open stream, before the proxy closes it. Range: `0` (disabled) or 100-600000; default `120000` (120 s).

When `request_timeout_ms` is also enabled the wait is the longer of the two; with only one of them enabled, each bounds only its own phase (this value the wait for the first byte, `request_timeout_ms` the rest of the head). Values below `115000` can race Firefox, which reuses keep-alive connections for up to 115 s: the proxy may close a connection just as the browser sends its next request on it. On an HTTP/2 client connection the same value bounds how long the connection may stay open with no open stream (PING frames do not extend it; an open stream, such as a gRPC stream, SSE response or WebSocket, holds it open indefinitely): the proxy then sends `GOAWAY(NO_ERROR)` and closes the connection. A request racing that GOAWAY is above its last stream id, so the client retries it on a new connection — the Firefox caveat above applies to HTTP/1.x only. Changes apply to the next request (HTTP/2: the next idle period).

**Config file**: `request_timeout_ms` and `client_idle_timeout_ms` can also be set at the top level of the `-config` file (same meaning and range; omitted = the default; an out-of-range value stops the server at startup). That is only the boot value: a value set here replaces it, and nothing re-applies the file later (not `proxy_start`, not a `SIGHUP` policy reload) until the process restarts.

### client_cert (object, optional)
Global mTLS client certificate configuration for upstream connections.
- **cert_path** (string): Path to PEM-encoded client certificate. Set to `""` to disable.
- **key_path** (string): Path to PEM-encoded client private key. Set to `""` to disable.

### capture_scope (object, optional)
Recording-only observability filter (USK-776). Limits which flows are persisted to the flow store **without altering wire transmission**. Distinct from `target_scope` (transmission gate, configured via the `security` tool): use `capture_scope` to suppress noise from third-party CDNs / analytics during browser-driven testing without breaking page rendering.

Honours the top-level `operation` discriminator:
- `"merge"` (default): applies `add_includes` / `remove_includes` / `add_excludes` / `remove_excludes` deltas.
- `"replace"`: overwrites both rule lists with `includes` / `excludes`.

Each rule is AND-evaluated across `hostname` / `url_prefix` / `method`; at least one field must be non-empty. Excludes win over includes. `url_prefix` is compared byte-exact against the wire-form request path (percent-encoding not decoded, query excluded) on both HTTP/1.x and HTTP/2.

#### Add a capture include rule (merge)
```json
// configure
{
  "operation": "merge",
  "capture_scope": {
    "add_includes": [
      {"hostname": "api.target.com"}
    ]
  }
}
```

#### Drop noise from third-party CDNs (merge)
```json
// configure
{
  "operation": "merge",
  "capture_scope": {
    "add_excludes": [
      {"hostname": "*.cloudfront.net"},
      {"url_prefix": "/healthz"}
    ]
  }
}
```

#### Replace all capture rules
```json
// configure
{
  "operation": "replace",
  "capture_scope": {
    "includes": [
      {"hostname": "*.target.com", "url_prefix": "/api/"}
    ],
    "excludes": [
      {"url_prefix": "/api/internal/heartbeat"}
    ]
  }
}
```

### Combined update
```json
// configure
{
  "tls_passthrough": {
    "add": ["pinned.service.com"]
  },
  "intercept_rules": {
    "add": [
      {
        "id": "json-api",
        "enabled": true,
        "protocol": "http",
        "direction": "request",
        "http": {
          "header_match": {"Content-Type": "application/json"}
        }
      }
    ]
  },
  "auto_transform": {
    "add": [
      {
        "id": "add-auth",
        "enabled": true,
        "priority": 10,
        "direction": "request",
        "action_type": "set_header",
        "header_name": "Authorization",
        "header_value": "Bearer test-token"
      }
    ]
  }
}
```

### Set upstream proxy
```json
// configure
{
  "upstream_proxy": "http://proxy.corp:3128"
}
```

### Disable upstream proxy
```json
// configure
{
  "upstream_proxy": ""
}
```

### Rotate the upstream proxy per target host
One session ID, and so one exit IP, per upstream `host:port` on the listener `default`:
```json
// configure
{
  "upstream_proxy": {
    "url_template": "socks5://user-§__nonce§:secret@residential.example:1080",
    "rotation": {"policy": "per_target_host"}
  }
}
```

### Configure intercept queue timeout
```json
// configure
{
  "intercept_queue": {
    "timeout_ms": 60000,
    "timeout_behavior": "auto_release"
  }
}
```

### Per-protocol hold-timeout overrides (USK-855)
```json
// configure
{
  "operation": "merge",
  "intercept_queue": {
    "protocol_overrides": {
      "ws":   {"timeout_ms": 2500},
      "grpc": {"timeout_ms": 30000, "timeout_behavior": "auto_drop"}
    }
  }
}
```

### Clear a per-protocol override (merge null)
```json
// configure
{
  "operation": "merge",
  "intercept_queue": {
    "protocol_overrides": {"ws": null}
  }
}
```

### Set connection limits
```json
// configure
{
  "max_connections": 1024,
  "peek_timeout_ms": 10000,
  "request_timeout_ms": 30000
}
```

### Configure mTLS client certificate
```json
// configure
{
  "client_cert": {
    "cert_path": "/path/to/client.crt",
    "key_path": "/path/to/client.key"
  }
}
```
