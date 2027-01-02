# Upstream proxy

yorishiro-proxy can chain through an upstream HTTP or SOCKS5 proxy, routing all outgoing traffic through it. This is useful when you need to access targets behind a corporate proxy, tunnel traffic through a VPN, or combine multiple proxy tools.

## Supported protocols

| Protocol | URL format | Description |
|----------|-----------|-------------|
| HTTP proxy | `http://host:port` | Standard HTTP CONNECT proxy |
| SOCKS5 proxy | `socks5://host:port` | SOCKS5 proxy with optional authentication |

## Config file

Set the `upstream_proxy` field in your config file to route all proxy traffic through an upstream proxy:

### HTTP proxy

```json
{
  "upstream_proxy": "http://proxy.corp.example:3128"
}
```

### HTTP proxy with authentication

```json
{
  "upstream_proxy": "http://user:password@proxy.corp.example:3128"
}
```

### SOCKS5 proxy

```json
{
  "upstream_proxy": "socks5://socks-proxy.example:1080"
}
```

### SOCKS5 proxy with authentication

```json
{
  "upstream_proxy": "socks5://user:password@socks-proxy.example:1080"
}
```

## IP rotation

Instead of a single static URL, you can give a listener a URL **template** that is re-expanded according to a rotation policy. This is designed for residential or rotating proxy gateways that select the exit IP from a session token in the username.

```json
{
  "upstream_proxy": {
    "url_template": "http://user-session-§__nonce§:password@gw.residential.example:8000",
    "rotation": {"policy": "per_connection"}
  }
}
```

The template uses the macro `§var§` syntax. On the live data path, the only available variable is `§__nonce§`, which expands to a fresh UUID each time the template is resolved.

| `rotation.policy` | A new URL is minted... |
|-------------------|------------------------|
| `per_request` | at every outbound TCP dial |
| `per_connection` | once per inbound client connection |
| `per_target_host` | once per upstream `host:port` for the listener, remembered for 1 hour (up to 10,000 entries) |
| `sticky` | once for the listener's lifetime |

Rules for the object form:

- Exactly one of `url` or `url_template` must be set.
- `rotation` is required with `url_template` and not allowed with `url`.
- The template must expand to an `http://` or `socks5://` URL with an explicit port. It is probe-expanded when the config is applied, so mistakes fail at startup (or in the tool call), not at the first dial.

The same object is accepted by the `proxy_start` and `configure` tools. Each `listeners[]` entry of `query` with `resource: "status"`, and the `configure` response, report a rotating listener through `upstream_proxy_template` (credentials redacted) and `upstream_proxy_rotation_policy` instead of `upstream_proxy`.

### Per-iteration rotation in resend and fuzz

[`resend_http`](resend_http.md) and [`fuzz_http`](fuzz_http.md) accept their own `upstream_proxy.url_template` override, independent of the listener setting. In addition to `§__nonce§`, these templates can use `§__iteration§` (the zero-based variant index). `fuzz_http` re-expands the template for every variant, so each variant can exit from a distinct IP.

```json
// fuzz_http
{
  "flow_id": "abc123",
  "positions": [
    {"path": "raw_query", "payloads": ["id=1", "id=2", "id=3"]}
  ],
  "upstream_proxy": {
    "url_template": "http://user-session-§__nonce§:password@gw.residential.example:8000"
  }
}
```

## Runtime configuration via MCP

You can set or change the upstream proxy at runtime using the `configure` tool. This takes effect immediately for new connections.

### Enable proxy chaining

```json
// configure
{
  "upstream_proxy": "http://proxy.corp.example:3128"
}
```

### Switch to a SOCKS5 proxy

```json
// configure
{
  "upstream_proxy": "socks5://socks-proxy.example:1080"
}
```

### Enable rotation on a listener

```json
// configure
{
  "name": "default",
  "upstream_proxy": {
    "url_template": "socks5://user-§__nonce§:pass@gw.residential.example:1080",
    "rotation": {"policy": "per_target_host"}
  }
}
```

### Disable proxy chaining

Set the value to an empty string to return to direct connections:

```json
// configure
{
  "upstream_proxy": ""
}
```

## proxy_start with upstream proxy

You can also specify the upstream proxy when starting a listener:

```json
// proxy_start
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "http://proxy.corp.example:3128"
}
```

## Configuration examples

The examples in this section are config files (see [config-file](config-file.md)).

### Corporate proxy with TLS fingerprinting

Route traffic through a corporate proxy while using browser TLS fingerprinting:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "http://proxy.corp.example:3128",
  "tls_fingerprint": "firefox"
}
```

### SOCKS5 tunnel with target scope

Chain through a SOCKS5 proxy and restrict the proxy to specific targets. `target_scope_policy` is read only from the config file; at runtime, use the [`security`](security.md) tool:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "socks5://127.0.0.1:9050",
  "target_scope_policy": {
    "allows": [
      {"hostname": "*.target.com"}
    ]
  }
}
```

### Upstream proxy with TLS passthrough

Combine proxy chaining with TLS passthrough to skip MITM for specific domains:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "upstream_proxy": "http://proxy.corp.example:3128",
  "tls_passthrough": ["*.google.com", "*.googleapis.com"]
}
```

## Per-destination rules

`upstream_proxy_rules` picks the upstream per destination on one listener: some hosts through a residential gateway, some direct, the rest through `upstream_proxy`. It is a per-listener setting (`proxy_start` or the config file), never global.

```json
{
  "upstream_proxy": "http://proxy.corp.example:3128",
  "upstream_proxy_rules": [
    {"hosts": ["login.example.com"], "direct": true},
    {
      "hosts": ["*.example.com"],
      "upstream_proxy": {
        "url_template": "http://user-country-jp-session-§__nonce§:password@gw.residential.example:8000",
        "rotation": {"policy": "per_target_host"}
      }
    }
  ]
}
```

- Each rule has `hosts` and exactly one of `upstream_proxy` (`url`, or `url_template` + `rotation`) or `direct: true`.
- Only the dial-target host is matched, port ignored. In transparent mode that is the original destination IP, so only IP rules match.
- The first matching rule wins and is final: a `direct` rule does not fall through. Put specific exceptions first.
- `*.domain` matches subdomains at any depth, never the apex or an IP. `host_tls` matches one label only, so do not copy its patterns over unchanged.
- A broad `direct` rule exposes the real source IP for every subdomain it covers.
- Each template rule rotates independently of the listener's own rotation and of the other rules. To select a region, put it in the template.
- Unmatched targets fall back to the listener's `upstream_proxy`, then the global one.
- `resend_*` / `fuzz_*` do not use the rules.
- The chosen upstream is recorded as `conn_info.upstream_proxy`, and `query` `status` lists the rules with passwords redacted.

## Behavior notes

- The upstream proxy setting is **per-listener** (USK-826). Each `proxy_start` call carries its own `upstream_proxy`; one listener can dial direct while another chains through a corporate proxy, and a third rotates through a residential gateway.
- The upstream proxy setting affects all outgoing connections from the listener, including both HTTP and HTTPS (CONNECT) traffic and dial-time SOCKS5 routing for raw/TCP forwards (USK-797).
- Changing the upstream proxy at runtime via `configure` applies to new connections only. Existing connections continue using their original route.
- Proxy credentials in the URL (e.g., `http://user:pass@proxy:3128`) are sent as `Proxy-Authorization` headers for HTTP proxies, or as SOCKS5 username/password authentication (RFC 1929). The SOCKS5 password authenticator is wired into the live data path so credentials work for both control and live dispatch (USK-797).
- The `configure` tool's response redacts proxy credentials for security.

## Related pages

- [cli](cli.md) -- All available CLI flags
- [config-file](config-file.md) -- Full config file reference
- [configure](configure.md) -- Runtime configuration tool reference
- [proxychains](proxychains.md) -- Using proxychains with yorishiro-proxy
