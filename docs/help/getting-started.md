# getting-started

Your first yorishiro-proxy session, end to end: connect the MCP server, start a listener, trust the CA, capture traffic, inspect it, then replay and fuzz it.

Read this once. After that, `docs(topic="<tool name>")` gives you the full reference for any tool named below.

## What this is

yorishiro-proxy is a MITM proxy driven entirely through MCP tools. It terminates TLS with its own CA, records every message as a structured L7 view **and** the raw wire bytes, and lets you replay or fuzz anything it recorded.

Supported protocols: HTTP/1.x, HTTP/2, WebSocket, gRPC, gRPC-Web, SSE, and raw TCP. SOCKS5 and HTTP `CONNECT` are both accepted as client-side transports.

## 1. Install and register

```bash
npm i -g @usk6666/yorishiro-proxy     # or download from GitHub Releases
yorishiro-proxy install mcp           # writes .mcp.json for the current project
yorishiro-proxy install mcp --user-scope   # or register at the user level
```

`install mcp` writes a stdio MCP entry with log output redirected to a file — the recommended shape for MCP hosts. The CA certificate is generated on first run and persisted to `~/.yorishiro-proxy/ca/`.

To run the server by hand instead (HTTP MCP transport plus the Web UI):

```bash
yorishiro-proxy server -mcp-http-addr 127.0.0.1:3000 -open-browser
```

The connection info, including the auth token, is written to `~/.yorishiro-proxy/server.json`.

### Serving MCP over HTTPS

The plain HTTP listener (`-mcp-http-addr`) only binds loopback. To reach MCP from another host, add the HTTPS listener with a certificate you supply:

```bash
export YP_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
yorishiro-proxy server -mcp-https-addr 0.0.0.0:8443 \
  -mcp-https-cert /etc/yp/mcp.crt -mcp-https-key /etc/yp/mcp.key
```

- Flags / env: `-mcp-https-addr` (`YP_MCP_HTTPS_ADDR`), `-mcp-https-cert` (`YP_MCP_HTTPS_CERT`), `-mcp-https-key` (`YP_MCP_HTTPS_KEY`). All three go together; a missing one, an unreadable file or a cert/key that do not match stops the server at startup. The address must name a host (`0.0.0.0:8443` or a specific IP, not `:8443`).
- Pass the token through `YP_MCP_HTTP_TOKEN`, not `-mcp-http-token`: command-line arguments are visible to other local users in the process list. Use a random value of at least 32 characters (`openssl rand -hex 32`); a shorter token logs a warning at startup.
- TLS 1.3 only. The certificate is yours: the MITM root CA does not issue it.
- `/mcp` requires the same Bearer token as the plain listener (`Authorization: Bearer <token>`), and `-mcp-tools` applies the same way.
- The Web UI is served at `https://<addr>/` with the same security headers. No HSTS header is sent, so a plain listener on the same host name stays reachable.
- The plain listener keeps running on loopback. Add `-no-http-mcp` to run HTTPS only; then set the token explicitly with `-mcp-http-token` / `YP_MCP_HTTP_TOKEN`, because only the plain listener writes `server.json`, so a generated token could not be read.
- The CLI client connects with `-server-addr https://<host>:<port>` (`YP_CLIENT_ADDR`) and the token in `YP_CLIENT_TOKEN`. `-server-ca <file>` (`YP_CLIENT_CA`) names the PEM CA that signed the certificate and replaces the system CA pool; without it the system pool is used. `YP_CLIENT_CA` is rejected for a plain `host:port` / `http://` target (server.json auto-detect included), so set it alongside an `https://` `YP_CLIENT_ADDR` rather than exporting it globally. A certificate that does not verify is refused, and there is no skip-verify option.

### Limiting the exposed tools

An operator can start the server with `-mcp-tools` (env `YP_MCP_TOOLS`), a comma-separated allowlist of tool names, to give an agent only some tools:

```bash
yorishiro-proxy server -stdio-mcp -no-http-mcp -mcp-tools resend_http,fuzz_http,query,docs
```

- Unlisted tools are absent from `tools/list`, and calling one fails with `unknown tool "<name>"`, the same error as a tool that does not exist. This applies to stdio, HTTP and HTTPS alike.
- Names are exact and case-sensitive; an unknown name or an empty entry (`a,,b`) stops the server at startup. Unset means every tool.
- `docs` is not added for you. Include it so the agent can still read this help.
- No MCP tool can change the list; it is fixed until a restart.
- The Web UI talks to the same `/mcp` endpoint and needs the full tool set. Use an instance without `-mcp-tools` (or the CLI) for operator work.
- The list hides tools, not capabilities. Several tools can send traffic upstream, so leaving out `resend_*` alone does not stop an agent from sending: `resend_*` and `fuzz_*` send requests, `macro` (`run_macro`) runs request chains, `intercept` (`release` / `modify_and_forward`) forwards held and possibly modified traffic, and `grpc_schema` (`discover`) connects to a target's reflection endpoint. Leave out every one of them to block agent-originated traffic.

It is an operator hardening control, not a security boundary between tenants.

## 2. Start a listener

```json
// proxy_start
{"listen_addr": "127.0.0.1:8080"}
```

Two things to know before you call it a second time:

- **Every `proxy_start` call fully resets the session.** Fields you omit revert to defaults — `capture_scope`, `tls_passthrough`, `intercept_rules`, `auto_transform`, `tcp_forwards`, SOCKS5 auth, TLS fingerprint, timeouts. It is not an "apply these extra settings" call.
- For in-session changes (add one intercept rule, change one timeout) use `configure` with `operation: "merge"` or `"replace"` instead.

Full reference: call `docs(topic="proxy_start")` and `docs(topic="configure")`.

## 3. Trust the CA

Set `HTTP_PROXY=http://127.0.0.1:8080` and `HTTPS_PROXY=http://127.0.0.1:8080` in the application under test, or configure its proxy settings directly.

Then fetch the CA certificate and install it into that client's trust store:

```json
// query
{"resource": "ca_cert"}
```

The response carries `persisted`, `cert_path` and `install_hint`. When `persisted` is true, install the file at `cert_path`. The CA is reused across restarts, so this is a one-time step per client.

Without the CA installed, HTTPS targets will fail certificate validation — that is the expected symptom, not a bug.

## 4. Find traffic

Drive the application normally. Then list what was captured:

```json
// query
{"resource": "flows", "limit": 20}
```

Narrow it down with filters:

```json
// query
{"resource": "flows", "filter": {"host": "api.example.com", "method": "POST"}}
```

`filter.protocol` takes a canonical family — `http`, `ws`, `grpc`, `grpc-web`, `sse`, `raw`, `tls-handshake` — and matches `Stream.Protocol` exactly; rows recorded under a legacy spelling (e.g. `HTTP/2`, `SOCKS5+HTTPS`, from older databases or JSONL imports) are not matched. Use `filter.scheme: "https"` to select TLS flows regardless of HTTP version.

Inspect one flow in full:

```json
// query
{"resource": "flow", "id": "<flow-id>"}
```

If a response body is large, pass `include_bodies: false` for metadata only, or `body_max_bytes: 4096` for a per-side cap, so the result stays under the MCP token limit.

Full reference: call `docs(topic="query")`.

## 5. Replay

Each protocol has its own typed resend tool. For HTTP:

```json
// resend_http
{
  "flow_id": "<flow-id>",
  "headers": [
    {"name": "Host", "value": "api.example.com"},
    {"name": "Authorization", "value": "Bearer <other-user-token>"}
  ]
}
```

Any field you omit is inherited from the recorded send. `headers` is an **ordered array of `{name, value}`**, not a map — wire casing, order and duplicates are all significant — and supplying it replaces the inherited header list wholesale.

The siblings are `resend_ws`, `resend_grpc` and `resend_raw`. `resend_raw` sends recorded bytes verbatim, which is what you want for request-smuggling work where header formatting must survive untouched.

Full reference: call `docs(topic="resend_http")`, `docs(topic="resend_ws")`, `docs(topic="resend_grpc")`, `docs(topic="resend_raw")`.

## 6. Fuzz

```json
// fuzz_http
{
  "flow_id": "<flow-id>",
  "positions": [
    {
      "path": "headers[1].value",
      "payloads": ["alice", "bob", "admin", "../../../etc/passwd"]
    }
  ],
  "stop_on_5xx": true
}
```

`path` is a typed path into the recorded `HTTPMessage`: one of `method`, `scheme`, `authority`, `path`, `raw_query`, `body`, `headers[N].name`, `headers[N].value`. Index into the recorded header list you saw in `query resource=flow`.

Variants are the cartesian product of every position, capped at 1000 per call. Results come back via `query resource=fuzz_results`. The siblings are `fuzz_ws`, `fuzz_grpc` and `fuzz_raw`.

Full reference: call `docs(topic="fuzz_http")`.

## 7. Where to go next

| You want to | Call |
|---|---|
| Chain requests, carrying a token from one into the next | `docs(topic="macro")` |
| Write `§var§` variables anywhere | `docs(topic="template-syntax")` |
| Pause a request mid-flight and edit it | `docs(topic="intercept")` |
| Restrict which hosts may be proxied, or mask secrets in tool output | `docs(topic="security")` |
| Export, import or delete recorded flows; rotate the CA | `docs(topic="manage")` |
| Decode gRPC bodies with real field names | `docs(topic="grpc_schema")` |
| See loaded Starlark plugins and their hooks | `docs(topic="plugin_introspect")` |
| Read worked end-to-end assessment workflows | `docs(topic="examples")` |
| List every documentation topic | `docs()` |
