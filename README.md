<p align="center">
  <img src="docs/images/yorishiro-proxy-logo.svg" alt="Yorishiro Proxy" width="600">
</p>

<p align="center">
  <strong>AI-First MITM Proxy Tool</strong><br>
  A network proxy for AI agents — intercept, record, and replay traffic through MCP.
</p>

<p align="center">
  <a href="https://github.com/usk6666/yorishiro-proxy/actions/workflows/ci.yml"><img src="https://github.com/usk6666/yorishiro-proxy/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/usk6666/yorishiro-proxy"><img src="https://api.scorecard.dev/projects/github.com/usk6666/yorishiro-proxy/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.npmjs.com/package/@usk6666/yorishiro-proxy"><img src="https://img.shields.io/npm/v/@usk6666/yorishiro-proxy" alt="npm version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<p align="center">
  <a href="README-ja.md">日本語</a>
</p>

> **Beta** — yorishiro-proxy is under active development. APIs, configuration formats, and protocol behavior may change between minor versions. Non-HTTP/HTTPS protocols (gRPC, WebSocket, Raw TCP, SOCKS5) are at an earlier stage of maturity and may have known limitations.

---

Yorishiro Proxy runs as an [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server, giving AI agents full control over proxy operations through a typed-per-protocol MCP tool surface. Designed for use with Claude Code and other MCP-compatible agents, it enables automated security testing workflows without manual UI interaction. An embedded Web UI is also available for visual inspection and interactive use.

<p align="center">
  <img src="docs/images/yorishiro-proxy_webui_flows.png" alt="Web UI - Flows" width="800">
</p>

## Features

- **Traffic Interception & Recording** -- MITM proxy with automatic CA certificate management
- **Per-Protocol Resend** -- Replay recorded flows with typed schemas (`resend_http`, `resend_ws`, `resend_grpc`, `resend_raw`) including header/body/URL overrides, JSON patches, and raw byte editing
- **Per-Protocol Fuzz** -- Typed fuzzers (`fuzz_http`, `fuzz_ws`, `fuzz_grpc`, `fuzz_raw`) with payload sets and position-driven mutations
- **Macro** -- Multi-step request sequences with variable extraction and template substitution
- **Intercept** -- Hold and inspect requests/responses in real time, then release, modify, or drop
- **Auto-Transform** -- Automatic request/response modification rules for matching traffic
- **Target Scope** -- Two-layer security boundary (Policy + Agent) to restrict reachable hosts
- **Multi-Protocol** -- HTTP/1.x, HTTPS (MITM), HTTP/2 (h2c/h2), gRPC, gRPC-Web, WebSocket, SSE, Raw TCP, SOCKS5
- **Multi-Listener** -- Multiple proxy listeners on different ports simultaneously
- **mTLS Client Certificates** -- Per-host client certificate support for mutual TLS authentication
- **TLS Verification Control** -- Per-host TLS verification and custom CA configuration
- **Flow Timing** -- Per-phase timing recording (DNS, connect, TLS handshake, request, response) on each flow
- **Flow Export/Import** -- JSONL, HAR 1.2, and cURL export formats
- **SOCKS5 Listener** -- SOCKS5 proxy with optional username/password authentication for proxychains integration
- **Upstream Proxy** -- Chain through HTTP or SOCKS5 proxies
- **Streamable HTTP MCP** -- Multi-agent shared access with Bearer token authentication
- **AI Safety** -- SafetyFilter blocks destructive payloads (DROP TABLE, rm -rf, etc.) at the Input Filter before they reach the target; Output Filter masks PII (credit card numbers, email addresses, phone numbers, etc.) in responses before returning to AI agents while preserving raw data in the flow store; rate limiting (global/per-host RPS) and diagnostic budgets (request count/duration limits) with two-layer Policy+Agent architecture
- **Plugin System** -- Extend proxy behavior with [Starlark](https://github.com/google/starlark-go) scripts using the typed `register_hook(protocol, event, phase)` API; introspect loaded hooks via `plugin_introspect`
- **Web UI** -- Embedded React/Vite dashboard for visual inspection and interactive testing

## Quick Start

### 1. Get the Binary

Install via npm / npx (the correct prebuilt binary for your platform is fetched automatically as an optional dependency — no postinstall, no network fetch at install time):

```bash
# Install globally
npm i -g @usk6666/yorishiro-proxy

# Or run without installing
npx @usk6666/yorishiro-proxy install
```

Alternatively, download a prebuilt binary from the [GitHub Releases](https://github.com/usk6666/yorishiro-proxy/releases) page, or build from source:

```bash
git clone https://github.com/usk6666/yorishiro-proxy.git
cd yorishiro-proxy
make build    # outputs bin/yorishiro-proxy
```

> The npm distribution, GitHub Releases, and the `yorishiro-proxy upgrade` self-update path all coexist — use whichever fits your workflow.

#### Verify a release binary

From v0.25.0 on, the release workflow signs a build provenance attestation for every GitHub Release binary and for `checksums.txt`. With the [GitHub CLI](https://cli.github.com/) you can check that a file was built by this repository's release workflow:

```bash
gh attestation verify yorishiro-proxy-v0.25.0-linux-amd64 \
  --repo usk6666/yorishiro-proxy \
  --signer-workflow usk6666/yorishiro-proxy/.github/workflows/release.yml
```

Add `--source-ref refs/tags/v0.25.0` to also require that tag. `checksums.txt` alone only detects a damaged download: whoever can replace a release binary can replace the checksums too.

The npm platform packages contain the same binaries, so the same command works on the binary inside them (`bin/yorishiro-proxy`, or `bin/yorishiro-proxy.exe` on Windows). npm has a separate provenance attestation, which covers the published package rather than the binary; `npm audit signatures` checks it for the packages installed in a project. `yorishiro-proxy upgrade` compares the download with `checksums.txt` and does not check the attestation.

### 2. Configure MCP

The easiest way to set up MCP integration is with the `install` subcommand:

```bash
# Configure MCP for the current project (writes .mcp.json)
yorishiro-proxy install mcp

# Or configure at the user level (~/.claude/settings.json)
yorishiro-proxy install mcp --user-scope
```

This generates the correct `.mcp.json` entry with stdio MCP transport enabled and log output redirected to a file -- the recommended configuration for MCP clients like Claude Code.

The CA certificate is automatically generated on first run and persisted to `~/.yorishiro-proxy/ca/`.

### 3. Start the Server Standalone

You can also start the server directly. By default, it launches an HTTP MCP server on a random loopback port and writes the connection info to `~/.yorishiro-proxy/server.json`:

```bash
# Start with default settings
yorishiro-proxy server

# Start on a fixed port with browser auto-open
yorishiro-proxy server -mcp-http-addr 127.0.0.1:3000 -open-browser
```

On startup, the log prints the Web UI URL:

```
WebUI available url=http://127.0.0.1:3000/
```

The authentication token is written to `~/.yorishiro-proxy/server.json` and included in the URL at debug log level (`-log-level debug`).

The plain HTTP MCP listener only binds loopback. To reach MCP from another host, add an HTTPS listener (TLS 1.3, your own certificate, Bearer token still required; `-mcp-tools` applies to it too):

```bash
export YP_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
yorishiro-proxy server -mcp-https-addr 0.0.0.0:8443 \
  -mcp-https-cert /etc/yp/mcp.crt -mcp-https-key /etc/yp/mcp.key
```

The env vars are `YP_MCP_HTTPS_ADDR`, `YP_MCP_HTTPS_CERT` and `YP_MCP_HTTPS_KEY`. With `-no-http-mcp` the HTTPS listener runs alone, and `-mcp-http-token` must then be set explicitly (no `server.json` is written). Pass the token through `YP_MCP_HTTP_TOKEN` rather than `-mcp-http-token`, which other local users can read from the process list, and use a random value of at least 32 characters (shorter tokens log a warning at startup). See `yorishiro-proxy docs getting-started` for details.

To call tools from the CLI over HTTPS, give the `https://` address and the PEM file of the CA that signed the certificate (the token goes in `YP_CLIENT_TOKEN`, as server.json is not read for https; `YP_CLIENT_CA` also works, but it is rejected for plain `host:port` / `http://` targets, including server.json auto-detect, so set it together with an `https://` `YP_CLIENT_ADDR` rather than exporting it globally; without it the system CA pool is used, and there is no option to skip verification):

```bash
yorishiro-proxy client query resource=status \
  -server-addr https://mcp.example.internal:8443 -server-ca /etc/yp/mcp-ca.crt
```

### 4. First Capture

Once the MCP server is running, the AI agent can start capturing traffic:

```
1. Start the proxy       -> proxy_start with listen_addr "127.0.0.1:8080"
2. Set HTTP_PROXY        -> point your target application at the proxy
3. Install the CA cert   -> query ca_cert to get the certificate path
4. Browse / send traffic -> captured flows appear in query flows
5. Inspect & replay      -> use resend to replay with modifications
```

## MCP Tools

All proxy operations are exposed through typed MCP tools:

| Tool | Purpose |
|------|---------|
| `proxy_start` | Start a proxy listener with capture scope, TLS passthrough, intercept rules, auto-transform, TCP forwarding, and protocol settings |
| `proxy_stop` | Graceful shutdown of one or all listeners |
| `configure` | Runtime configuration changes (upstream proxy, capture scope, TLS passthrough, intercept rules, auto-transform, connection limits) |
| `query` | Unified information retrieval: flows, flow details, messages, proxy status, config, CA certificate, intercept queue, macros, fuzz jobs/results. Accepts a Protocol family filter (`http`/`ws`/`grpc`/`grpc-web`/`sse`/`raw`/`tls-handshake`) |
| `resend_http` / `resend_ws` / `resend_grpc` / `resend_raw` | Replay recorded flows with the protocol-typed schema (HTTPMessage / WSMessage / GRPC{Start,Data,End}Message / RawMessage); supports header/body/URL overrides, JSON patches, raw byte patches, and dry-run |
| `fuzz_http` / `fuzz_ws` / `fuzz_grpc` / `fuzz_raw` | Position-driven payload fuzzing with per-variant safety gating |
| `macro` | Define and execute multi-step macro workflows with variable extraction, guards, and hooks |
| `intercept` | Act on intercepted requests: release, modify and forward, or drop |
| `manage` | Manage flow data (delete/export/import) and CA certificate regeneration |
| `security` | Configure target scope rules, rate limits, diagnostic budgets, and SafetyFilter inspection (Policy Layer + Agent Layer) |
| `plugin_introspect` | Read-only listing of loaded Starlark plugins and their `(protocol, event, phase)` hook registrations |
| `grpc_schema` | Register, list, unregister, and clear protobuf descriptor sets used to decode and encode gRPC payloads |
| `docs` | Self-service reference for every tool: topic index, full documents, or a single heading-anchored section |

## Web UI

The embedded Web UI is served on the HTTP MCP address (enabled by default).

| Page | Description |
|------|-------------|
| **Flows** | Flow list with filtering by protocol, method, status code, and URL pattern |
| **Dashboard** | Flow statistics overview with real-time traffic summary |
| **Intercept** | Real-time request/response interception with inline editing |
| **Resender** | Replay requests with overrides, JSON patches, raw HTTP editing, and dry-run preview (per-protocol UIs) |
| **Fuzz** | Create and manage fuzz campaigns with payload sets and result analysis |
| **Macros** | Multi-step request workflows with variable extraction |
| **Security** | Target scope configuration (Policy + Agent Layer) with URL testing |
| **Plugins** | Read-only view of loaded Starlark plugins and their hook registrations |
| **Settings** | Proxy control, TLS passthrough, auto-transform rules, CA management, and more |

The Web UI communicates with the backend via Streamable HTTP MCP -- the same protocol used by AI agents.

## Supported Protocols

| Protocol | Detection | Notes |
|----------|-----------|-------|
| HTTP/1.x | Automatic | Forward proxy mode |
| HTTPS | CONNECT | MITM with dynamic certificate issuance |
| HTTP/2 | h2c / ALPN | Both cleartext and TLS, with per-stream flow display |
| gRPC | HTTP/2 content-type | Service/method extraction, streaming support, structured metadata display |
| WebSocket | HTTP Upgrade | Message-level recording with per-message display |
| Raw TCP | Fallback | Captures any unrecognized protocol, with TCP forwarding mappings |

## CLI

yorishiro-proxy provides the following subcommands:

| Subcommand | Description |
|------------|-------------|
| `server` | Start the proxy server (default when no subcommand given) |
| `client` | Call MCP tools on a running server via CLI |
| `docs` | Print the built-in tool documentation (works offline, no server required) |
| `install` | Install and configure components (MCP, CA, Playwright) |
| `upgrade` | Check for and install updates from GitHub Releases |
| `version` | Print version information |
| `help` | Show the top-level usage (same as `-h`) |

Flags with no subcommand start the server (`yorishiro-proxy -db pentest-2026`). Any other first word must be one of the subcommands above; an unknown one (for example a typo such as `serevr`) is an error rather than a silently started server. The server takes flags only, so a boolean value must be joined to its flag (`-insecure=false`, not `-insecure false`).

The `client` subcommand connects to a running server and calls MCP tools with `key=value` parameters, providing a lightweight interface for scripting and ad-hoc pentest workflows:

```bash
yorishiro-proxy client query resource=status
yorishiro-proxy client proxy_start listen_addr=127.0.0.1:8080
yorishiro-proxy client query resource=flows limit=10
```

The `docs` subcommand prints the same reference documentation the MCP `docs` tool serves, straight from the binary -- no server, no network:

```bash
yorishiro-proxy docs                  # topic index
yorishiro-proxy docs macro            # full reference for the macro tool
yorishiro-proxy docs macro --section "Variable substitution syntax"
```

Every flag of every subcommand (server flags, client connection options) and their environment variables is listed in [`docs/help/cli.md`](docs/help/cli.md), generated from the flag definitions; the binary prints the same file with `yorishiro-proxy docs cli`.

## Architecture

```
Layer 4 TCP Listener
  -> Protocol Detection (peek bytes / ALPN)
    -> Connection Stack (TCP -> TLS -> HTTP/1 | HTTP/2 -> WS | gRPC | gRPC-Web | SSE | Raw)
      -> Pipeline (HostScope -> HTTPScope -> Safety -> PluginPre -> Intercept -> Transform -> PluginPost -> Record [-> UpgradeStep])
        -> Flow Recording (L7 Message + L4 Envelope.Raw)
          -> MCP Tool (Intercept / Replay / Search / Plugin Introspect)
```

- Accepts connections at Layer 4 (TCP) and builds a per-connection `Layer` stack
- No external proxy libraries -- built on the Go standard library
- MCP-first: all operations are exposed exclusively as MCP tools
- Embedded Web UI built with React/Vite, served via Streamable HTTP

For the design rationale and data model, see [RFC-001 Envelope + Layered Connection Model](docs/rfc/envelope.md).

## Documentation

The documentation lives in this repository: start from the table of contents in [`docs/README.md`](docs/README.md). The help topics are also built into the binary, so `yorishiro-proxy docs` lists them and `yorishiro-proxy docs <topic>` prints one with no server running; agents read the same topics through the MCP `docs` tool.

## Contributing

Contributions are welcome! Please open an issue first to discuss what you'd like to change.

### Development hooks

Run `make install-hooks` once per clone. It installs a pre-commit hook in the shared git directory, so it covers every worktree of that clone. The hook runs two checks:

- **gitleaks** scans the staged diff and blocks a commit that adds something that looks like a credential.
- **gofmt** checks the staged content of each staged `.go` file (not the working tree) and blocks the commit if it is not gofmt-formatted. The message names the files and the command that fixes them. If `go` is not on your PATH, this check is skipped with a warning; CI's `lint` job runs the same check.

`git commit --no-verify` skips both checks. Use it only when:

- gitleaks cannot be downloaded or installed (for example, you are offline). CI's `secrets-scan` job still scans the PR.
- your local Go's gofmt disagrees with CI's (Go 1.25) on a file. Check the file with Go 1.25's gofmt first.

Do not use it for a gitleaks false positive: add a `gitleaks:allow` comment on that line instead. Do not use it to commit unformatted code.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full license text.

The binaries also contain third-party Go modules and npm packages. From v0.25.0 on, releases ship their licenses as `THIRD_PARTY_LICENSES.txt`, attached to the GitHub Release and included in each npm platform package.
