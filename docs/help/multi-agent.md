# Multi-agent sharing

yorishiro-proxy supports simultaneous connections from multiple AI agents through its Streamable HTTP transport. This guide covers setting up shared proxy access with authentication, so that several agents can collaborate on the same assessment.

## How it works

By default, yorishiro-proxy starts an HTTP MCP transport on a random loopback port, allowing multiple agents to connect over HTTP and share the same proxy instance, flow store, and configuration. It writes the address and Bearer token to `~/.yorishiro-proxy/server.json` (`addr`, `token`, `pid`, `started_at`), where the [`client`](cli.md) subcommand finds them on its own. To use a fixed address for sharing, specify `-mcp-http-addr`.

Two more server flags matter here (see [cli](cli.md) for the full list):

- `-mcp-https-addr` (with `-mcp-https-cert` / `-mcp-https-key`) also serves MCP over HTTPS, and may bind a non-loopback address; it uses the same token.
- `-no-http-mcp` turns the plain HTTP transport off; at least one of `-stdio-mcp` or `-mcp-https-addr` must then be set, or the server refuses to start.

The Streamable HTTP endpoint also serves the embedded Web UI, so you get both multi-agent MCP access and a visual dashboard on the same address.

## Setting up Streamable HTTP

### Use a fixed HTTP MCP address

By default, the HTTP MCP transport listens on a random port. For multi-agent setups, use a fixed address with `-mcp-http-addr`:

```json
{
  "mcpServers": {
    "yorishiro-proxy": {
      "command": "/path/to/bin/yorishiro-proxy",
      "args": [
        "server",
        "-stdio-mcp",
        "-log-file", "/tmp/yorishiro-proxy.log",
        "-mcp-http-addr", "127.0.0.1:3000"
      ]
    }
  }
}
```

When the proxy starts, it logs the access URL at Info level, without the token:

```
WebUI available url=http://127.0.0.1:3000/
```

The URL with `?token=<token>` is logged only at Debug level (`-log-level debug`). Otherwise read the token from `server.json`.

### Set a fixed token

By default, the token is regenerated on each launch. To use a stable token that you can share with other agents, set it explicitly:

```json
{
  "mcpServers": {
    "yorishiro-proxy": {
      "command": "/path/to/bin/yorishiro-proxy",
      "args": [
        "server",
        "-stdio-mcp",
        "-log-file", "/tmp/yorishiro-proxy.log",
        "-mcp-http-addr", "127.0.0.1:3000"
      ],
      "env": {
        "YP_MCP_HTTP_TOKEN": "<token>"
      }
    }
  }
}
```

Replace `<token>` with a random value of at least 32 characters, for example the output of `openssl rand -hex 32`; with `-mcp-https-addr` set, a shorter token logs a warning at startup. Pass it through `YP_MCP_HTTP_TOKEN` rather than `-mcp-http-token`: command-line arguments are visible to other local users in the process list.

## Bearer token authentication

All Streamable HTTP requests require a Bearer token in the `Authorization` header. The first agent that launches yorishiro-proxy through stdio gets automatic access. Additional agents connecting over HTTP must include the token.

### Connecting an additional agent

Configure the second agent's MCP client to connect to the Streamable HTTP endpoint. The exact configuration depends on the MCP client, but the connection requires:

- **URL**: `http://127.0.0.1:3000/mcp`
- **Authorization**: `Bearer <token>`

For Claude Code, you can configure a Streamable HTTP MCP server in `.mcp.json`:

```json
{
  "mcpServers": {
    "yorishiro-proxy-remote": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:3000/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

## Simultaneous connections

Multiple agents can connect to the same yorishiro-proxy instance and perform operations concurrently:

- **Shared flow store** -- all agents see the same captured flows
- **Shared configuration** -- changes made by one agent (e.g., capture scope, intercept rules) affect all agents
- **Shared listeners** -- `proxy_start` without `name` targets the `default` listener and fails if it is already running, so an agent that wants its own listener passes a `name` (see [proxy_start](proxy_start.md)). `proxy_stop` without `name` stops **every** listener, including the ones other agents started; pass `name` to stop only yours
- **Independent operations** -- each agent can run its own resend, fuzz, and macro operations

### Use case: Parallel testing

One common pattern is to divide testing responsibilities across agents:

**Agent A** -- handles reconnaissance and traffic capture:

```json
// proxy_start
{
  "listen_addr": "127.0.0.1:8080",
  "capture_scope": {
    "includes": [{"hostname": "target.example.com"}]
  }
}
```

**Agent B** -- runs fuzzing campaigns on captured flows:

```json
// fuzz_http
{
  "flow_id": "<flow-id-from-agent-a>",
  "positions": [
    {
      "path": "body",
      "payloads": [
        "{\"user_id\":1}",
        "{\"user_id\":2}",
        "{\"user_id\":3}"
      ]
    }
  ],
  "tag": "agent-b-idor"
}
```

**Agent C** -- reviews the fuzz results and performs targeted resends:

```json
// query
{
  "resource": "flow",
  "id": "<flow-id>"
}
```

### Use case: Human + AI collaboration

A security researcher uses the Web UI for visual inspection while an AI agent drives automated testing:

1. The AI agent starts the proxy and captures traffic via MCP tools
2. The researcher opens the Web UI at `http://127.0.0.1:3000/?token=<token>` to browse flows visually
3. The AI agent runs fuzz campaigns
4. The researcher reviews results in the Fuzz page of the Web UI
5. Both can use the Resender to replay interesting requests

## Session management

### Checking connection status

Any connected agent can check the proxy status:

```json
// query
{"resource": "status"}
```

This returns the number of active connections, total flows, uptime, and other health metrics.

### Configuration coordination

Since configuration is shared, agents should coordinate to avoid conflicting changes. For example, if one agent narrows the capture scope, it affects all agents.

Use `query config` to check the current configuration before making changes:

```json
// query
{"resource": "config"}
```

### Rate limits and budgets

Rate limits and diagnostic budgets apply globally across all agents. If Agent A sets a rate limit of 10 RPS, the combined traffic from all agents is subject to that limit.

```json
// security
{
  "action": "set_rate_limits",
  "params": {
    "max_requests_per_second": 20,
    "max_requests_per_host_per_second": 10
  }
}
```

Check current budget usage:

```json
// security
{"action": "get_budget", "params": {}}
```

## Related pages

- [getting-started](getting-started.md) -- MCP setup guide
