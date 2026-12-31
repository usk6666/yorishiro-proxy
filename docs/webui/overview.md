# Web UI overview

The yorishiro-proxy Web UI provides a browser-based interface for inspecting captured traffic, managing proxy settings, and running security testing tools. It is served automatically when you enable the Streamable HTTP transport.

## Opening the Web UI

The Web UI is embedded in the binary and served on the same address as the plain HTTP MCP transport, which is on by default. See [getting-started](../help/getting-started.md) for starting the server and [cli](../help/cli.md) for the `-mcp-http-addr`, `-mcp-http-token` and `-open-browser` flags.

The browser authenticates with the MCP Bearer token, passed once in the URL:

```
http://127.0.0.1:9090/?token=<token>
```

- `-open-browser` opens this URL, token included, when the server starts.
- The Web UI removes `token` from the address bar and keeps the token in the tab's session storage. A new tab or a reopened browser needs the token URL again.
- When the server rejects the token (HTTP 401), the header shows "Re-open using the token URL from server logs". Open the Web UI again with `?token=` and the current token.

## How it works

The Web UI is a React single-page application that calls the proxy's MCP tools over Streamable HTTP. Every action in the UI -- querying flows, starting a listener, releasing an intercepted request -- is an MCP tool call, so the Web UI can do what any MCP client can, through the same tools ([query](../help/query.md), [intercept](../help/intercept.md), [resend_http](../help/resend_http.md), [fuzz_http](../help/fuzz_http.md) and the rest).

```
Browser (React SPA)
  → Streamable HTTP transport
    → MCP Server
      → MCP Tools (query, configure, intercept, resend_*, fuzz_*, ...)
```

## Pages

The sidebar lists the pages in this order:

| Page | Description |
|------|-------------|
| [Flows](flows.md) | Browse and filter captured flows of every protocol, and open a flow's detail view |
| [Dashboard](dashboard.md) | Proxy status, traffic statistics, rate limit and budget widgets |
| [Intercept](intercept.md) | Review held requests, responses and frames, then release, modify or drop them |
| [Resend](resender.md) | Edit and resend a captured flow, or replay a raw TCP flow |
| [Fuzz](fuzzer.md) | Start fuzz campaigns and browse their jobs and results |
| [Macros](macros.md) | Define and run multi-step request sequences |
| [Plugins](plugins.md) | Loaded Starlark plugins and their hook registrations |
| [Security](security.md) | Target scope, rate limits, diagnostic budget and safety filter |
| [Settings](settings.md) | Listeners, capture scope, TLS, intercept and transform rules, gRPC schemas, CA certificate |

## Related pages

- [Getting started](../help/getting-started.md) -- Getting started with the proxy and configuring MCP transports
- [Architecture](../rfc/envelope.md) -- System architecture overview
