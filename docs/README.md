# yorishiro-proxy documentation

Every document lives in this directory and is read on GitHub. The help topics in [`help/`](help/) are also embedded in the binary: run `yorishiro-proxy docs` to list them and `yorishiro-proxy docs <topic>` to read one with no server running, or call the MCP `docs` tool from an agent. Each topic below is named by the value those commands take.

## Using yorishiro-proxy

### Start here

- [getting-started](help/getting-started.md) -- first session, from MCP setup to replay and fuzz
- [examples](help/examples.md) -- copy-paste workflows for common assessment tasks
- [docs](help/docs.md) -- the `docs` tool and subcommand themselves

### Configuration and setup

- [cli](help/cli.md) -- every command-line flag of every subcommand
- [config-file](help/config-file.md) -- the JSON config file loaded with `-config`
- [tls](help/tls.md) -- TLS fingerprinting, passthrough, mTLS client certificates and verification
- [upstream-proxy](help/upstream-proxy.md) -- chaining through an upstream HTTP or SOCKS5 proxy
- [ca-certificate](help/ca-certificate.md) -- installing and trusting the CA certificate
- [multi-agent](help/multi-agent.md) -- sharing one proxy among several agents
- [proxychains](help/proxychains.md) -- routing any program through the SOCKS5 listener
- [mcp-prompts](help/mcp-prompts.md) -- the vulnerability-verification playbooks shipped as MCP prompts

### Concepts

- [flows](help/flows.md) -- the flow data model
- [template-syntax](help/template-syntax.md) -- the `§name§` variable syntax
- [codecs](help/codecs.md) -- the built-in codecs and encoding chains

### MCP tools

- [proxy_start](help/proxy_start.md), [proxy_stop](help/proxy_stop.md) -- start and stop listeners
- [configure](help/configure.md) -- change a running proxy's settings
- [query](help/query.md) -- read flows, status, config and results
- [manage](help/manage.md) -- delete, export and import flows; regenerate the CA
- [intercept](help/intercept.md) -- release, modify or drop held traffic
- [security](help/security.md) -- target scope, rate limits, budget and SafetyFilter
- [macro](help/macro.md) -- multi-step request sequences
- [resend_http](help/resend_http.md), [resend_ws](help/resend_ws.md), [resend_grpc](help/resend_grpc.md), [resend_raw](help/resend_raw.md) -- replay or construct traffic
- [fuzz_http](help/fuzz_http.md), [fuzz_ws](help/fuzz_ws.md), [fuzz_grpc](help/fuzz_grpc.md), [fuzz_raw](help/fuzz_raw.md) -- fuzz from payload lists
- [grpc_schema](help/grpc_schema.md) -- register `.proto` schemas
- [plugin_introspect](help/plugin_introspect.md) -- loaded plugins and their hooks

### Plugins

- [plugins](help/plugins.md) -- overview and configuration
- [plugin-writing](help/plugin-writing.md) -- writing a plugin
- [plugin-hooks](help/plugin-hooks.md) -- the hook surface
- [plugin-data](help/plugin-data.md) -- the `msg` dict per protocol and event
- [plugin-examples](help/plugin-examples.md) -- complete example plugins

### Protocols

- [protocol-http](help/protocol-http.md) -- HTTP/1.x
- [protocol-https-mitm](help/protocol-https-mitm.md) -- HTTPS interception
- [protocol-http2](help/protocol-http2.md) -- HTTP/2
- [protocol-grpc](help/protocol-grpc.md) -- gRPC
- [protocol-grpc-web](help/protocol-grpc-web.md) -- gRPC-Web
- [protocol-websocket](help/protocol-websocket.md) -- WebSocket
- [protocol-sse](help/protocol-sse.md) -- Server-Sent Events
- [protocol-raw-tcp](help/protocol-raw-tcp.md) -- raw TCP
- [protocol-socks5](help/protocol-socks5.md) -- SOCKS5

## Web UI

These pages need screenshots, so they are read on GitHub and are not embedded in the binary.

- [Overview](webui/overview.md)
- [Flows](webui/flows.md)
- [Dashboard](webui/dashboard.md)
- [Intercept](webui/intercept.md)
- [Resend](webui/resender.md)
- [Fuzz](webui/fuzzer.md)
- [Macros](webui/macros.md)
- [Plugins](webui/plugins.md)
- [Security](webui/security.md)
- [Settings](webui/settings.md)

## Design

- [RFC-001: Envelope + Layered Connection Model](rfc/envelope.md) ([日本語版](rfc/envelope-ja.md))
- [RFC-001 implementation guide](rfc/envelope-implementation.md)
- [Plugin migration: legacy hooks to `register_hook`](rfc/plugin-migration.md)

## Writing documentation

- [Documentation writing guide](writing-guide.md) -- where documents go and how help topics are written
