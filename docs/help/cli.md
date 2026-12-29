# cli

Every command-line flag of every yorishiro-proxy subcommand. MCP tool parameters are not listed here: each tool has its own topic (for example `yorishiro-proxy docs query`).

This file is generated from the flag definitions by `TestCLIReference_UpToDate` (package `cmd/yorishiro-proxy`); do not edit it by hand. After changing a flag, regenerate it with:

```sh
MCPTEST_UPDATE_GOLDEN=1 make test-pkg PKG=./cmd/yorishiro-proxy/ RUN='^TestCLIReference_UpToDate$'
```

Every flag can be written with one or two dashes: `-db` and `--db` are the same flag.

## server

Usage: `yorishiro-proxy [server] [flags]`. Starts the proxy and its MCP server; this is also what runs with no subcommand or when the first argument is a flag. The server takes flags only, so a boolean value must be joined to its flag (`-insecure=false`).

```text
  -ca-cert string
    	CA certificate file path (env: YP_CA_CERT)
  -ca-ephemeral
    	use ephemeral in-memory CA (env: YP_CA_EPHEMERAL)
  -ca-key string
    	CA private key file path (env: YP_CA_KEY)
  -config string
    	JSON config file path for proxy defaults (env: YP_CONFIG)
  -db string
    	SQLite database path or project name (env: YP_DB)
    	    project name (no ext, no path sep) -> ~/.yorishiro-proxy/<name>.db
    	    absolute path                      -> used as-is
    	    relative path with extension        -> CWD-relative (default "~/.yorishiro-proxy/yorishiro.db")
  -export-dir string
    	directory confining manage export_flows / import_flows file paths; relative paths resolve against it,
    	    paths outside it are rejected. Must be a dedicated directory used only for exports: MCP callers
    	    can overwrite any file in it (default ~/.yorishiro-proxy/exports) (env: YP_EXPORT_DIR)
  -insecure
    	skip upstream TLS verification (env: YP_INSECURE)
  -log-file string
    	log output file, default stderr (env: YP_LOG_FILE)
  -log-format string
    	log format: text, json (env: YP_LOG_FORMAT) (default "text")
  -log-level string
    	log level: debug, info, warn, error (env: YP_LOG_LEVEL) (default "info")
  -max-concurrent-streams uint
    	HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS advertised to clients; 0 = use H2 default (500) (env: YP_MAX_CONCURRENT_STREAMS)
  -mcp-http-addr string
    	Streamable HTTP MCP listen address; use 0 for OS-assigned port (env: YP_MCP_HTTP_ADDR) (default "127.0.0.1:0")
  -mcp-http-token string
    	HTTP Bearer auth token, auto-generated if empty; also guards -mcp-https-addr (env: YP_MCP_HTTP_TOKEN)
  -mcp-https-addr string
    	HTTPS MCP listen address, off when empty. May be non-loopback (e.g. 0.0.0.0:8443), unlike -mcp-http-addr.
    	    Needs -mcp-https-cert and -mcp-https-key; TLS 1.3 only; /mcp requires the Bearer token (env: YP_MCP_HTTPS_ADDR)
  -mcp-https-cert string
    	PEM certificate (chain) file for -mcp-https-addr (env: YP_MCP_HTTPS_CERT)
  -mcp-https-key string
    	PEM private key file for -mcp-https-addr (env: YP_MCP_HTTPS_KEY)
  -mcp-tools value
    	comma-separated allowlist of MCP tools to expose (default: all tools). Unlisted tools are absent
    	    from tools/list and calling one fails as an unknown tool, on stdio, HTTP and HTTPS. Names are exact,
    	    e.g. resend_http,fuzz_http,query,docs (include docs so the agent can read the help).
    	    The Web UI uses the same /mcp endpoint and needs the full tool set (env: YP_MCP_TOOLS)
  -no-http-mcp
    	disable the plain HTTP MCP transport; -mcp-https-addr is unaffected (env: YP_NO_HTTP_MCP)
  -open-browser
    	open WebUI in browser when HTTP MCP starts (env: YP_OPEN_BROWSER)
  -safety-filter
    	enable SafetyFilter engine (env: YP_SAFETY_FILTER_ENABLED)
  -stdio-mcp
    	start stdio MCP transport in addition to HTTP MCP (env: YP_STDIO_MCP)
  -target-policy-file string
    	target scope policy JSON file path (env: YP_TARGET_POLICY_FILE)
  -tls-fingerprint string
    	TLS fingerprint profile: chrome, firefox, safari, edge, random, none (env: YP_TLS_FINGERPRINT)
  -ui-dir string
    	directory for WebUI static files, overrides embedded assets (env: YP_UI_DIR)
```

### Environment variables

```text
  All flags accept a YP_ prefixed environment variable as fallback.
  Priority: CLI flag > environment variable > config file > default value.
  Naming: replace hyphens with underscores, uppercase (e.g. -log-level -> YP_LOG_LEVEL).
```

### Signals

```text
  SIGHUP  re-read the target scope policy (-target-policy-file, else -config) and
          replace the running Policy Layer; an invalid file is rejected and the
          current policy kept. Without either flag SIGHUP terminates as before.
          The handler is installed once the boot policy loads (log line "target
          scope policy reload enabled"); with it, closing the launching terminal
          reloads instead of stopping the server.
```

## client

Usage: `yorishiro-proxy client` followed by a tool name, its `key=value` parameters and these connection and output flags, which may appear anywhere among the parameters. An address or token not given as a flag comes from the environment variable named in its description, else from `~/.yorishiro-proxy/server.json`.

```text
  -format string
    	output format: json, table, raw, or text (env: YP_CLIENT_FORMAT; docs defaults to text)
  -q	suppress output on success
  -quiet
    	suppress output on success
  -raw
    	raw JSON output without indentation
  -server-addr string
    	server address: host:port, http://host:port or https://host:port (env: YP_CLIENT_ADDR)
  -server-ca string
    	PEM file of the CA trusted for an https:// server; replaces the system CA pool (env: YP_CLIENT_CA; rejected for plain targets, so do not export it globally)
  -token string
    	bearer token (env: YP_CLIENT_TOKEN; prefer the env var to keep the token out of process listings)
```

## client list-servers

Usage: `list-servers [flags]` after `yorishiro-proxy client`. Lists the running server instances recorded in `~/.yorishiro-proxy/server.json`.

```text
  -format string
    	output format: json or table (default "json")
```

## docs

Usage: `yorishiro-proxy docs [topic] [section] [flags]`. Prints a document embedded in the binary, so no server is needed: no topic lists every topic, and a section limits the output to that heading.

```text
  -search string
    	search every document's body for this text (case-insensitive substring)
  -section string
    	print only this section of the topic (heading text or slug, case-insensitive)
```

## install

Usage: `yorishiro-proxy install [target] [flags]`. Targets: `ca`, `mcp`, `playwright`; with no target, all components (MCP + CA) are installed.

```text
  -ca-dir string
    	CA certificate output directory
  -interactive
    	enable interactive prompts (wizard mode)
  -listen-addr string
    	proxy listen address (default "127.0.0.1:8080")
  -trust
    	register CA in OS trust store (requires sudo)
  -user-scope
    	register in user scope (~/.claude/settings.json) instead of project (.mcp.json)
```

## upgrade

Usage: `yorishiro-proxy upgrade [flags]`. Checks GitHub Releases for a newer version and, unless -check is given, downloads it and replaces the running binary.

```text
  -check
    	check for updates without downloading
```

## version

Usage: `yorishiro-proxy version`. Prints the version. No flags.

## help

Usage: `yorishiro-proxy help`. Prints the top-level usage, the same as `yorishiro-proxy -h`. No flags.
