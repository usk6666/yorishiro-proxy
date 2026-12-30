# docs

Self-service documentation for this MCP server. Every help document that ships with yorishiro-proxy is reachable through this one tool, so an agent never has to guess parameter syntax.

## Parameters

### topic (string, optional)
The document to return. Omit it to receive the topic index.

Every MCP tool name is a topic — `proxy_start`, `proxy_stop`, `query`, `manage`, `macro`, `intercept`, `configure`, `security`, `resend_http`, `resend_ws`, `resend_grpc`, `resend_raw`, `fuzz_http`, `fuzz_ws`, `fuzz_grpc`, `fuzz_raw`, `plugin_introspect`, `grpc_schema` — plus the concept topics `getting-started`, `examples`, `template-syntax`, `cli` (every command-line flag) and `docs` (this document). The guides cover configuration and setup (`config-file`, `tls`, `upstream-proxy`, `codecs`, `flows`, `ca-certificate`, `multi-agent`, `proxychains`, `mcp-prompts`), plugins (`plugins`, `plugin-writing`, `plugin-hooks`, `plugin-data`, `plugin-examples`) and each protocol (`protocol-http`, `protocol-https-mitm`, `protocol-http2`, `protocol-grpc`, `protocol-grpc-web`, `protocol-websocket`, `protocol-sse`, `protocol-raw-tcp`, `protocol-socks5`).

An unknown topic returns an error listing every valid topic.

### section (string, optional)
Return only one heading-anchored section instead of the whole document. Requires `topic`.

- Matching is case-insensitive and whitespace-trimmed.
- Both the literal heading text and its GitHub-style slug work: `section="Variable substitution syntax"` and `section="variable-substitution-syntax"` select the same section.
- Addressable levels are `##` through `####`. Every help document is held to that depth by a test, so no section exists that the index or the unknown-section outline does not list. The `#` document title is not addressable — `docs(topic=X)` already returns it.
- A match includes its sub-sections: selecting an `##` heading returns its `###` and `####` children too.
- When two sections share a heading text, the first is returned with a trailing note saying how many share it. `section=` cannot reach the later ones; call `docs(topic=X)` without `section=` to get the whole document instead.
- An unknown section returns an error listing that topic's `##`–`####` outline, spelled exactly as it must be passed back.

### search (string, optional)
Search the body of every document for a word instead of browsing the index. Use it when the word you need — a field name such as `blocked_by`, an error string, an option — is not among the index's topic names, summaries or `##` headings.

- Matching is a case-insensitive substring match of the literal text. There is no regular-expression syntax and no ranking: `(?` and `.` match themselves.
- Each matching line is one hit, in index order and then document order. A hit gives the topic, the nearest `##`–`####` heading above the line, and the line itself; a long line is cut to the text around the match, with `…` marking the cut ends. Lines inside code blocks are searched too, but a `#` comment in a code block is never taken for a heading.
- The topic and heading of a hit can be passed straight back: `docs(topic="<topic>", section="<heading>")`. A hit with no heading is in the document's introduction; read it with `docs(topic="<topic>")`.
- At most 20 hits are listed. The result always states the total, and when hits were left out it also gives the count per topic so you can narrow with `topic`.
- Add `topic` to search one document only. An unknown topic returns the usual error listing every topic.
- `search` cannot be combined with `section`: drop `section` to search, or drop `search` to read the section.
- No match is not an error; the result says `0 matches` and points back to `docs()`.

## The index

`docs()` with no arguments lists every topic with its one-line summary, an estimated token cost, and its `##` section names. Use it to decide between a full document and a section fetch. The guides (`config-file`, `plugins`, the `protocol-*` topics and the others listed under `topic`) are listed without their section names to keep the index small; they have sections all the same, and an unknown `section=` returns a guide's outline.

`est_tokens` is a `chars/4` heuristic, not a tokenizer count. Treat it as an order-of-magnitude hint.

## Usage Examples

### List every topic
```json
// docs
{}
```

### Read a whole tool reference
```json
// docs
{"topic": "fuzz_http"}
```

### Read one section of a large document
```json
// docs
{"topic": "macro", "section": "Variable substitution syntax"}
```

### The same section by slug
```json
// docs
{"topic": "macro", "section": "variable-substitution-syntax"}
```

### Search every document
```json
// docs
{"search": "blocked_by"}
```

### Search one document
```json
// docs
{"topic": "macro", "search": "blocked_by"}
```

## From the CLI

The same documents are reachable without a running server, because they are embedded in the binary (USK-1037):

```
yorishiro-proxy docs                                        # the topic index
yorishiro-proxy docs macro                                  # a whole document
yorishiro-proxy docs macro "Variable substitution syntax"   # one section
yorishiro-proxy docs macro --section variable-substitution-syntax
yorishiro-proxy docs --search blocked_by                    # search every document
yorishiro-proxy docs macro --search blocked_by              # search one document
```

The topic and section are bare positional words; `--section` is accepted as an alternative to the second positional, and giving both is an error. `--search <term>` takes the place of the section: it may come before or after the topic, and combining it with a section (positional or `--section`) is an error. Each hit prints its topic and heading, which can be passed straight to `yorishiro-proxy docs <topic> "<heading>"`. This subcommand opens no socket, so it works before `proxy_start`, before MCP registration, and when nothing is listening at all.

Against a *running* server the MCP tool is also reachable through the generic client path, which uses `key=value` instead: `yorishiro-proxy client docs topic=macro section="Variable substitution syntax"` or `yorishiro-proxy client docs search=blocked_by`. The two print the same document; only the argument grammar differs.

## Notes

- Documents are returned verbatim from the binary's embedded copy; there is no filesystem or network read, and no output size cap.
- The Output SafetyFilter is not applied to docs results. These are static in-repo documents with no wire-captured content, and masking would corrupt the sample values that `docs(topic="security")` uses to explain the PII presets.
- The same documents remain registered as MCP resources under `yorishiro://help/<topic>` for hosts that browse resources. The docs tool exists because most hosts never fetch a resource on the model's behalf.
