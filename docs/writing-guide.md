# Documentation writing guide

How to write yorishiro-proxy's documentation. Most of it is about the help topics in `docs/help/`: they are embedded in the binary and read by AI agents through the MCP `docs` tool and the CLI `docs` subcommand, usually one topic at a time and with no other context. The rules below follow from that reader.

This guide is for contributors. It lives outside `docs/help/`, so it is not embedded in the binary.

## Where documents go

| Document | Location | Read by |
|----------|----------|---------|
| Help for an MCP tool, a cross-cutting concept, or a configuration, plugin or protocol guide | `docs/help/<topic>.md` | Agents, through `docs` (MCP tool and CLI) and the `yorishiro://help/<topic>` resources |
| Web UI guides that need screenshots | `docs/webui/` | People, on GitHub |
| Design and its rationale | `docs/rfc/` | Contributors |

A help topic is a file plus an entry in `helpResources` (`internal/mcp/resources.go`). The entry carries the topic's one-line `description`, which is what the `docs()` index shows. A file without an entry is not served. The `docs()` index must stay within 4,500 tokens (characters ÷ 4), so the configuration, plugin and protocol guides set `compactIndex` and are listed without their section names.

Every document under `docs/` is linked from the table of contents, [`docs/README.md`](README.md). `TestDocsLinks_*` (`internal/mcp/docs_links_test.go`) fails when a relative link or its anchor is broken, when a link in `docs/help/` leaves `docs/help/`, or when a document cannot be reached from the table of contents.

Images do not belong in `docs/help/`: an agent reading the topic as text cannot see them. Put anything that depends on a screenshot under `docs/webui/`.

## The description: symptoms, not subject

The `description` in `helpResources` is all an agent sees when it decides whether to open a topic. Write it the way an Agent Skill description is written: say what the topic is, then list the situations in which the reader needs it. Name the problem the reader has, not the subject the topic covers. An agent that is stuck on "my HTTPS traffic is not being captured" does not search for "parameter documentation".

Every description uses one format:

```
<what it is>. Use when <symptom>, <symptom>.
```

- The first sentence is a short noun phrase for the topic. Keep it short.
- The `Use when` sentence lists two or more concrete situations, separated by commas. Write them as the reader would describe their problem: an error they got, a result they did not expect, or a task they are about to do.
- List only symptoms the topic answers. A symptom the topic does not resolve sends the agent to the wrong place.

Bad (lists the subject; gives the agent nothing to match against):

```
Documentation for the proxy_stop tool.
```

Good:

```
Reference for the proxy_stop tool. Use when a capture session is finished, the proxy must be shut down before proxy_start is called again, or proxy_stop returns an error.
```

## Choose the style per section

Pick the style by what the reader does with the section, not by what the rest of the document uses.

- **A section the reader follows** (setup, a workflow, a recovery procedure) is a numbered list. Each step that runs something has a command or tool call that can be pasted as is. `getting-started` is the model: numbered `##` steps, each with a runnable example.
- **A section that explains** how something works or why it was decided is prose. Turning an explanation into imperative steps helps nobody: there is nothing to run, and the "why" is lost.

Reference sections (parameter lists, return fields) stay as lists of `**name** (type, required/optional): meaning` entries, as in the existing tool topics.

## State how to check a cause, not just the cause

When a topic names a likely cause of a failure, give the command, tool call or field that confirms or rules it out.

Why: a cause with no way to check it gets agreed with, not diagnosed. "This is usually an outdated version" was true and relevant in one case, but it came with no command to check the version, so the agent agreed with it and diagnosed nothing.

Bad:

```
If the client rejects the certificate, the CA is probably not installed.
```

Good:

````
If the client rejects the certificate, check which CA the proxy is using:

```json
// query
{"resource": "ca_cert"}
```

Compare `fingerprint` with the CA the client trusts. If `persisted` is false, the server runs with an in-memory CA that is replaced on every restart, so the client has to trust the new one each time.
````

`plugin_introspect` already does this: it names the counter to read (`fail_open_by_kind`) and which of its values mean a blocking decision was lost.

## Write each topic to stand alone

`docs` returns one topic per call, and often only one section of it. Write every topic as if the reader has read nothing else:

- Restate the one or two facts the topic depends on, or link to where they are explained. Do not build on another topic ("as described above in `query`").
- Link instead of stacking. A topic that extends another (each `fuzz_*` topic builds on its `resend_*` topic) says which fields it inherits and links there, then documents only what is its own.
- **State every prohibition explicitly.** An agent fills silence with something plausible. If the reader must not do something, the topic says so, in its own words, in the section where the reader would do it. For a MITM proxy this means, for example:
  - Do not print captured credentials (`Authorization`, `Cookie`, `Set-Cookie`, API keys, the MCP auth token) in output; refer to them by flow ID and header name.
  - Do not send requests (`resend_*`, `fuzz_*`, `macro`) to hosts outside the configured target scope.

  A prohibition that holds for several tools is stated in each of their topics, not only in `security`.

## Leave out instructions on how to answer

Help topics describe the product: what a tool does, what its parameters mean, how to diagnose it. They do not tell the agent how to behave or how to answer its user ("always summarise the flows in a table", "ask the user before fuzzing"). That steers the agent rather than documenting the product, and it applies to every agent that reads the topic, whatever its host.

Usage knowledge that any MCP client needs goes in `docs/help/` (or an MCP prompt). Orchestration that assumes Claude Code (skills, agents, slash commands) goes in `.claude/skills/`, not in `docs/help/`.

## Mechanical rules

### Links between topics

Inside `docs/help/`, link to another topic as `[macro](macro.md)`, with the topic name as the link text. To point at a section, add its slug: `[macro](macro.md#variable-substitution-syntax)`.

Why: the link works on GitHub, and an agent reading through `docs` sees the topic name and can pass it to `docs(topic="macro")`. The slug is also accepted as `section=`.

Links to an anchor in the same topic (`[Messages](#messages)`) are fine.

### Do not copy

Each argument table, parameter list or behaviour matrix lives in one topic. Other topics link to it and add only what differs. Copies drift: one copy gets fixed, the others go on describing old behaviour.

If several tools share a parameter block (for example the `pre_macro` / `post_macro` hook fields of the `fuzz_*` tools), document it once and link to it from the rest, listing only the per-tool differences.

### Headings

- One `#` heading, the topic name, on the first line.
- Sections use `##` to `####`. Do not use `#####` or deeper.

Why: the `docs()` index lists `##` headings, and the unknown-section outline lists `##` to `####`. `section=` can address deeper headings too, but nothing lists them, so a deeper heading would be reachable only by guessing its exact text. `TestHelpResources_HeadingDepthWithinOutline` enforces this.

Keep heading texts unique within a topic: when two sections share a heading, `section=` returns only the first.

### Tool call examples

Write a tool call example as a `json` code block whose first line is `// <tool>`, followed by the arguments:

```json
// query
{"resource": "flows", "limit": 10}
```

Why: a bare `{...}` block does not say which tool takes it, and a reader who fetched one section may not see the heading that did. Tests also find the examples by it: every marked example, in any topic, is sent through the live tool schemas, and in a topic named after a tool a call without the line fails the test (`cmd/yorishiro-proxy/help_json_examples_test.go`).

Responses, config file fragments and other JSON that is not a tool call do not get the `// <tool>` line. Introduce them in the text ("Response:", "In the `-config` file:").

### Publication

The repository and the binary are public. Do not document weaknesses that are not fixed yet: no known bypasses, gaps in a check, or workarounds for them. Document the behaviour as it should be used. Once a fix ships, the docs describe the fixed behaviour.
