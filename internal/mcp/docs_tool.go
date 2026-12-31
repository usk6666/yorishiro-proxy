// Package mcp docs_tool.go exposes this server's own documentation through the
// docs tool.
//
// # Why a tool and not just a resource
//
// The help documents in docs/help/ have always been registered
// as MCP resources (yorishiro://help/<topic>). In practice that is a dead
// end: Claude Code and most other MCP hosts never fetch a resource unless a
// human explicitly selects it, so an agent that needs the reference has no
// in-band path to it. A real user reported an agent giving up on the macro
// tool's §var§ template syntax after several guesses, with correct
// documentation sitting one unreachable resource away (USK-1036).
//
// tools/list, by contrast, is always in the model's context. The docs tool is
// therefore an additional entrance to the same single source of truth — the
// embedded docs/help/*.md files reached via helpResources — not a second copy
// and not a replacement. registerResources() still registers every document
// as a resource for backward compatibility.
package mcp

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// docsTokenCharsPerToken is the divisor behind the est_tokens heuristic. It
// is a rough chars-per-token ratio for English markdown, not a tokenizer
// count — the index says so explicitly. Adding a real tokenizer would mean a
// new external dependency, and CLAUDE.md's approved-dependency list is
// closed.
const docsTokenCharsPerToken = 4

// DocsTopic is one entry of the docs tool's topic index.
//
// Exported so cmd/yorishiro-proxy can render the same index from the CLI
// (USK-1037) without duplicating the registry or re-parsing markdown.
type DocsTopic struct {
	// Name is the topic identifier, i.e. the value passed as docs(topic=...).
	// For per-tool topics it is exactly the MCP tool name.
	Name string
	// Description is the one-line summary, shared verbatim with the topic's
	// MCP resource registration so the two surfaces cannot drift.
	Description string
	// EstTokens is a len(doc)/4 heuristic for the cost of fetching the whole
	// document. It is an order-of-magnitude hint for choosing between a full
	// fetch and a section fetch, not a tokenizer count.
	EstTokens int
	// Sections lists the document's H2 heading texts in document order. Any
	// entry is a valid section= argument.
	Sections []string
	// CompactIndex lists the topic in the rendered index by name and
	// description only, without its sections: line, to keep the index
	// within its token budget. Sections is populated either way, and the
	// unknown-section error still lists the outline.
	CompactIndex bool
}

// docsRegistry is the immutable, lazily-built view of helpResources used by
// every docs entry point. The underlying corpus is a compile-time embed.FS,
// so the registry is built once and only ever read afterwards.
type docsRegistry struct {
	// order lists topic names in helpResources order — the order the index
	// renders them in.
	order []string
	// topics maps topic name to its index entry.
	topics map[string]DocsTopic
	// files maps topic name to its path inside resourcesFS.
	files map[string]string
}

// docsRegistryOnce builds the registry on first use and caches it. Handlers
// are read-only from then on, so no further synchronisation is needed.
var docsRegistryOnce = sync.OnceValue(buildDocsRegistry)

// buildDocsRegistry derives the docs topic namespace from helpResources.
// Tool input schemas are not docs topics: tools/list already delivers each
// tool's InputSchema in full.
func buildDocsRegistry() *docsRegistry {
	reg := &docsRegistry{
		order:  make([]string, 0, len(helpResources)),
		topics: make(map[string]DocsTopic, len(helpResources)),
		files:  make(map[string]string, len(helpResources)),
	}
	for _, rd := range helpResources {
		if rd.topic == "" {
			continue
		}
		data, err := resourcesFS.ReadFile(rd.filename)
		if err != nil {
			// Unreachable in a built binary: resourcesFS is populated at
			// compile time and TestResourceDefinitions_AllFilesExist asserts
			// every registry entry resolves. Skipping rather than panicking
			// keeps a hypothetical mismatch to one missing topic instead of
			// taking the MCP server down at startup.
			slog.Error("docs registry: embedded help file missing",
				"topic", rd.topic, "filename", rd.filename, "error", err)
			continue
		}
		doc := string(data)
		reg.order = append(reg.order, rd.topic)
		reg.files[rd.topic] = rd.filename
		reg.topics[rd.topic] = DocsTopic{
			Name:         rd.topic,
			Description:  rd.description,
			EstTokens:    len(doc) / docsTokenCharsPerToken,
			Sections:     docsH2Sections(doc),
			CompactIndex: rd.compactIndex,
		}
	}
	return reg
}

// DocsIndex returns every documentation topic in index order.
//
// The returned slice and each entry's Sections slice are copies, so callers
// may sort or filter them without disturbing the shared registry.
func DocsIndex() []DocsTopic {
	reg := docsRegistryOnce()
	out := make([]DocsTopic, 0, len(reg.order))
	for _, name := range reg.order {
		t := reg.topics[name]
		t.Sections = append([]string(nil), t.Sections...)
		out = append(out, t)
	}
	return out
}

// DocsDocument returns the full markdown document for a topic, byte-identical
// to the embedded file. An unknown topic yields an error naming every valid
// topic.
func DocsDocument(topic string) (string, error) {
	reg := docsRegistryOnce()
	filename, ok := reg.files[strings.TrimSpace(topic)]
	if !ok {
		return "", unknownDocsTopicError(topic)
	}
	data, err := resourcesFS.ReadFile(filename)
	if err != nil {
		return "", fmt.Errorf("read embedded docs topic %q (%s): %w", topic, filename, err)
	}
	return string(data), nil
}

// DocsSection returns a single section of a topic's document, identified by
// its heading text or GitHub-style slug (case-insensitive). An empty section
// returns the whole document. An unknown section yields an error listing that
// topic's H2–H4 outline.
func DocsSection(topic, section string) (string, error) {
	doc, err := DocsDocument(topic)
	if err != nil {
		return "", err
	}
	section = strings.TrimSpace(section)
	if section == "" {
		return doc, nil
	}
	return extractDocsSection(strings.TrimSpace(topic), doc, section)
}

// unknownDocsTopicError builds the actionable "no such topic" error. Listing
// the valid values inline matches the house idiom used by query and macro.
func unknownDocsTopicError(topic string) error {
	return fmt.Errorf("unknown docs topic %q: available topics are %s",
		topic, strings.Join(docsRegistryOnce().order, ", "))
}

// docsIndexHeader prefixes the rendered index. It restates the call shapes so
// an agent that reached the index without reading the tool description still
// knows how to drill down, and it labels est_tokens as a heuristic.
const docsIndexHeader = `# yorishiro-proxy documentation index

Call docs(topic="<name>") for a full document, or docs(topic="<name>", section="<heading>")
to return a single section of a large one. section accepts either the heading text or its
slug — docs(topic="macro", section="Variable substitution syntax") and
docs(topic="macro", section="variable-substitution-syntax") are equivalent, and matching is
case-insensitive. Requesting a section also returns its sub-sections.

To find a word that is not in this index, search every document's body with
docs(search="<term>"); add topic to search one document (section cannot be combined).
A topic listed without a sections: line still has sections: an unknown section returns its headings.

est_tokens is a chars/4 heuristic, not a tokenizer count.
`

// renderDocsIndex formats the topic index as markdown for the tool response.
func renderDocsIndex() string {
	return docsIndexHeader + RenderDocsIndexEntries(DocsIndex())
}

// RenderDocsIndexEntries formats index entries, one bullet per topic: name,
// estimated tokens and description, then a sections: line unless the topic
// is CompactIndex. It is shared by the MCP index and the CLI index
// (cmd/yorishiro-proxy), which differ only in their header, so the two
// cannot drift.
func RenderDocsIndexEntries(topics []DocsTopic) string {
	var b strings.Builder
	for _, t := range topics {
		fmt.Fprintf(&b, "\n- **%s** (~%d tok) — %s\n", t.Name, t.EstTokens, t.Description)
		if !t.CompactIndex && len(t.Sections) > 0 {
			fmt.Fprintf(&b, "  sections: %s\n", strings.Join(t.Sections, " | "))
		}
	}
	return b.String()
}

// docsInput is the typed input for the docs tool.
type docsInput struct {
	// Topic selects the document. Omit it to receive the topic index.
	Topic string `json:"topic,omitempty" jsonschema:"documentation topic to return; omit to receive the index of every topic. Every MCP tool name is a topic (proxy_start, query, macro, fuzz_http, ...), plus the concept topics getting-started, examples, template-syntax, cli and docs, and the guides config-file, tls, plugins, protocol-http and the other protocol-* topics"`

	// Section narrows a large document to one heading-anchored section.
	Section string `json:"section,omitempty" jsonschema:"return only this section of the topic instead of the whole document; accepts the heading text or its slug, case-insensitively (e.g. \"Variable substitution syntax\" or \"variable-substitution-syntax\"). Sub-sections of the match are included. Requires topic"`

	// Search runs a case-insensitive substring search over document bodies.
	Search string `json:"search,omitempty" jsonschema:"case-insensitive substring search over every document's body; returns topic, nearest ##–#### heading and the matching line, capped at 20 hits. Combine with topic to search one document; cannot be combined with section"`
}

// docsToolDescription is the docs tool's tools/list description.
//
// This string is a first-class artifact of USK-1036, not boilerplate: it is
// the only thing an agent sees before deciding whether documentation is
// reachable at all. It deliberately carries the words a confused agent greps
// for (documentation, reference, help, manual, docs), enumerates every topic
// name so no second call is needed to discover them, and ends with the
// instruction to prefer a lookup over guessing syntax — the exact failure
// this Issue exists to fix. It deliberately does NOT cite a
// yorishiro://help/... URI, because an unfetchable URI is the dead end being
// removed.
const docsToolDescription = "Self-service documentation, reference and help manual for this MCP server. " +
	"Call docs() with no arguments to list every topic with a one-line summary, an estimated token cost, and its section names. " +
	"Call docs(topic=\"<tool name>\") for that tool's full reference — every tool name is a topic " +
	"(proxy_start, proxy_stop, query, manage, macro, intercept, configure, security, " +
	"resend_http, resend_ws, resend_grpc, resend_raw, fuzz_http, fuzz_ws, fuzz_grpc, fuzz_raw, " +
	"plugin_introspect, grpc_schema), plus the concept topics getting-started, examples, template-syntax, cli and docs. " +
	"Guides cover configuration and setup (config-file, tls, upstream-proxy, codecs, flows, ca-certificate, multi-agent, proxychains, mcp-prompts), " +
	"plugins (plugins, plugin-writing, plugin-hooks, plugin-data, plugin-examples) and each protocol " +
	"(protocol-http, protocol-https-mitm, protocol-http2, protocol-grpc, protocol-grpc-web, protocol-websocket, protocol-sse, protocol-raw-tcp, protocol-socks5). " +
	"Add section=\"<heading>\" to return one section of a large document instead of the whole thing; " +
	"the heading text or its slug both work, case-insensitively, and sub-sections come with the match. " +
	"An unknown topic or section returns the list of valid ones. " +
	"To find a word that is not in the index, call docs(search=\"<term>\") for a case-insensitive search of every document's body " +
	"(each hit gives its topic and nearest heading, ready to pass back as topic= and section=); " +
	"add topic= to search one document; search cannot be combined with section. " +
	"Prefer this over guessing parameter syntax — e.g. call docs(topic=\"macro\", section=\"Variable substitution syntax\") " +
	"before writing a macro template, and docs(topic=\"getting-started\") before the first capture."

// registerDocs registers the docs MCP tool.
func (s *Server) registerDocs() {
	addTool(s, &gomcp.Tool{
		Name:        "docs",
		Description: docsToolDescription,
	}, s.handleDocs)
}

// handleDocs returns the requested documentation as a single TextContent
// block.
//
// Result shape: the typed out return is deliberately nil and the Out type
// parameter resolves to any, which makes the go-sdk skip its
// StructuredContent branch entirely (mcp/server.go leaves elemZero nil when
// Out is any and no OutputSchema is set, and only populates
// StructuredContent for a non-nil out). Returning a struct instead would ship
// a large markdown document twice — once JSON-escaped into
// StructuredContent, once duplicated into a TextContent block by the SDK.
//
// No output size cap is applied. The corpus is compile-time-bounded and the
// largest document is under 60 KB (~15k est tokens), well below the project's
// own 256 KiB oversize advisory threshold; truncating a reference mid-
// sentence produces worse agent behaviour than the token cost. section= and
// the index's est_tokens are the mitigation.
//
// The Output SafetyFilter (internal/safety, invoked from safety_helper.go) is
// deliberately NOT applied here, and must not be added. CLAUDE.md MITM
// principle #7 scopes the Output Filter to recorded wire data on its way to
// the AI agent; these are static in-repo authored documents with no
// wire-controlled content. Applying it would actively corrupt them:
// docs/help/security.md documents the PII presets using sample card numbers and
// e-mail addresses, which the credit-card and email presets would mask —
// redacting the very documentation that explains the masking.
func (s *Server) handleDocs(ctx context.Context, _ *gomcp.CallToolRequest, input docsInput) (*gomcp.CallToolResult, any, error) {
	start := time.Now()
	slog.DebugContext(ctx, "MCP tool invoked",
		"tool", "docs",
		"topic", input.Topic,
		"section", input.Section,
		"search", input.Search,
	)
	defer func() {
		slog.DebugContext(ctx, "MCP tool completed",
			"tool", "docs",
			"topic", input.Topic,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	body, err := docsBody(input.Topic, input.Section, input.Search)
	if err != nil {
		return nil, nil, err
	}
	return &gomcp.CallToolResult{
		Content: []gomcp.Content{&gomcp.TextContent{Text: body}},
	}, nil, nil
}

// docsBody resolves a (topic, section, search) triple to the text the tool returns.
// Split out from handleDocs so the routing rules are unit-testable without an
// MCP session.
func docsBody(topic, section, search string) (string, error) {
	topic = strings.TrimSpace(topic)
	section = strings.TrimSpace(section)
	search = strings.TrimSpace(search)

	switch {
	case search != "" && section != "":
		// Checked before the section-without-topic rule: the caller wanted
		// either a search or a section, and naming the conflict is the fix
		// whether or not a topic was given.
		name := topic
		if name == "" {
			name = "<name>"
		}
		return "", fmt.Errorf("search and section cannot be combined: drop section to search, "+
			"or call docs(topic=%q, section=%q) without search", name, section)
	case search != "":
		res, err := DocsSearch(topic, search)
		if err != nil {
			return "", err
		}
		return RenderDocsSearchHits(res) + docsSearchFooter(res), nil
	case topic == "" && section != "":
		// A section with no topic is unresolvable — there is no "current
		// document". Name the fix rather than silently returning the index.
		return "", fmt.Errorf("section %q requires a topic: call docs(topic=\"<name>\", section=%q); available topics are %s",
			section, section, strings.Join(docsRegistryOnce().order, ", "))
	case topic == "":
		return renderDocsIndex(), nil
	default:
		return DocsSection(topic, section)
	}
}

// docsSearchFooter is the MCP-specific guidance after a search result: how to
// read a hit's section, how to narrow a capped result, and where to go when
// nothing matched. The CLI has its own (docsCLISearchFooter) because these
// call shapes mean nothing to a shell user.
func docsSearchFooter(res DocsSearchResult) string {
	var b strings.Builder
	b.WriteString("\n")
	switch {
	case res.Total == 0:
		b.WriteString("Call docs() to list every topic and its sections.")
		if res.Topic != "" {
			fmt.Fprintf(&b, " Or drop topic to search every document: docs(search=%q).", res.Query)
		}
		b.WriteString("\n")
		return b.String()
	default:
		b.WriteString("Read a hit's section with docs(topic=\"<topic>\", section=\"<heading>\"), " +
			"passing the topic and heading exactly as shown; a hit without a heading is in the " +
			"document's introduction, so call docs(topic=\"<topic>\").\n")
	}
	if res.Truncated() && res.Topic == "" {
		fmt.Fprintf(&b, "Too many to list: narrow to one topic with docs(topic=\"<topic>\", search=%q).\n", res.Query)
	}
	return b.String()
}
