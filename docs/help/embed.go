// Package help embeds yorishiro-proxy's help corpus: one markdown document
// per topic, docs/help/<topic>.md.
//
// These files are the single source of truth for the help text. The same
// bytes are printed by the `yorishiro-proxy docs` CLI subcommand, returned by
// the MCP docs tool and the yorishiro://help/<topic> resources (both in
// internal/mcp, which registers each topic), and rendered by GitHub when the
// repository is browsed. Editing one file here changes every surface.
//
// The package exists only because go:embed cannot reach a parent directory,
// so the embed directive has to sit next to the documents. Do not add a
// README or any other *.md here that is not a registered topic: every
// embedded *.md must have an entry in internal/mcp's helpResources, and a
// test enforces it.
package help

import "embed"

// FS holds every docs/help/*.md document at its root, e.g. "query.md".
//
//go:embed *.md
var FS embed.FS
