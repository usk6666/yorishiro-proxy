package main

// cli_reference_test.go — USK-1100.
//
// docs/help/cli.md is generated from the FlagSets the subcommands parse
// with, and TestCLIReference_UpToDate fails when the committed file differs
// from what the generator renders now: a flag added without regenerating,
// or a hand edit, both turn `make test` red. The generator lives here, in a
// test file, because nothing in the shipped binary needs it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/usk6666/yorishiro-proxy/internal/setup"
)

// cliReferencePath is docs/help/cli.md relative to this package.
var cliReferencePath = filepath.Join("..", "..", "docs", "help", "cli.md")

// cliReferenceUpdateEnv names the variable that makes the golden test write
// the file instead of only comparing; the same name the transcript goldens
// use.
const cliReferenceUpdateEnv = "MCPTEST_UPDATE_GOLDEN"

// cliReferenceRegenCommand is the one command that regenerates cli.md.
const cliReferenceRegenCommand = cliReferenceUpdateEnv + "=1 make test-pkg PKG=./cmd/yorishiro-proxy/ RUN='^TestCLIReference_UpToDate$'"

// cliSection is one `## <heading>` section of the reference.
type cliSection struct {
	heading  string        // text after "## ", e.g. "server", "client list-servers"
	synopsis string        // markdown written before the flag listing
	flags    *flag.FlagSet // nil when the subcommand takes no flags
	extra    func(b *strings.Builder)
}

// cliReferenceHeader is everything before the first section.
const cliReferenceHeader = "# cli\n\n" +
	"Every command-line flag of every yorishiro-proxy subcommand. MCP tool parameters are not listed here: " +
	"each tool has its own topic (for example `yorishiro-proxy docs query`).\n\n" +
	"This file is generated from the flag definitions by `TestCLIReference_UpToDate` (package `cmd/yorishiro-proxy`); " +
	"do not edit it by hand. After changing a flag, regenerate it with:\n\n" +
	"```sh\n" + cliReferenceRegenCommand + "\n```\n\n" +
	"Every flag can be written with one or two dashes: `-db` and `--db` are the same flag.\n"

// cliSections builds every section from the real FlagSets, in
// subcommandNames order with list-servers after client.
func cliSections() ([]cliSection, error) {
	server, err := cliServerFlagSet()
	if err != nil {
		return nil, err
	}
	client, _ := newClientToolFlagSet()
	var format, section, search string
	var checkOnly, userScope bool
	var opts setup.Options
	secs := []cliSection{
		{heading: "server", synopsis: cliServerSynopsis, flags: server, extra: cliServerExtra},
		{heading: "client", synopsis: cliClientSynopsis, flags: client},
		{heading: "client list-servers", synopsis: cliListServersSynopsis, flags: newListServersFlagSet(&format)},
		{heading: "docs", synopsis: cliDocsSynopsis, flags: newDocsFlagSet(&section, &search)},
		{heading: "install", synopsis: cliInstallSynopsis(), flags: newInstallFlagSet(&opts, &userScope)},
		{heading: "upgrade", synopsis: "Usage: `yorishiro-proxy upgrade [flags]`. Checks GitHub Releases for a newer version and, unless -check is given, downloads it and replaces the running binary.", flags: newUpgradeFlagSet(&checkOnly)},
		{heading: "version", synopsis: "Usage: `yorishiro-proxy version`. Prints the version. No flags."},
		{heading: "help", synopsis: "Usage: `yorishiro-proxy help`. Prints the top-level usage, the same as `yorishiro-proxy -h`. No flags."},
	}
	for _, sec := range secs {
		if sec.flags != nil {
			homeRelativeDefaults(sec.flags)
		}
	}
	return secs, nil
}

const (
	cliServerSynopsis = "Usage: `yorishiro-proxy [server] [flags]`. Starts the proxy and its MCP server; " +
		"this is also what runs with no subcommand or when the first argument is a flag. " +
		"The server takes flags only, so a boolean value must be joined to its flag (`-insecure=false`)."
	cliClientSynopsis = "Usage: `yorishiro-proxy client` followed by a tool name, its `key=value` parameters and these " +
		"connection and output flags, which may appear anywhere among the parameters. " +
		"An address or token not given as a flag comes from the environment variable named in its description, " +
		"else from `~/.yorishiro-proxy/server.json`."
	cliListServersSynopsis = "Usage: `list-servers [flags]` after `yorishiro-proxy client`. " +
		"Lists the running server instances recorded in `~/.yorishiro-proxy/server.json`."
	cliDocsSynopsis = "Usage: `yorishiro-proxy docs [topic] [section] [flags]`. Prints a document embedded in the binary, " +
		"so no server is needed: no topic lists every topic, and a section limits the output to that heading."
)

// cliInstallSynopsis names the install targets, sorted, from the map the
// subcommand validates against.
func cliInstallSynopsis() string {
	targets := make([]string, 0, len(validInstallTargets))
	for name := range validInstallTargets {
		targets = append(targets, "`"+name+"`")
	}
	sort.Strings(targets)
	return "Usage: `yorishiro-proxy install [target] [flags]`. Targets: " + strings.Join(targets, ", ") +
		"; with no target, all components (MCP + CA) are installed."
}

// cliServerFlagSet returns the server FlagSet exactly as mcpserver.Run
// registers it: -h makes Run return flag.ErrHelp before any side effect.
func cliServerFlagSet() (*flag.FlagSet, error) {
	fs := flag.NewFlagSet("yorishiro-proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := runServer(context.Background(), fs, []string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		return nil, fmt.Errorf("runServer(-h) = %v, want flag.ErrHelp", err)
	}
	return fs, nil
}

// cliServerExtra writes the server's environment and signal notes, shared
// with its -h output.
func cliServerExtra(b *strings.Builder) {
	b.WriteString("\n### Environment variables\n\n```text\n")
	printServerEnvHelp(b)
	b.WriteString("```\n\n### Signals\n\n```text\n")
	printServerSignalHelp(b)
	b.WriteString("```\n")
}

// homeRelativeDefaults rewrites defaults under the user's home directory to
// "~/...", so the reference does not depend on who generated it.
func homeRelativeDefaults(fs *flag.FlagSet) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	prefix := home + string(filepath.Separator)
	fs.VisitAll(func(f *flag.Flag) {
		if rest, ok := strings.CutPrefix(f.DefValue, prefix); ok {
			f.DefValue = "~/" + filepath.ToSlash(rest)
		}
	})
}

// checkCLISections reports a subcommand name with no section.
func checkCLISections(secs []cliSection, names []string) error {
	have := make(map[string]bool, len(secs))
	for _, sec := range secs {
		have[sec.heading] = true
	}
	for _, name := range names {
		if !have[name] {
			return fmt.Errorf("subcommand %q has no section in the CLI reference; add one to cliSections", name)
		}
	}
	return nil
}

// renderCLISections renders the whole document from secs.
func renderCLISections(secs []cliSection) string {
	var b strings.Builder
	b.WriteString(cliReferenceHeader)
	for _, sec := range secs {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n", sec.heading, sec.synopsis)
		if sec.flags != nil {
			b.WriteString("\n```text\n")
			out := sec.flags.Output()
			sec.flags.SetOutput(&b)
			sec.flags.PrintDefaults()
			sec.flags.SetOutput(out)
			b.WriteString("```\n")
		}
		if sec.extra != nil {
			sec.extra(&b)
		}
	}
	return b.String()
}

// renderCLIReference renders docs/help/cli.md.
func renderCLIReference() (string, error) {
	secs, err := cliSections()
	if err != nil {
		return "", err
	}
	if err := checkCLISections(secs, subcommandNames); err != nil {
		return "", err
	}
	return renderCLISections(secs), nil
}

// cliReferenceMismatch describes how got (the rendered reference) differs
// from want (the committed file), or returns "" when they are equal.
func cliReferenceMismatch(want, got string) string {
	if want == got {
		return ""
	}
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	i := 0
	for i < len(wl) && i < len(gl) && wl[i] == gl[i] {
		i++
	}
	return fmt.Sprintf("%s is out of date or was edited by hand; first difference at line %d:\n"+
		"  file:      %s\n  generated: %s\nRegenerate it with:\n  %s",
		cliReferencePath, i+1, cliReferenceLine(wl, i), cliReferenceLine(gl, i), cliReferenceRegenCommand)
}

// cliReferenceLine quotes lines[i], or says the text ends before it.
func cliReferenceLine(lines []string, i int) string {
	if i >= len(lines) {
		return "(end of text)"
	}
	return strconv.Quote(lines[i])
}

// isolateCLIReferenceEnv points the home directory at a fresh temp dir so
// the rendered defaults cannot depend on the machine running the test.
func isolateCLIReferenceEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

// readCLIReference reads the committed cli.md with CRLF folded to LF, so a
// Windows checkout with autocrlf compares equal.
func readCLIReference() (string, error) {
	b, err := os.ReadFile(cliReferencePath)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n"), nil
}

// TestCLIReference_UpToDate is the golden test for docs/help/cli.md. With
// MCPTEST_UPDATE_GOLDEN=1 it rewrites the file first, then compares.
func TestCLIReference_UpToDate(t *testing.T) {
	isolateCLIReferenceEnv(t)
	got, err := renderCLIReference()
	if err != nil {
		t.Fatalf("renderCLIReference: %v", err)
	}
	if os.Getenv(cliReferenceUpdateEnv) == "1" {
		if err := os.WriteFile(cliReferencePath, []byte(got), 0o644); err != nil {
			t.Fatalf("write %s: %v", cliReferencePath, err)
		}
	}
	want, err := readCLIReference()
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s does not exist; generate it with:\n  %s", cliReferencePath, cliReferenceRegenCommand)
	}
	if err != nil {
		t.Fatalf("read %s: %v", cliReferencePath, err)
	}
	if msg := cliReferenceMismatch(want, got); msg != "" {
		t.Fatal(msg)
	}
	if want != got {
		t.Fatalf("cliReferenceMismatch reported no difference, but the file differs from the rendered reference")
	}
}

// TestCLIReferenceMismatch_NamesLineAndCommand pins the failure message:
// the first differing line with both texts, and the regeneration command.
func TestCLIReferenceMismatch_NamesLineAndCommand(t *testing.T) {
	tests := []struct {
		name      string
		want, got string
		wantParts []string // empty: no mismatch expected
	}{
		{name: "equal", want: "a\nb\n", got: "a\nb\n"},
		{
			name: "changed line", want: "a\nb\nc\n", got: "a\nX\nc\n",
			wantParts: []string{"line 2", `"b"`, `"X"`, cliReferenceRegenCommand},
		},
		{
			name: "got has an extra line", want: "a\n", got: "a\nnew\n",
			wantParts: []string{"line 2", `"new"`, cliReferenceRegenCommand},
		},
		{
			name: "file is missing a trailing line", want: "a\nb\n", got: "a\n",
			wantParts: []string{"line 2", `"b"`, cliReferenceRegenCommand},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := cliReferenceMismatch(tt.want, tt.got)
			if len(tt.wantParts) == 0 {
				if msg != "" {
					t.Errorf("cliReferenceMismatch(equal) = %q, want \"\"", msg)
				}
				return
			}
			for _, part := range tt.wantParts {
				if !strings.Contains(msg, part) {
					t.Errorf("message %q does not contain %q", msg, part)
				}
			}
		})
	}

	t.Run("one-character hand edit of the real reference", func(t *testing.T) {
		isolateCLIReferenceEnv(t)
		got, err := renderCLIReference()
		if err != nil {
			t.Fatalf("renderCLIReference: %v", err)
		}
		lines := strings.Split(got, "\n")
		target := -1
		for i, l := range lines {
			if strings.HasPrefix(l, "  -db ") {
				target = i
				break
			}
		}
		if target < 0 {
			t.Fatalf("rendered reference has no '  -db ' line:\n%s", got)
		}
		edited := append([]string(nil), lines...)
		edited[target] = strings.Replace(edited[target], "-db", "-dB", 1)
		msg := cliReferenceMismatch(strings.Join(edited, "\n"), got)
		for _, part := range []string{"line " + strconv.Itoa(target+1), "-dB", cliReferenceRegenCommand} {
			if !strings.Contains(msg, part) {
				t.Errorf("message %q does not contain %q", msg, part)
			}
		}
	})
}

// TestRenderCLISections_NewFlagAppears adds a flag to one real FlagSet and
// checks the generator lists it — the "flag added, file not regenerated"
// case the golden test then catches.
func TestRenderCLISections_NewFlagAppears(t *testing.T) {
	isolateCLIReferenceEnv(t)
	secs, err := cliSections()
	if err != nil {
		t.Fatalf("cliSections: %v", err)
	}
	before := renderCLISections(secs)
	var upgrade *cliSection
	for i := range secs {
		if secs[i].heading == "upgrade" {
			upgrade = &secs[i]
		}
	}
	if upgrade == nil || upgrade.flags == nil {
		t.Fatalf("no upgrade section with flags among %d sections", len(secs))
	}
	upgrade.flags.String("zz-new-flag", "", "synthetic flag added by the test")
	after := renderCLISections(secs)
	if !strings.Contains(after, "  -zz-new-flag string") {
		t.Errorf("rendered reference does not list the added -zz-new-flag:\n%s", after)
	}
	if strings.Contains(before, "zz-new-flag") {
		t.Errorf("reference rendered before the flag was added already lists it")
	}
}

// realCLIFlagSets builds every subcommand's FlagSet through the same
// constructors the subcommands use, independently of cliSections.
func realCLIFlagSets(t *testing.T) map[string]*flag.FlagSet {
	t.Helper()
	server := flag.NewFlagSet("yorishiro-proxy", flag.ContinueOnError)
	server.SetOutput(io.Discard)
	if err := runServer(t.Context(), server, []string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("runServer(-h) = %v, want flag.ErrHelp", err)
	}
	client, _ := newClientToolFlagSet()
	var s1, s2 string
	var b bool
	var opts setup.Options
	return map[string]*flag.FlagSet{
		"server":              server,
		"client":              client,
		"client list-servers": newListServersFlagSet(&s1),
		"docs":                newDocsFlagSet(&s1, &s2),
		"install":             newInstallFlagSet(&opts, &b),
		"upgrade":             newUpgradeFlagSet(&b),
	}
}

// cliReferenceSection returns the body of the `## heading` section of doc,
// or "" when there is none.
func cliReferenceSection(doc, heading string) string {
	marker := "\n## " + heading + "\n"
	i := strings.Index(doc, marker)
	if i < 0 {
		return ""
	}
	rest := doc[i+len(marker):]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// TestRenderCLIReference_CoversEverySubcommandAndFlag checks that every
// routed subcommand has a section and every flag of every real FlagSet is
// listed in its subcommand's section.
func TestRenderCLIReference_CoversEverySubcommandAndFlag(t *testing.T) {
	isolateCLIReferenceEnv(t)
	doc, err := renderCLIReference()
	if err != nil {
		t.Fatalf("renderCLIReference: %v", err)
	}
	if !strings.HasPrefix(doc, "# cli\n") {
		t.Errorf("reference does not start with \"# cli\": %.40q", doc)
	}
	for _, name := range append(append([]string(nil), subcommandNames...), "client list-servers") {
		if cliReferenceSection(doc, name) == "" {
			t.Errorf("reference has no \"## %s\" section", name)
		}
	}
	for heading, fs := range realCLIFlagSets(t) {
		body := cliReferenceSection(doc, heading)
		fs.VisitAll(func(f *flag.Flag) {
			// PrintDefaults writes "  -name type", "  -name" alone for a
			// bool, and "  -x\t<usage>" for a one-letter bool.
			listed := false
			for _, sep := range []string{" ", "\n", "\t"} {
				listed = listed || strings.Contains(body, "\n  -"+f.Name+sep)
			}
			if !listed {
				t.Errorf("section %q does not list flag -%s", heading, f.Name)
			}
		})
	}
}

// TestCheckCLISections_MissingSubcommandIsError: a new subcommand without a
// section must fail the generator, not silently drop from the reference.
func TestCheckCLISections_MissingSubcommandIsError(t *testing.T) {
	isolateCLIReferenceEnv(t)
	secs, err := cliSections()
	if err != nil {
		t.Fatalf("cliSections: %v", err)
	}
	if err := checkCLISections(secs, subcommandNames); err != nil {
		t.Errorf("checkCLISections(real sections, subcommandNames) = %v, want nil", err)
	}
	names := append(append([]string(nil), subcommandNames...), "zz-new-subcommand")
	err = checkCLISections(secs, names)
	if err == nil || !strings.Contains(err.Error(), "zz-new-subcommand") {
		t.Errorf("checkCLISections with an undocumented subcommand = %v, want an error naming it", err)
	}
}

// TestRenderCLIReference_Deterministic renders under two different home
// directories with the YP_* variables set to junk: the output must not
// change and must show the home-relative default, never the real path.
func TestRenderCLIReference_Deterministic(t *testing.T) {
	render := func(home string) string {
		t.Helper()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		out, err := renderCLIReference()
		if err != nil {
			t.Fatalf("renderCLIReference: %v", err)
		}
		return out
	}
	for _, env := range []string{"YP_DB", "YP_MCP_HTTP_ADDR", "YP_CLIENT_ADDR", "YP_CLIENT_TOKEN", "YP_CLIENT_FORMAT"} {
		t.Setenv(env, "junk-"+strings.ToLower(env))
	}
	homeA, homeB := t.TempDir(), t.TempDir()
	a, b := render(homeA), render(homeB)
	if a != b {
		t.Errorf("reference differs between home directories:\n%s", cliReferenceMismatch(a, b))
	}
	if !strings.Contains(a, `"~/.yorishiro-proxy/yorishiro.db"`) {
		t.Errorf("reference does not show the -db default as ~/.yorishiro-proxy/yorishiro.db")
	}
	for _, leak := range []string{homeA, homeB, "junk-"} {
		if strings.Contains(a, leak) {
			t.Errorf("reference contains environment-dependent text %q", leak)
		}
	}
}
