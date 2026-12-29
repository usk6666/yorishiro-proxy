package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/usk6666/yorishiro-proxy/internal/setup"
)

// validInstallTargets lists the recognized install sub-targets.
var validInstallTargets = map[string]setup.Target{
	"mcp":        setup.TargetMCP,
	"ca":         setup.TargetCA,
	"playwright": setup.TargetPlaywright,
}

// runInstall handles the "install" subcommand.
func runInstall(ctx context.Context, args []string) error {
	opts, err := parseInstallOptions(args)
	if err != nil {
		return err
	}

	prompter := setup.NewStdinPrompter(os.Stdin, os.Stderr)
	runner := setup.NewRunner(opts, prompter, os.Stderr)

	return runner.Install(ctx)
}

// parseInstallOptions turns the "install" subcommand's arguments into
// setup.Options, validating target-specific flags. It performs no side
// effects, so tests can adjust the result (e.g. BinaryPath) before running
// the install.
func parseInstallOptions(args []string) (setup.Options, error) {
	// Determine target before parsing flags.
	// install [target] [flags] — target is the first non-flag argument.
	target, flagArgs, err := parseInstallTarget(args)
	if err != nil {
		return setup.Options{}, err
	}

	var opts setup.Options
	var userScope bool
	fs := newInstallFlagSet(&opts, &userScope)
	opts.Target = target

	if err := fs.Parse(flagArgs); err != nil {
		return setup.Options{}, err
	}

	// Handle --user-scope flag: set scope to "user".
	if userScope {
		opts.Scope = "user"
	}

	// Validate target-specific flags.
	if opts.Trust && opts.Target != setup.TargetCA && opts.Target != setup.TargetAll {
		return setup.Options{}, fmt.Errorf("--trust is only valid with the 'ca' target or no target (all)")
	}

	return opts, nil
}

// parseInstallTarget extracts the target from args, returning the target
// and the remaining args for flag parsing.
func parseInstallTarget(args []string) (setup.Target, []string, error) {
	if len(args) == 0 {
		return setup.TargetAll, args, nil
	}

	first := args[0]

	// If it starts with "-", it's a flag, not a target.
	if len(first) > 0 && first[0] == '-' {
		return setup.TargetAll, args, nil
	}

	target, ok := validInstallTargets[first]
	if !ok {
		return "", nil, fmt.Errorf("unknown install target %q: valid targets are mcp, ca, playwright", first)
	}

	return target, args[1:], nil
}

// newInstallFlagSet builds the "install" subcommand's FlagSet, binding its
// flags to opts and userScope (-user-scope is turned into opts.Scope by the
// caller). Shared by parseInstallOptions and the generated CLI reference
// (docs/help/cli.md).
func newInstallFlagSet(opts *setup.Options, userScope *bool) *flag.FlagSet {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)

	// Common flags.
	fs.BoolVar(&opts.Interactive, "interactive", false, "enable interactive prompts (wizard mode)")

	// MCP / all target flags.
	fs.BoolVar(userScope, "user-scope", false, "register in user scope (~/.claude/settings.json) instead of project (.mcp.json)")
	fs.StringVar(&opts.ListenAddr, "listen-addr", "127.0.0.1:8080", "proxy listen address")

	// CA target flags.
	fs.BoolVar(&opts.Trust, "trust", false, "register CA in OS trust store (requires sudo)")
	fs.StringVar(&opts.CADir, "ca-dir", "", "CA certificate output directory")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: yorishiro-proxy install [target] [flags]\n\n")
		fmt.Fprintf(fs.Output(), "Install and configure yorishiro-proxy components.\n\n")
		fmt.Fprintf(fs.Output(), "Targets:\n")
		fmt.Fprintf(fs.Output(), "  (none)       Install all components (MCP + CA)\n")
		fmt.Fprintf(fs.Output(), "  mcp          Register MCP configuration only\n")
		fmt.Fprintf(fs.Output(), "  ca           Generate CA certificate only\n")
		fmt.Fprintf(fs.Output(), "  playwright   Configure Playwright integration only\n\n")
		fmt.Fprintf(fs.Output(), "Flags:\n")
		fmt.Fprintf(fs.Output(), "  --interactive     Enable interactive prompts (wizard mode)\n")
		fmt.Fprintf(fs.Output(), "  --user-scope      Register in user scope (~/.claude/settings.json)\n")
		fmt.Fprintf(fs.Output(), "  --listen-addr     Proxy listen address (default: 127.0.0.1:8080)\n")
		fmt.Fprintf(fs.Output(), "  --trust           Register CA in OS trust store (requires sudo)\n")
		fmt.Fprintf(fs.Output(), "  --ca-dir          CA certificate output directory\n")
	}
	return fs
}
