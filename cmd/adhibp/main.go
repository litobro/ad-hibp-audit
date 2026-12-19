// Command adhibp is the command-line entrypoint for the AD HIBP audit tool.
package main

import (
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/litobro/ad-hibp-audit/internal/cli"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// subcommand runs one adhibp subcommand and returns its exit code.
type subcommand func(args []string, out, errOut io.Writer) int

var commands = map[string]subcommand{
	"apply":     cli.Apply,
	"doctor":    cli.Doctor,
	"enforce":   cli.Enforce,
	"exception": cli.Exception,
	"hashes":    cli.Hashes,
	"history":   cli.History,
	"diff":      cli.Diff,
	"drift":     cli.Drift,
	"show":      cli.Show,
	"import-v1": cli.ImportV1,
	"init":      cli.Init,
	"pause":     cli.Pause,
	"plan":      cli.Plan,
	"resume":    cli.Resume,
	"rollback":  cli.Rollback,
	"run":       cli.Run,
	"secrets":   cli.Secrets,
	"service":   service.Main,
	"stage":     cli.Stage,
	"status":    cli.Status,
	"sync":      cli.Sync,
	"test":      cli.Test,
	"ui":        cli.UI,
	"unflag":    cli.Unflag,
	"uninstall": cli.Uninstall,
	"upgrade":   cli.Upgrade,
	"version":   cmdVersion,
}

func cmdVersion(_ []string, out, _ io.Writer) int {
	fmt.Fprintln(out, version.String())
	return 0
}

func usage(w io.Writer) {
	names := make([]string, 0, len(commands))
	for name := range commands {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(w, "usage: adhibp <command> [flags]\n\ncommands:\n")
	for _, name := range names {
		fmt.Fprintf(w, "  %s\n", name)
	}
}

// run dispatches args to a subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, ok := commands[args[0]]
	if !ok {
		usage(stderr)
		return 2
	}
	return cmd(args[1:], stdout, stderr)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
