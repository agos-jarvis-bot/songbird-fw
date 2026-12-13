// Package cli holds the command implementations of the songbird binary.
//
// The command tree is empty on purpose: the commands (validate, apply,
// status, export, serve) arrive with their milestones.
package cli

import (
	"fmt"
	"io"
)

// Exit codes returned by Run.
const (
	ExitOK    = 0
	ExitUsage = 2
)

const usage = "usage: songbird <command> [arguments]\n\nNo commands are implemented yet.\n"

// Run executes the command line (without the program name) and returns the
// process exit code. It writes only to the given writers.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usage)
		return ExitOK
	default:
		_, _ = fmt.Fprintf(stderr, "songbird: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
}
