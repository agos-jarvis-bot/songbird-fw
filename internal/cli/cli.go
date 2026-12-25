// Package cli holds the command implementations of the songbird binary.
//
// The commands arrive with their milestones: validate, fmt, explain and diff now,
// apply, status, export and serve later.
package cli

import (
	"fmt"
	"io"
)

// Exit codes returned by Run.
const (
	ExitOK       = 0
	ExitUsage    = 2
	ExitInternal = 8
)

const usage = "usage: songbird <command> [arguments]\n\nCommands:\n  validate <dir>       check a configuration directory\n  fmt <src> <dst>      write a configuration in canonical form (fmt --check <dir> to verify)\n  explain <dir> ...    say what happens to a packet, and which rule decides\n  diff <old> <new>     say which traffic a change opens and closes\n"

// Run executes the command line (without the program name) and returns the
// process exit code. It writes only to the given writers.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "validate":
		return validateCommand(args[1:], stdout, stderr)
	case "fmt":
		return fmtCommand(args[1:], stdout, stderr)
	case "explain":
		return explainCommand(args[1:], stdout, stderr)
	case "diff":
		return diffCommand(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usage)
		return ExitOK
	default:
		_, _ = fmt.Fprintf(stderr, "songbird: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
}
