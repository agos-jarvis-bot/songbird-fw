package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// ExitInvalid is the exit code of validate for a configuration with errors.
const ExitInvalid = 1

const validateUsage = "usage: songbird validate <dir>\n\n" +
	"Reads every .yaml and .yml file under <dir>, in any layout, and checks each\n" +
	"object. Prints one line per finding as file:line: rule: Kind/name: message (path).\n" +
	"Exit status: 0 valid, 1 invalid, 2 usage error.\n"

// validateCommand implements `songbird validate <dir>`. It needs no daemon, so
// it can run in CI (R-052).
func validateCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		_, _ = io.WriteString(stdout, validateUsage)
		return ExitOK
	}
	if len(args) != 1 {
		_, _ = io.WriteString(stderr, validateUsage)
		return ExitUsage
	}
	dir := args[0]
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		_, _ = fmt.Fprintf(stderr, "songbird validate: %q is not a readable directory\n", dir)
		return ExitUsage
	}

	docs, issues, err := config.LoadDocuments(os.DirFS(dir))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird validate: reading %s: %v\n", dir, err)
		return ExitUsage
	}
	schemaIssues, _, err := validate.Schema(docs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird validate: %v\n", err)
		return ExitInternal
	}
	issues = append(issues, schemaIssues...)
	diag.Sort(issues)

	errCount := 0
	for _, is := range issues {
		_, _ = fmt.Fprintln(stdout, is)
		if is.Severity == diag.Error {
			errCount++
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d objects, %d errors (schema layer only: the semantic rules are not implemented yet, issue #64)\n",
		len(docs), errCount)
	if errCount > 0 {
		return ExitInvalid
	}
	return ExitOK
}
