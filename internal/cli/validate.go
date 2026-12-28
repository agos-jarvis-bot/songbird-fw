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
	"A warning has the word \"warning:\" before the rule and does not make the\n" +
	"configuration invalid.\n" +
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
	_, found, err := validate.Documents(docs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird validate: %v\n", err)
		return ExitInternal
	}
	issues = append(issues, found...)
	diag.Sort(issues)

	for _, is := range issues {
		_, _ = fmt.Fprintln(stdout, is)
	}
	text, code := summary(len(docs), issues)
	_, _ = io.WriteString(stdout, text)
	return code
}

// summary is the last line of the output, and the exit code: only errors make a
// configuration invalid.
func summary(objects int, issues []diag.Issue) (string, int) {
	count := map[diag.Severity]int{}
	for _, is := range issues {
		count[is.Severity]++
	}
	text := fmt.Sprintf("%d objects, %d errors", objects, count[diag.Error])
	if n := count[diag.Warning]; n > 0 {
		text += fmt.Sprintf(", %d warnings", n)
	}
	if count[diag.Error] > 0 {
		return text + "\n", ExitInvalid
	}
	return text + "\n", ExitOK
}
