// Package diag holds the findings of loading and validating a configuration.
//
// It is a package of its own so that config (syntax errors while loading) and
// validate (schema and semantic rules) report in one shape without importing
// each other (docs/detailed-design/control-plane.md §4.1).
package diag

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Origin locates a value in the files it was loaded from.
type Origin struct {
	File string // path relative to the configuration root, with forward slashes
	Line int    // 1-based; 0 when unknown
	Col  int    // 1-based; 0 when unknown
}

// Severity says whether a finding blocks the configuration.
type Severity int

// Severity values.
const (
	Error   Severity = iota + 1 // blocks Apply (R-020.2)
	Warning                     // reported, does not block (DM-40, DM-41)
)

// Issue is one finding, with everything R-020.3 asks for: file, line and the
// JSON path of the value.
type Issue struct {
	Severity Severity
	// Rule is "yaml:syntax", "yaml:not-a-mapping", a schema keyword such as
	// "schema:required", or (from issue #64) the name of a semantic rule.
	Rule    string
	Kind    string // object kind, empty for file-level issues
	Name    string // object name, empty when unknown
	Path    string // JSON pointer inside the object, "" for the object itself
	Origin  Origin
	Message string
}

// String formats the issue as `file:line: rule: Kind/name: message (path)`. A warning has
// the word `warning: ` before the rule.
func (i Issue) String() string {
	var b strings.Builder
	b.WriteString(i.Origin.File)
	if i.Origin.Line > 0 {
		fmt.Fprintf(&b, ":%d", i.Origin.Line)
	}
	b.WriteString(": ")
	if i.Severity == Warning {
		b.WriteString("warning: ")
	}
	b.WriteString(i.Rule)
	b.WriteString(": ")
	if i.Kind != "" {
		b.WriteString(i.Kind)
		if i.Name != "" {
			b.WriteString("/" + i.Name)
		}
		b.WriteString(": ")
	}
	b.WriteString(i.Message)
	if i.Path != "" {
		fmt.Fprintf(&b, " (%s)", i.Path)
	}
	return b.String()
}

// HasErrors reports whether any issue has Severity Error.
func HasErrors(issues []Issue) bool {
	return slices.ContainsFunc(issues, func(i Issue) bool { return i.Severity == Error })
}

// Sort orders issues by file, line, column, path and rule, so that output is
// stable whatever the order in which the checks ran.
func Sort(issues []Issue) {
	slices.SortStableFunc(issues, func(a, b Issue) int {
		return cmp.Or(
			strings.Compare(a.Origin.File, b.Origin.File),
			cmp.Compare(a.Origin.Line, b.Origin.Line),
			cmp.Compare(a.Origin.Col, b.Origin.Col),
			strings.Compare(a.Path, b.Path),
			strings.Compare(a.Rule, b.Rule),
		)
	})
}
