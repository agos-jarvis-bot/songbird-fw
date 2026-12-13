package validate_test

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// Suite S1 of the Test Plan: the validator corpus (schema/README.md).
//
// Test IDs follow Test Plan §3: the valid tree is L1-VALID-000 and the invalid
// case NN-name is L1-VALID-0NN (L1-VALID-007 rejects nested groups).
//
// Corpus discipline (Test Plan §2.1 rule 4): a schema or semantic rule change
// adds one valid object and one invalid case. Each invalid case directory holds
// a file `expected` with the findings it must produce; the suite fails when a
// case is accepted, rejected for another rule, or rejected for more than that.

const corpusDir = "../../schema/examples"

// expectation is one line of an `expected` file.
type expectation struct{ file, rule, path string }

func (e expectation) String() string { return fmt.Sprintf("%s %s %s", e.file, e.rule, e.path) }

var caseName = regexp.MustCompile(`^(\d{2})-[a-z0-9-]+$`)

// readExpected parses a case's `expected` file.
func readExpected(t *testing.T, dir string) []expectation {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "expected")) //nolint:gosec // test data under schema/examples
	if err != nil {
		t.Fatalf("every invalid case declares the rule it must trigger: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []expectation
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			t.Fatalf("expected:%d: want \"<file> <rule> <pointer or ->\", got %q", n, line)
		}
		e := expectation{fields[0], fields[1], fields[2]}
		if e.path == "-" {
			e.path = ""
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("the expected file lists no finding")
	}
	return out
}

func isKnownRule(rule string) bool {
	return strings.HasPrefix(rule, "schema:") || slices.Contains(validate.Rules, rule)
}

// Verifies: R-020.2, R-052
func TestS1ValidTree(t *testing.T) {
	t.Run("L1-VALID-000", func(t *testing.T) {
		docs, loadIssues := loadDir(t, filepath.Join(corpusDir, "valid"))
		if len(loadIssues) != 0 {
			t.Fatalf("loading: %v", loadIssues)
		}
		if len(docs) == 0 {
			t.Fatal("the valid tree is empty")
		}
		for _, is := range runDocuments(t, docs) {
			t.Errorf("unexpected: %s", is)
		}
	})
}

// Verifies: R-020.2, R-052
func TestS1InvalidCases(t *testing.T) {
	cases, err := os.ReadDir(filepath.Join(corpusDir, "invalid"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no invalid cases")
	}
	seen := map[string]string{}
	for _, c := range cases {
		m := caseName.FindStringSubmatch(c.Name())
		if !c.IsDir() || m == nil {
			t.Errorf("%s: a case is a directory named NN-name", c.Name())
			continue
		}
		if other, dup := seen[m[1]]; dup {
			t.Errorf("case number %s is used by %s and %s", m[1], other, c.Name())
		}
		seen[m[1]] = c.Name()
		id := "L1-VALID-0" + m[1]
		t.Run(id+"/"+c.Name(), func(t *testing.T) {
			dir := filepath.Join(corpusDir, "invalid", c.Name())
			want := readExpected(t, dir)
			for _, e := range want {
				if !isKnownRule(e.rule) {
					t.Errorf("expected: %q is not a rule of the validator", e.rule)
				}
			}
			docs, loadIssues := loadDir(t, dir)
			issues := append(loadIssues, runDocuments(t, docs)...)
			diag.Sort(issues)

			var got []string
			for _, is := range issues {
				got = append(got, expectation{filepath.Base(is.Origin.File), is.Rule, is.Path}.String())
				if is.Origin.Line == 0 || is.Message == "" || is.Severity != diag.Error {
					t.Errorf("incomplete finding: %+v", is)
				}
			}
			var wantText []string
			for _, e := range want {
				wantText = append(wantText, e.String())
			}
			slices.Sort(got)
			slices.Sort(wantText)
			if !slices.Equal(got, wantText) {
				t.Errorf("findings differ\n got:\n  %s\nwant:\n  %s\n(as reported:\n  %v)",
					strings.Join(got, "\n  "), strings.Join(wantText, "\n  "), issues)
			}
		})
	}
}

// A rule that is implemented should be exercised by the corpus or by a scenario
// of TestSemanticRules; this keeps the corpus honest by listing, in the test
// log, the rules that only a scenario covers. It does not fail: Test Plan §2.1
// rule 4 asks for a case per rule change, and the list shows what is left.
func TestS1RulesWithoutACorpusCase(t *testing.T) {
	cases, _ := filepath.Glob(filepath.Join(corpusDir, "invalid", "*", "expected"))
	covered := map[string]bool{}
	for _, p := range cases {
		for _, e := range readExpected(t, filepath.Dir(p)) {
			covered[e.rule] = true
		}
	}
	var missing []string
	for _, r := range validate.Rules {
		if !covered[r] {
			missing = append(missing, r)
		}
	}
	t.Logf("%d of %d semantic rules have a corpus case; scenarios only: %v", len(validate.Rules)-len(missing), len(validate.Rules), missing)
}
