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
type expectation struct {
	file, rule, path string
	severity         diag.Severity
}

func (e expectation) String() string {
	text := fmt.Sprintf("%s %s %s", e.file, e.rule, e.path)
	if e.severity == diag.Warning {
		text += " warning"
	}
	return text
}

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
		e := expectation{severity: diag.Error}
		if len(fields) == 4 && fields[3] == "warning" {
			e.severity, fields = diag.Warning, fields[:3]
		}
		if len(fields) != 3 {
			t.Fatalf("expected:%d: want \"<file> <rule> <pointer or -> [warning]\", got %q", n, line)
		}
		e.file, e.rule, e.path = fields[0], fields[1], fields[2]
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

// Verifies: R-010, R-012.5, R-020.2, R-020.4, R-052, R-055.2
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

// Each case also declares, in a `# Verifies:` line of its expected file, the
// requirements whose rejection it shows; the matrix reads them from there.
//
// Verifies: R-020.2, R-020.3, R-052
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
				got = append(got, expectation{filepath.Base(is.Origin.File), is.Rule, is.Path, is.Severity}.String())
				if is.Origin.Line == 0 || is.Message == "" {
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

// noCorpusCase lists the rules that no invalid case can show, each with the
// reason. Every other rule of the validator needs a case (Test Plan §2.1 rule 4).
var noCorpusCase = map[string]string{
	// The schema formats stop a value that is not an IP address before the
	// semantic layer sees it, so a case would be rejected for "schema:..." and
	// not for this rule. TestIPAddressRuleWithoutSchema exercises it directly.
	validate.RuleIPAddress: "stopped by the schema formats; covered by TestIPAddressRuleWithoutSchema",
}

// Verifies: R-020.2
func TestS1EveryRuleHasACase(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(corpusDir, "invalid", "*", "expected"))
	covered := map[string]bool{}
	for _, p := range files {
		for _, e := range readExpected(t, filepath.Dir(p)) {
			covered[e.rule] = true
		}
	}
	for _, r := range validate.Rules {
		_, excused := noCorpusCase[r]
		switch {
		case !covered[r] && !excused:
			t.Errorf("rule %q has no case in schema/examples/invalid/ (add one, or excuse it in noCorpusCase with the reason)", r)
		case covered[r] && excused:
			t.Errorf("rule %q now has a case: remove it from noCorpusCase", r)
		}
	}
	for r := range noCorpusCase {
		if !slices.Contains(validate.Rules, r) {
			t.Errorf("noCorpusCase names %q, which is not a rule", r)
		}
	}
}
