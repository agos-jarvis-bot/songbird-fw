package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/diag"
)

const corpus = "../../schema/examples"

func runValidate(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Run(append([]string{"validate"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// Verifies: R-020.2, R-052
func TestValidateValidCorpus(t *testing.T) {
	code, out, errb := runValidate(t, filepath.Join(corpus, "valid"))
	if code != ExitOK || errb != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, errb, out)
	}
	if !strings.Contains(out, " 0 errors") {
		t.Errorf("summary missing: %q", out)
	}
}

// Verifies: R-020.3, R-052
func TestValidateInvalidCase(t *testing.T) {
	dir := filepath.Join(corpus, "invalid", "04-tcp-no-port")
	code, out, _ := runValidate(t, dir)
	if code != ExitInvalid {
		t.Fatalf("exit %d, want %d", code, ExitInvalid)
	}
	want := "service-s.yaml:4: schema:required: Service/s: missing property 'port' (/spec/protocols/0)"
	if !strings.Contains(out, want) {
		t.Errorf("output does not contain %q:\n%s", want, out)
	}
}

// Verifies: R-020.3, R-052
func TestValidateYAMLSyntaxError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("kind: X\n  bad: indent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runValidate(t, dir)
	if code != ExitInvalid || !strings.Contains(out, "broken.yaml:2: yaml:syntax") {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
}

// TestSummary: a warning is counted, but only errors make a configuration invalid.
func TestSummary(t *testing.T) {
	warning, failure := diag.Issue{Severity: diag.Warning}, diag.Issue{Severity: diag.Error}
	for _, tt := range []struct {
		issues []diag.Issue
		code   int
		want   string
	}{
		{nil, ExitOK, "3 objects, 0 errors\n"},
		{[]diag.Issue{failure}, ExitInvalid, "3 objects, 1 errors\n"},
		{[]diag.Issue{warning}, ExitOK, "3 objects, 0 errors, 1 warnings\n"},
		{[]diag.Issue{warning, failure, warning}, ExitInvalid, "3 objects, 1 errors, 2 warnings\n"},
	} {
		if text, code := summary(3, tt.issues); text != tt.want || code != tt.code {
			t.Errorf("summary = %q, exit %d; want %q, exit %d", text, code, tt.want, tt.code)
		}
	}
}

func TestValidateUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no directory", nil},
		{"two arguments", []string{"a", "b"}},
		{"missing directory", []string{filepath.Join(t.TempDir(), "nope")}},
		{"a file, not a directory", []string{filepath.Join(corpus, "valid", "system.yaml")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errb := runValidate(t, tt.args...)
			if code != ExitUsage || out != "" || errb == "" {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errb)
			}
		})
	}
}

func TestValidateHelp(t *testing.T) {
	code, out, _ := runValidate(t, "--help")
	if code != ExitOK || !strings.Contains(out, "usage: songbird validate") {
		t.Errorf("exit %d, output %q", code, out)
	}
}

// Verifies: R-020.3, R-052
func TestValidateSemanticCase(t *testing.T) {
	dir := filepath.Join(corpus, "invalid", "11-duplicate-pair")
	code, out, _ := runValidate(t, dir)
	if code != ExitInvalid {
		t.Fatalf("exit %d, want %d", code, ExitInvalid)
	}
	want := "ruleset-p2.yaml:4: duplicate-pair: RuleSet/p2: RuleSet for (lan -> wan) already defined by p1 (/spec/to)"
	if !strings.Contains(out, want) {
		t.Errorf("output does not contain %q:\n%s", want, out)
	}
	if strings.Contains(out, "schema layer only") {
		t.Errorf("the note about the missing semantic layer is still printed:\n%s", out)
	}
}

// --- songbird fmt

func runFmt(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Run(append([]string{"fmt"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// Verifies: R-020.1, R-020.7
func TestFmtWritesTheCanonicalTree(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "out") // does not exist yet
	code, out, errb := runFmt(t, filepath.Join(corpus, "valid"), dst)
	if code != ExitOK || errb != "" || !strings.Contains(out, "files written to") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
	for _, p := range []string{"system.yaml", "interfaces/lan1.yaml", "address-groups/grp-lan.yaml", "rulesets/untrusted-to-dmz.yaml"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(p))); err != nil {
			t.Errorf("%s was not written: %v", p, err)
		}
	}
	// What was written is valid, and already canonical: export -> import -> export.
	if code, out, _ := runValidate(t, dst); code != ExitOK {
		t.Errorf("the export does not validate: %s", out)
	}
	if code, out, _ := runFmt(t, "--check", dst); code != ExitOK || !strings.Contains(out, "all canonical") {
		t.Errorf("--check on the export: exit %d, %s", code, out)
	}
	second := filepath.Join(t.TempDir(), "again")
	if code, _, _ := runFmt(t, dst, second); code != ExitOK {
		t.Fatalf("second export: exit %d", code)
	}
	a, err := os.ReadFile(filepath.Join(dst, "system.yaml")) //nolint:gosec // temp dir of this test
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(second, "system.yaml")) //nolint:gosec // temp dir of this test
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("the second export differs from the first")
	}
}

func TestFmtCheckReportsADirectoryThatIsNotCanonical(t *testing.T) {
	code, out, _ := runFmt(t, "--check", filepath.Join(corpus, "valid"))
	if code != ExitInvalid || !strings.Contains(out, "system.yaml: not in canonical form") || !strings.Contains(out, "differences") {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
}

func TestFmtRefusesWhatItCannotWriteSafely(t *testing.T) {
	invalid := filepath.Join(corpus, "invalid", "11-duplicate-pair")
	dst := filepath.Join(t.TempDir(), "out")
	code, out, errb := runFmt(t, invalid, dst)
	if code != ExitInvalid || !strings.Contains(out, "duplicate-pair") || !strings.Contains(errb, "nothing written") {
		t.Errorf("invalid source: exit %d, stdout %q, stderr %q", code, out, errb)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("the destination was created for an invalid source")
	}

	notEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(notEmpty, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errb := runFmt(t, filepath.Join(corpus, "valid"), notEmpty); code != ExitUsage || !strings.Contains(errb, "not empty") {
		t.Errorf("non-empty destination: exit %d, stderr %q", code, errb)
	}
}

func TestFmtUsage(t *testing.T) {
	for name, args := range map[string][]string{
		"no arguments":   nil,
		"one argument":   {"a"},
		"three":          {"a", "b", "c"},
		"check, none":    {"--check"},
		"check, two":     {"--check", "a", "b"},
		"missing source": {filepath.Join(t.TempDir(), "nope"), filepath.Join(t.TempDir(), "x")},
	} {
		t.Run(name, func(t *testing.T) {
			if code, out, errb := runFmt(t, args...); code != ExitUsage || out != "" || errb == "" {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errb)
			}
		})
	}
	if code, out, _ := runFmt(t, "--help"); code != ExitOK || !strings.Contains(out, "usage: songbird fmt") {
		t.Errorf("--help: exit %d, %q", code, out)
	}
}
