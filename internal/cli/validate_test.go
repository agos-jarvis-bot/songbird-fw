package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const corpus = "../../schema/examples"

func runValidate(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Run(append([]string{"validate"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestValidateValidCorpus(t *testing.T) {
	code, out, errb := runValidate(t, filepath.Join(corpus, "valid"))
	if code != ExitOK || errb != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, errb, out)
	}
	if !strings.Contains(out, " 0 errors") {
		t.Errorf("summary missing: %q", out)
	}
}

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
