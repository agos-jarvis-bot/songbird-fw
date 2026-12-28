package diag_test

import (
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/diag"
)

func TestIssueString(t *testing.T) {
	tests := []struct {
		name string
		in   diag.Issue
		want string
	}{
		{
			name: "full",
			in: diag.Issue{
				Rule: "schema:required", Kind: "Address", Name: "lan", Path: "/spec",
				Origin: diag.Origin{File: "addresses/lan.yaml", Line: 4, Col: 3}, Message: "missing property 'subnet'",
			},
			want: "addresses/lan.yaml:4: schema:required: Address/lan: missing property 'subnet' (/spec)",
		},
		{
			name: "file level, no line",
			in:   diag.Issue{Rule: "yaml:syntax", Origin: diag.Origin{File: "a.yaml"}, Message: "bad"},
			want: "a.yaml: yaml:syntax: bad",
		},
		{
			name: "kind without name",
			in:   diag.Issue{Rule: "schema:enum", Kind: "Router", Origin: diag.Origin{File: "a.yaml", Line: 2}, Message: "no"},
			want: "a.yaml:2: schema:enum: Router: no",
		},
	}
	tests = append(tests, struct {
		name string
		in   diag.Issue
		want string
	}{
		name: "warning",
		in: diag.Issue{
			Severity: diag.Warning, Rule: "some-rule", Kind: "RuleSet", Name: "in", Path: "/spec",
			Origin: diag.Origin{File: "a.yaml", Line: 2}, Message: "look at this",
		},
		want: "a.yaml:2: warning: some-rule: RuleSet/in: look at this (/spec)",
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestSortAndHasErrors(t *testing.T) {
	issues := []diag.Issue{
		{Severity: diag.Warning, Rule: "w", Origin: diag.Origin{File: "b.yaml", Line: 1}},
		{Severity: diag.Error, Rule: "e2", Origin: diag.Origin{File: "a.yaml", Line: 9}},
		{Severity: diag.Error, Rule: "e1", Origin: diag.Origin{File: "a.yaml", Line: 2}},
	}
	diag.Sort(issues)
	got := []string{issues[0].Rule, issues[1].Rule, issues[2].Rule}
	want := []string{"e1", "e2", "w"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
	if !diag.HasErrors(issues) {
		t.Error("HasErrors = false, want true")
	}
	if diag.HasErrors(issues[2:]) {
		t.Error("HasErrors on a warning only = true, want false")
	}
}
