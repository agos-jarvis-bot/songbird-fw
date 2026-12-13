package validate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

const corpus = "../../schema/examples"

func loadDir(t *testing.T, dir string) ([]*config.Document, []diag.Issue) {
	t.Helper()
	docs, issues, err := config.LoadDocuments(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	return docs, issues
}

func TestValidCorpusPasses(t *testing.T) {
	docs, loadIssues := loadDir(t, filepath.Join(corpus, "valid"))
	if len(loadIssues) != 0 {
		t.Fatalf("loading: %v", loadIssues)
	}
	issues, valid, err := validate.Schema(docs)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range issues {
		t.Errorf("unexpected: %s", is)
	}
	if len(valid) != len(docs) || len(docs) == 0 {
		t.Errorf("%d of %d documents valid", len(valid), len(docs))
	}
}

// want is the one finding the schema layer must report for a case of the
// invalid corpus: where (file and line, relative to the case directory), which
// keyword, and the JSON path. The cases that are not listed break a rule of
// the semantic layer (issue #64) and pass the schema.
type want struct {
	file       string
	line       int
	rule, path string
}

var structuralCases = map[string]want{
	"01-netmask-notation":                  {"address-lan.yaml", 4, "schema:anyOf", "/spec/subnet"},
	"02-address-two-forms":                 {"address-lan.yaml", 4, "schema:oneOf", "/spec"},
	"04-tcp-no-port":                       {"service-s.yaml", 4, "schema:required", "/spec/protocols/0"},
	"05-icmp-with-port":                    {"service-s.yaml", 4, "schema:not", "/spec/protocols/0"},
	"06-port-out-of-range":                 {"service-s.yaml", 4, "schema:anyOf", "/spec/protocols/0/port"},
	"10-drop-with-nat":                     {"ruleset-p.yaml", 8, "schema:not", "/spec/rules/0"},
	"12-vlan-without-parent":               {"interface-v.yaml", 4, "schema:required", "/spec"},
	"13-vlan-id-4095":                      {"interface-v.yaml", 4, "schema:maximum", "/spec/vlanId"},
	"15-dnat-without-translate-ip":         {"ruleset-p.yaml", 8, "schema:required", "/spec/rules/0/nat"},
	"17-unknown-field":                     {"address-lan.yaml", 3, "schema:additionalProperties", "/metadata/colour"},
	"18-reserved-name":                     {"address-none.yaml", 3, "schema:not", "/metadata/name"},
	"19-color-literal-hex":                 {"address-lan.yaml", 3, "schema:pattern", "/metadata/color"},
	"22-color-bad-hex":                     {"color-c.yaml", 4, "schema:pattern", "/spec/hex"},
	"26-color-with-color":                  {"color-c.yaml", 3, "schema:not", "/metadata"},
	"27-color-meaning-removed":             {"color-c.yaml", 4, "schema:additionalProperties", "/spec/meaning"},
	"28-snat-with-translate-service":       {"ruleset-p.yaml", 8, "schema:not", "/spec/rules/0/nat"},
	"32-system-wrong-name":                 {"system-global.yaml", 3, "schema:const", "/metadata/name"},
	"34-system-plaintext-secret":           {"system-system.yaml", 9, "schema:pattern", "/spec/git/auth/token"},
	"36-system-bad-duration":               {"system-system.yaml", 6, "schema:pattern", "/spec/admin/sessionTimeout"},
	"37-system-git-enabled-without-remote": {"system-system.yaml", 6, "schema:required", "/spec/git"},
	"38-interface-bad-allowaccess":         {"interface-lan.yaml", 4, "schema:enum", "/spec/allowAccess/0"},
	"39-interface-role-removed":            {"interface-wan.yaml", 4, "schema:additionalProperties", "/spec/role"},
	"43-system-old-serveto":                {"system-system.yaml", 6, "schema:additionalProperties", "/spec/dns"},
	"45-service-sourceport":                {"service-s.yaml", 4, "schema:additionalProperties", "/spec/protocols/0/sourcePort"},
}

func TestInvalidCorpus(t *testing.T) {
	cases, err := os.ReadDir(filepath.Join(corpus, "invalid"))
	if err != nil {
		t.Fatal(err)
	}
	structural := 0
	for _, c := range cases {
		t.Run(c.Name(), func(t *testing.T) {
			docs, loadIssues := loadDir(t, filepath.Join(corpus, "invalid", c.Name()))
			if len(loadIssues) != 0 {
				t.Fatalf("loading: %v", loadIssues)
			}
			issues, _, err := validate.Schema(docs)
			if err != nil {
				t.Fatal(err)
			}
			w, isStructural := structuralCases[c.Name()]
			if !isStructural {
				if len(issues) != 0 {
					t.Errorf("a semantic case must pass the schema layer, got %v", issues)
				}
				return
			}
			structural++
			if len(issues) != 1 {
				t.Fatalf("got %d issues, want exactly 1: %v", len(issues), issues)
			}
			is := issues[0]
			if is.Origin.File != w.file || is.Origin.Line != w.line || is.Rule != w.rule || is.Path != w.path {
				t.Errorf("got %s:%d %s %s\nwant %s:%d %s %s\nmessage: %s",
					is.Origin.File, is.Origin.Line, is.Rule, is.Path, w.file, w.line, w.rule, w.path, is.Message)
			}
			if is.Severity != diag.Error || is.Kind == "" || is.Message == "" {
				t.Errorf("incomplete issue: %+v", is)
			}
		})
	}
	if structural != len(structuralCases) {
		t.Errorf("%d structural cases found in the corpus, the table lists %d", structural, len(structuralCases))
	}
}

func TestUnknownAndMissingKind(t *testing.T) {
	fsys := fstest.MapFS{
		"router.yaml": {Data: []byte("apiVersion: config.songbird-fw.com/v1alpha1\nkind: Router\nmetadata: {name: r}\nspec: {}\n")},
		"nokind.yaml": {Data: []byte("apiVersion: config.songbird-fw.com/v1alpha1\nmetadata: {name: r}\nspec: {}\n")},
		"badver.yaml": {Data: []byte("apiVersion: v1\nkind: Zone\nmetadata: {name: z}\nspec: {interfaces: [lan]}\n")},
	}
	docs, _, err := config.LoadDocuments(fsys)
	if err != nil {
		t.Fatal(err)
	}
	issues, valid, err := validate.Schema(docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) != 0 {
		t.Errorf("%d documents passed, want 0", len(valid))
	}
	if len(issues) < 3 {
		t.Fatalf("got %d issues, want at least 3:\n%v", len(issues), issues)
	}
	var text []string
	for _, is := range issues {
		text = append(text, is.String())
	}
	all := strings.Join(text, "\n")
	for _, file := range []string{"router.yaml", "nokind.yaml", "badver.yaml"} {
		if !strings.Contains(all, file+":") {
			t.Errorf("no finding names %s:\n%s", file, all)
		}
	}
}

func TestIssuesAreSorted(t *testing.T) {
	docs, _ := loadDir(t, filepath.Join(corpus, "invalid", "37-system-git-enabled-without-remote"))
	issues, _, err := validate.Schema(docs)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(issues); i++ {
		a, b := issues[i-1].Origin, issues[i].Origin
		if a.File > b.File || (a.File == b.File && a.Line > b.Line) {
			t.Errorf("issues out of order: %v", issues)
		}
	}
}
