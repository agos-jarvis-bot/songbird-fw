package config_test

import (
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

func load(t *testing.T, files map[string]string) ([]*config.Document, []diag.Issue) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	docs, issues, err := config.LoadDocuments(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return docs, issues
}

// Verifies: R-020.7
func TestMultiDocumentFile(t *testing.T) {
	docs, issues := load(t, map[string]string{
		"all.yaml": "kind: Zone\nmetadata: {name: a}\n---\nkind: Zone\nmetadata: {name: b}\n",
	})
	if len(issues) != 0 {
		t.Fatalf("issues: %v", issues)
	}
	if len(docs) != 2 {
		t.Fatalf("got %d documents, want 2", len(docs))
	}
	if docs[0].Index != 1 || docs[1].Index != 2 || docs[0].Name != "a" || docs[1].Name != "b" || docs[1].Kind != "Zone" {
		t.Errorf("unexpected documents: %+v %+v", docs[0], docs[1])
	}
	if got := docs[1].Origin("").Line; got != 4 {
		t.Errorf("second document starts at line %d, want 4", got)
	}
}

// Verifies: R-020.7
func TestFilesAndDirectories(t *testing.T) {
	docs, _ := load(t, map[string]string{
		"a/b/one.yml":  "kind: X\n",
		"two.YAML":     "kind: Y\n",
		"notes.txt":    "kind: no\n",
		".git/cfg.yml": "kind: no\n",
		"deep/.keep":   "",
	})
	var files []string
	for _, d := range docs {
		files = append(files, d.File)
	}
	if len(files) != 2 || files[0] != "a/b/one.yml" || files[1] != "two.YAML" {
		t.Errorf("loaded %v, want [a/b/one.yml two.YAML]", files)
	}
}

// Verifies: R-020.3
func TestIssues(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantRule string
		wantLine int
		wantDocs int
	}{
		{"syntax error", "kind: X\n  bad: indent\n", "yaml:syntax", 2, 0},
		{"not a mapping", "- a\n- b\n", "yaml:not-a-mapping", 1, 0},
		{"scalar document", "hello\n", "yaml:not-a-mapping", 1, 0},
		{"duplicate key", "kind: X\nkind: Y\n", "yaml:syntax", 2, 0},
		{"non-string key", "1: a\n", "yaml:key", 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs, issues := load(t, map[string]string{"f.yaml": tt.content})
			if len(issues) != 1 {
				t.Fatalf("got %d issues, want 1: %v", len(issues), issues)
			}
			is := issues[0]
			if is.Rule != tt.wantRule || is.Origin.Line != tt.wantLine || is.Origin.File != "f.yaml" || is.Severity != diag.Error {
				t.Errorf("got %+v, want rule %s at f.yaml:%d", is, tt.wantRule, tt.wantLine)
			}
			if len(docs) != tt.wantDocs {
				t.Errorf("got %d documents, want %d", len(docs), tt.wantDocs)
			}
		})
	}
}

func TestEmptyDocumentsAreSkipped(t *testing.T) {
	docs, issues := load(t, map[string]string{"f.yaml": "# only a comment\n---\n---\nkind: X\n"})
	if len(issues) != 0 || len(docs) != 1 || docs[0].Kind != "X" {
		t.Errorf("docs %d, issues %v", len(docs), issues)
	}
}

func TestUnquotedDateStaysText(t *testing.T) {
	docs, _ := load(t, map[string]string{"f.yaml": "when: 2026-12-13\n"})
	if got, ok := docs[0].Value["when"].(string); !ok || got != "2026-12-13" {
		t.Errorf("when = %#v, want the string \"2026-12-13\"", docs[0].Value["when"])
	}
}

// Verifies: R-020.3
func TestOrigin(t *testing.T) {
	docs, _ := load(t, map[string]string{"f.yaml": `kind: Z
metadata:
  name: a
spec:
  list:
    - x
    - y: 1
  ~weird/key: 2
`})
	d := docs[0]
	tests := []struct {
		pointer  string
		wantLine int
		wantCol  int
	}{
		{"", 1, 1},
		{"/kind", 1, 1},              // a key: the position of the key
		{"/metadata/name", 3, 3},     // nested key
		{"/spec/list", 5, 3},         // key whose value is a block sequence
		{"/spec/list/0", 6, 7},       // sequence item
		{"/spec/list/1/y", 7, 7},     // key inside an item
		{"/spec/~0weird~1key", 8, 3}, // ~0 and ~1 escapes
		{"/spec/nothing/here", 5, 3}, // missing: the deepest node that exists (the spec mapping)
		{"/spec/list/9", 6, 5},       // index out of range: the sequence (its first item)
	}
	for _, tt := range tests {
		got := d.Origin(tt.pointer)
		if got.File != "f.yaml" || got.Line != tt.wantLine || got.Col != tt.wantCol {
			t.Errorf("Origin(%q) = %+v, want f.yaml:%d:%d", tt.pointer, got, tt.wantLine, tt.wantCol)
		}
	}
}
