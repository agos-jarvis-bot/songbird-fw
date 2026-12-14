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

// Verifies: R-020.2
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
