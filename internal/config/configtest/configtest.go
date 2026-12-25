// Package configtest builds small configurations for tests.
package configtest

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// Object is one YAML document. spec is flow-style YAML.
func Object(kind, name, spec string) string {
	return fmt.Sprintf("apiVersion: config.songbird-fw.com/v1alpha1\nkind: %s\nmetadata: {name: %s}\nspec: %s\n", kind, name, spec)
}

// Tree loads the objects as one file and fails the test unless they are valid.
func Tree(t testing.TB, objects ...string) *config.Tree {
	t.Helper()
	docs, issues, err := config.LoadDocuments(fstest.MapFS{"config.yaml": {Data: []byte(strings.Join(objects, "---\n"))}})
	if err != nil {
		t.Fatal(err)
	}
	tree, found, err := validate.Documents(docs)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range append(issues, found...) {
		t.Errorf("not valid: %v", is)
	}
	if t.Failed() {
		t.FailNow()
	}
	return tree
}
