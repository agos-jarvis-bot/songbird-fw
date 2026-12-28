// Package configtest builds small configurations for tests.
package configtest

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// Object is one YAML document. spec is flow-style YAML.
func Object(kind, name, spec string) string {
	return fmt.Sprintf("apiVersion: config.songbird-fw.com/v1alpha1\nkind: %s\nmetadata: {name: %s}\nspec: %s\n", kind, name, spec)
}

// Tree loads the objects as one file and fails the test unless they are valid.
// Warnings are allowed.
func Tree(t testing.TB, objects ...string) *config.Tree {
	t.Helper()
	docs := load(t, objects)
	tree, found, err := validate.Documents(docs)
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, found)
	return tree
}

// Unchecked is like Tree without the semantic rules of the Validator. It is for tests of
// what the packages behind the Validator do with a configuration that it rejects.
func Unchecked(t testing.TB, objects ...string) *config.Tree {
	t.Helper()
	found, docs, err := validate.Schema(load(t, objects))
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, found)
	tree, found := config.BuildTree(docs)
	failOnErrors(t, found)
	return tree
}

func load(t testing.TB, objects []string) []*config.Document {
	t.Helper()
	docs, issues, err := config.LoadDocuments(fstest.MapFS{"config.yaml": {Data: []byte(strings.Join(objects, "---\n"))}})
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, issues)
	return docs
}

func failOnErrors(t testing.TB, issues []diag.Issue) {
	t.Helper()
	failed := false
	for _, is := range issues {
		if is.Severity == diag.Error {
			failed = true
			t.Errorf("not valid: %v", is)
		}
	}
	if failed {
		t.FailNow()
	}
}
