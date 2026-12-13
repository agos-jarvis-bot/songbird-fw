package validate

import (
	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Documents runs both layers over loaded documents. The semantic layer sees
// only the documents that passed the schema, as in validate.py, so a reference
// to a document that failed the schema is reported as dangling. The tree holds
// those documents, typed, with the shipped objects added.
func Documents(docs []*config.Document) (*config.Tree, []diag.Issue, error) {
	issues, valid, err := Schema(docs)
	if err != nil {
		return nil, nil, err
	}
	tree, buildIssues := config.BuildTree(valid)
	issues = append(issues, buildIssues...)
	issues = append(issues, Semantic(tree)...)
	diag.Sort(issues)
	return tree, issues, nil
}
