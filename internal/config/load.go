// Package config reads a configuration directory into documents that keep the
// position of every value, so that findings can name file, line and path
// (R-020.3).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Document is one YAML document that holds one object. Value is its content
// in the shape JSON Schema expects (maps with string keys, slices, strings,
// numbers, booleans, nil).
type Document struct {
	File  string // path relative to the root, forward slashes
	Index int    // 1-based position inside the file (multi-document files, R-020.7)
	Kind  string // value of kind, "" when absent or not a string
	Name  string // value of metadata.name, "" when absent or not a string
	Value map[string]any

	root *yaml.Node // the mapping node, for positions
}

// Origin returns the position of the value at a JSON pointer inside the
// document ("" is the document itself). When the pointer ends at a mapping
// key, the position is the key's. A pointer that does not exist in the file
// gives the position of the deepest node that does.
func (d *Document) Origin(pointer string) diag.Origin {
	return d.origin(d.locate(pointer))
}

func (d *Document) origin(n *yaml.Node) diag.Origin {
	return diag.Origin{File: d.File, Line: n.Line, Col: n.Column}
}

// locate walks the node tree along a JSON pointer. For the last token of a
// mapping it returns the key node, because that is where the user looks.
func (d *Document) locate(pointer string) *yaml.Node {
	node := d.root
	if pointer == "" {
		return node
	}
	tokens := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for i, raw := range tokens {
		token := strings.NewReplacer("~1", "/", "~0", "~").Replace(raw)
		for node.Kind == yaml.AliasNode && node.Alias != nil {
			node = node.Alias
		}
		last := i == len(tokens)-1
		switch node.Kind {
		case yaml.MappingNode:
			found := false
			for k := 0; k+1 < len(node.Content); k += 2 {
				if node.Content[k].Value != token {
					continue
				}
				if last {
					return node.Content[k]
				}
				node, found = node.Content[k+1], true
				break
			}
			if !found {
				return node
			}
		case yaml.SequenceNode:
			idx, err := strconv.Atoi(token)
			if err != nil || idx < 0 || idx >= len(node.Content) {
				return node
			}
			node = node.Content[idx]
		default:
			return node
		}
	}
	return node
}

var lineInError = regexp.MustCompile(`line (\d+)`)

// LoadDocuments reads every *.yaml and *.yml file under fsys, in any layout,
// including multi-document files (R-020.7, ADR-0012 point 3). YAML syntax
// errors and documents that are not a mapping are returned as issues; the
// error result is for failures of the file system itself.
func LoadDocuments(fsys fs.FS) ([]*Document, []diag.Issue, error) {
	var docs []*Document
	var issues []diag.Issue
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(path.Ext(p)); ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		fileDocs, fileIssues := parseFile(p, data)
		docs = append(docs, fileDocs...)
		issues = append(issues, fileIssues...)
		return nil
	})
	// File order, as the semantic rules report "first defined by" in it.
	slices.SortStableFunc(docs, func(a, b *Document) int { return strings.Compare(a.File, b.File) })
	return docs, issues, err
}

func parseFile(file string, data []byte) ([]*Document, []diag.Issue) {
	var docs []*Document
	var issues []diag.Issue
	fail := func(rule string, line int, format string, args ...any) {
		issues = append(issues, diag.Issue{
			Severity: diag.Error, Rule: rule,
			Origin:  diag.Origin{File: file, Line: line},
			Message: fmt.Sprintf(format, args...),
		})
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	for index := 1; ; index++ {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			// The stream cannot be read past a syntax error.
			fail("yaml:syntax", lineOf(err), "%s", strings.TrimPrefix(firstLine(err), "yaml: "))
			break
		}
		if n.Kind != yaml.DocumentNode || len(n.Content) == 0 {
			continue // an empty document
		}
		root := n.Content[0]
		if root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" {
			continue // "---" followed by nothing
		}
		if root.Kind != yaml.MappingNode {
			fail("yaml:not-a-mapping", root.Line, "the document is not a mapping, so it cannot be a configuration object")
			continue
		}
		asStrings(root)
		var value any
		if err := root.Decode(&value); err != nil {
			fail("yaml:syntax", lineOf(err), "%s", strings.TrimPrefix(firstLine(err), "yaml: "))
			continue
		}
		clean, err := toJSON(value)
		if err != nil {
			fail("yaml:key", root.Line, "%s", err)
			continue
		}
		obj := clean.(map[string]any)
		doc := &Document{File: file, Index: index, Value: obj, root: root}
		doc.Kind, _ = obj["kind"].(string)
		if md, ok := obj["metadata"].(map[string]any); ok {
			doc.Name, _ = md["name"].(string)
		}
		docs = append(docs, doc)
	}
	return docs, issues
}

// asStrings turns unquoted timestamps into plain strings: the schema describes
// text, and YAML 1.1 would otherwise read 2026-12-13 as a date.
func asStrings(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!timestamp" {
		n.Tag = "!!str"
	}
	for _, c := range n.Content {
		asStrings(c)
	}
}

// toJSON checks that v only holds what JSON can: mapping keys must be strings.
func toJSON(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			c, err := toJSON(e)
			if err != nil {
				return nil, err
			}
			x[k] = c
		}
		return x, nil
	case map[any]any:
		return nil, fmt.Errorf("mapping keys must be strings, found %v (%T)", firstKey(x), firstKey(x))
	case []any:
		for i, e := range x {
			c, err := toJSON(e)
			if err != nil {
				return nil, err
			}
			x[i] = c
		}
		return x, nil
	default:
		return v, nil
	}
}

func firstKey(m map[any]any) any {
	for k := range m {
		if _, ok := k.(string); !ok {
			return k
		}
	}
	return nil
}

func lineOf(err error) int {
	if m := lineInError.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// firstLine keeps the first problem of an error: the yaml library joins
// several with newlines, after a header line.
func firstLine(err error) string {
	for _, line := range strings.Split(err.Error(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line != "yaml: unmarshal errors:" {
			return line
		}
	}
	return err.Error()
}
