// Package validate checks a configuration in two layers. The schema layer
// (this file) validates every document against the JSON Schema embedded in the
// binary. The semantic layer (semantic.go and the files next to it) checks what
// JSON Schema cannot express: references, uniqueness, consistency between
// objects. Documents runs both.
package validate

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/schema"
)

// compiled holds the compiled entry-point schema. The schemas are part of the
// binary, so a failure to compile them is a build defect, not a user error.
var compiled = sync.OnceValues(func() (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.AssertFormat() // uuid, ipv4, ipv6, hostname, email, uri are checked, as validate.py does
	files, err := fs.Glob(schema.FS, "*.schema.json")
	if err != nil {
		return nil, err
	}
	for _, name := range files {
		f, err := schema.FS.Open(name)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		id, _ := doc.(map[string]any)["$id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%s: no $id", name)
		}
		if err := c.AddResource(id, doc); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return c.Compile(schema.EntryPoint)
})

// Schema validates every document against the embedded schema. It returns the
// findings, and the documents that passed (the only ones the semantic layer
// may look at).
func Schema(docs []*config.Document) (issues []diag.Issue, valid []*config.Document, err error) {
	root, err := compiled()
	if err != nil {
		return nil, nil, fmt.Errorf("compiling the embedded schemas: %w", err)
	}
	for _, doc := range docs {
		verr := root.Validate(doc.Value)
		if verr == nil {
			valid = append(valid, doc)
			continue
		}
		var ve *jsonschema.ValidationError
		if !errors.As(verr, &ve) {
			return nil, nil, fmt.Errorf("%s: %w", doc.File, verr)
		}
		issues = append(issues, schemaIssues(doc, ve)...)
	}
	diag.Sort(issues)
	return issues, valid, nil
}

// printer renders the library's messages. Und has no digit grouping, so that
// "4095" does not become "4,095".
var printer = message.NewPrinter(language.Und)

// schemaIssues turns the error tree of the schema library into a flat list of
// findings: the leaves, except where a choice (anyOf, oneOf) failed, where the
// choice itself is the finding and its failed branches are noise.
func schemaIssues(doc *config.Document, root *jsonschema.ValidationError) []diag.Issue {
	var out []diag.Issue
	seen := map[string]bool{}
	add := func(rule, pointer, key, msg string) {
		origin := doc.Origin(pointer)
		if key != "" {
			pointer += "/" + escape(key)
			origin = doc.Origin(pointer)
		}
		id := rule + "\x00" + pointer + "\x00" + msg
		if seen[id] {
			return
		}
		seen[id] = true
		out = append(out, diag.Issue{
			Severity: diag.Error, Rule: rule, Kind: doc.Kind, Name: doc.Name,
			Path: pointer, Origin: origin, Message: msg,
		})
	}

	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		pointer := pointerOf(e.InstanceLocation)
		switch k := e.ErrorKind.(type) {
		case *kind.AdditionalProperties:
			for _, p := range k.Properties {
				add("schema:additionalProperties", pointer, p, fmt.Sprintf("unknown field %q", p))
			}
			return
		case *kind.AnyOf:
			add(ruleOf(e), pointer, "", fmt.Sprintf("%s matches none of the allowed forms", describe(doc, pointer)))
			return
		case *kind.OneOf:
			if len(k.Subschemas) == 0 {
				add(ruleOf(e), pointer, "", fmt.Sprintf("%s matches none of the allowed alternatives", describe(doc, pointer)))
			} else {
				add(ruleOf(e), pointer, "", fmt.Sprintf("exactly one alternative is allowed, but %d match", len(k.Subschemas)))
			}
			return
		case *kind.Minimum, *kind.Maximum, *kind.ExclusiveMinimum, *kind.ExclusiveMaximum,
			*kind.MinLength, *kind.MaxLength, *kind.MinItems, *kind.MaxItems,
			*kind.MinProperties, *kind.MaxProperties, *kind.MultipleOf:
			add(ruleOf(e), pointer, "", numeric(e))
			return
		case *kind.Not:
			msg := fmt.Sprintf("this combination of fields is forbidden (%s)", schemaName(e.SchemaURL))
			if d := describe(doc, pointer); !strings.HasPrefix(d, "value map[") {
				msg = fmt.Sprintf("%s is not allowed (%s)", d, schemaName(e.SchemaURL))
			}
			add("schema:not", pointer, "", msg)
			return
		}
		if len(e.Causes) == 0 {
			add(ruleOf(e), pointer, "", e.ErrorKind.LocalizedString(printer))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(root)
	return out
}

// describe shows the value at a pointer for a message, cut to a readable length.
func describe(doc *config.Document, pointer string) string {
	var v any = doc.Value
	if pointer != "" {
		for _, raw := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
			tok := strings.NewReplacer("~1", "/", "~0", "~").Replace(raw)
			switch x := v.(type) {
			case map[string]any:
				v = x[tok]
			case []any:
				i, err := strconv.Atoi(tok)
				if err != nil || i < 0 || i >= len(x) {
					return "the value"
				}
				v = x[i]
			default:
				return "the value"
			}
		}
	}
	text := fmt.Sprintf("%v", v)
	if _, isString := v.(string); isString {
		text = fmt.Sprintf("%q", v)
	}
	if len(text) > 60 {
		text = text[:57] + "..."
	}
	return "value " + text
}

// schemaName reduces a schema URL to "file.schema.json#/location", enough for a
// maintainer to find the rule.
func schemaName(url string) string {
	base, fragment, hasFragment := strings.Cut(url, "#")
	name := base[strings.LastIndex(base, "/")+1:]
	if hasFragment {
		name += "#" + fragment
	}
	return name
}

var groupedDigits = regexp.MustCompile(`(\d),(\d{3})`)

// numeric renders the message of a keyword whose message only holds numbers,
// without digit grouping ("4095", not "4,095").
func numeric(e *jsonschema.ValidationError) string {
	msg := e.ErrorKind.LocalizedString(printer)
	for groupedDigits.MatchString(msg) {
		msg = groupedDigits.ReplaceAllString(msg, "$1$2")
	}
	return msg
}

// ruleOf names the schema keyword that failed: "schema:required".
func ruleOf(e *jsonschema.ValidationError) string {
	kw := e.ErrorKind.KeywordPath()
	if len(kw) == 0 {
		return "schema"
	}
	return "schema:" + kw[len(kw)-1]
}

// pointerOf builds a JSON pointer from the location the library reports.
func pointerOf(loc []string) string {
	if len(loc) == 0 {
		return ""
	}
	parts := slices.Clone(loc)
	for i, p := range parts {
		parts[i] = escape(p)
	}
	return "/" + strings.Join(parts, "/")
}

func escape(s string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(s)
}
