package v1alpha1_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

// The tests in this file are what makes hand-written types safe (issue #62):
//
//   - TestTypesMatchSchema walks schema/*.schema.json next to the Go types and
//     fails on any difference in properties, required/optional, JSON type or
//     enum values.
//   - TestValidExamplesRoundTrip decodes every object of schema/examples/valid
//     and encodes it again; the result must equal the input.

const schemaDir = "../../../schema"

// ---------------------------------------------------------------------------
// Schema access

type schemaSet map[string]map[string]any // file name -> document

func loadSchemas(t *testing.T) schemaSet {
	t.Helper()
	fsys := os.DirFS(schemaDir)
	files, err := fs.Glob(fsys, "*.schema.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas found in %s (err %v)", schemaDir, err)
	}
	set := schemaSet{}
	for _, f := range files {
		raw, err := fs.ReadFile(fsys, f)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		set[f] = doc
	}
	return set
}

// resolve follows $ref (local "#/$defs/x" and cross-file "file#/$defs/x") and
// returns the target node and the file it lives in.
func (s schemaSet) resolve(node map[string]any, file string) (map[string]any, string, error) {
	for {
		ref, ok := node["$ref"].(string)
		if !ok {
			return node, file, nil
		}
		target, frag, _ := strings.Cut(ref, "#")
		if target != "" {
			file = target
		}
		doc, ok := s[file]
		if !ok {
			return nil, "", fmt.Errorf("$ref %q: no schema file %q", ref, file)
		}
		var cur any = doc
		for _, part := range strings.Split(strings.TrimPrefix(frag, "/"), "/") {
			if part == "" {
				continue
			}
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("$ref %q: not an object at %q", ref, part)
			}
			cur = m[part]
		}
		next, ok := cur.(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("$ref %q does not resolve", ref)
		}
		node = next
	}
}

// ---------------------------------------------------------------------------
// Go side: fields by JSON name, constants by type

type goField struct {
	t    reflect.Type
	omit bool // has omitzero
}

// fieldsByJSON returns the JSON-visible fields of a struct type, flattening
// embedded structs the way encoding/json does.
func fieldsByJSON(t reflect.Type) map[string]goField {
	out := map[string]goField{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag, hasTag := f.Tag.Lookup("json")
		if f.Anonymous && !hasTag {
			for k, v := range fieldsByJSON(f.Type) {
				out[k] = v
			}
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		out[name] = goField{t: f.Type, omit: strings.Contains(opts, "omitzero")}
	}
	return out
}

// goConsts returns, for every named type declared in the package, the string
// values of its typed constants. It reads the sources, because constants are
// not visible to reflection.
func goConsts(t *testing.T) map[string][]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				typ, ok := vs.Type.(*ast.Ident)
				if !ok || len(vs.Values) != 1 {
					continue
				}
				lit, ok := vs.Values[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out[typ.Name] = append(out[typ.Name], v)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// The conformance walk

type checker struct {
	t      *testing.T
	set    schemaSet
	consts map[string][]string
}

func (c *checker) errorf(path, format string, args ...any) {
	c.t.Helper()
	c.t.Errorf("%s: %s", path, fmt.Sprintf(format, args...))
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

func isUnion(t reflect.Type) bool {
	return t.Kind() == reflect.String || reflect.PointerTo(t).Implements(unmarshalerType)
}

// check compares one schema node with one Go type. t is the type without the
// pointer that optional fields add.
func (c *checker) check(node map[string]any, file string, t reflect.Type, path string) {
	node, file, err := c.set.resolve(node, file)
	if err != nil {
		c.errorf(path, "%v", err)
		return
	}
	// Switch to the element type of pointers.
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if _, ok := node["const"]; ok {
		if t.Kind() != reflect.String {
			c.errorf(path, "const should be a string type, got %s", t)
		}
		return
	}
	if enum, ok := node["enum"].([]any); ok {
		c.checkEnum(enum, t, path)
		return
	}
	if _, ok := node["anyOf"]; ok {
		if !isUnion(t) {
			c.errorf(path, "anyOf needs a string type or a json.Unmarshaler, got %s", t)
		}
		return
	}

	switch node["type"] {
	case "object":
		c.checkObject(node, file, t, path)
	case "array":
		if t.Kind() != reflect.Slice {
			c.errorf(path, "array in the schema, %s in Go", t)
			return
		}
		items, _ := node["items"].(map[string]any)
		if items == nil {
			c.errorf(path, "array without items in the schema")
			return
		}
		c.check(items, file, t.Elem(), path+"[]")
	case "string":
		if !isUnion(t) {
			c.errorf(path, "string in the schema, %s in Go", t)
		}
	case "integer":
		if t.Kind() != reflect.Int {
			c.errorf(path, "integer in the schema, %s in Go", t)
		}
	case "boolean":
		if t.Kind() != reflect.Bool {
			c.errorf(path, "boolean in the schema, %s in Go", t)
		}
	default:
		c.errorf(path, "schema node has no type the test understands: %v", node["type"])
	}
}

func (c *checker) checkEnum(enum []any, t reflect.Type, path string) {
	if t.Kind() != reflect.String || t.PkgPath() == "" {
		c.errorf(path, "enum needs a named string type with one constant per value, got %s", t)
		return
	}
	want := make([]string, 0, len(enum))
	for _, v := range enum {
		want = append(want, fmt.Sprint(v))
	}
	got := append([]string(nil), c.consts[t.Name()]...)
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(want, got) {
		c.errorf(path, "enum values %v, constants of %s are %v", want, t.Name(), got)
	}
}

func (c *checker) checkObject(node map[string]any, file string, t reflect.Type, path string) {
	props, hasProps := node["properties"].(map[string]any)
	if !hasProps {
		// A map: additionalProperties (labels) or patternProperties (dhcp).
		if t.Kind() != reflect.Map {
			c.errorf(path, "object without properties in the schema is a map, got %s", t)
			return
		}
		if ap, ok := node["additionalProperties"].(map[string]any); ok {
			c.check(ap, file, t.Elem(), path+"{}")
			return
		}
		if pp, ok := node["patternProperties"].(map[string]any); ok && len(pp) == 1 {
			for _, v := range pp {
				c.check(v.(map[string]any), file, t.Elem(), path+"{}")
			}
			return
		}
		c.errorf(path, "map without a value schema")
		return
	}
	if t.Kind() != reflect.Struct {
		c.errorf(path, "object with properties in the schema, %s in Go", t)
		return
	}

	required := map[string]bool{}
	if list, ok := node["required"].([]any); ok {
		for _, r := range list {
			required[r.(string)] = true
		}
	}
	fields := fieldsByJSON(t)

	for name := range fields {
		if _, ok := props[name]; !ok {
			c.errorf(path, "Go field %q is not a property in the schema", name)
		}
	}
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sub := props[name].(map[string]any)
		f, ok := fields[name]
		p := path + "." + name
		if !ok {
			c.errorf(p, "property is missing in the Go type %s", t)
			continue
		}
		c.checkPresence(f, required[name], p)
		c.check(sub, file, f.t, p)
	}
}

// checkPresence enforces the conventions of the package comment.
func (c *checker) checkPresence(f goField, required bool, path string) {
	isPtr := f.t.Kind() == reflect.Pointer
	isCollection := f.t.Kind() == reflect.Slice || f.t.Kind() == reflect.Map
	switch {
	case required && f.omit:
		c.errorf(path, "required in the schema but tagged omitzero")
	case required && isPtr:
		c.errorf(path, "required in the schema but a pointer in Go")
	case !required && !f.omit:
		c.errorf(path, "optional in the schema but not tagged omitzero")
	case !required && isCollection && isPtr:
		c.errorf(path, "optional list or map should not be a pointer")
	case !required && !isCollection && !isPtr:
		c.errorf(path, "optional value should be a pointer")
	}
}

func TestTypesMatchSchema(t *testing.T) {
	set := loadSchemas(t)
	c := &checker{t: t, set: set, consts: goConsts(t)}

	roots := map[string]reflect.Type{
		"system.schema.json":       reflect.TypeFor[v1alpha1.System](),
		"color.schema.json":        reflect.TypeFor[v1alpha1.Color](),
		"interface.schema.json":    reflect.TypeFor[v1alpha1.Interface](),
		"zone.schema.json":         reflect.TypeFor[v1alpha1.Zone](),
		"address.schema.json":      reflect.TypeFor[v1alpha1.Address](),
		"addressgroup.schema.json": reflect.TypeFor[v1alpha1.AddressGroup](),
		"service.schema.json":      reflect.TypeFor[v1alpha1.Service](),
		"servicegroup.schema.json": reflect.TypeFor[v1alpha1.ServiceGroup](),
		"ruleset.schema.json":      reflect.TypeFor[v1alpha1.RuleSet](),
	}
	for file, typ := range roots {
		t.Run(typ.Name(), func(t *testing.T) {
			sub := &checker{t: t, set: set, consts: c.consts}
			sub.check(set[file], file, typ, typ.Name())
		})
	}

	// Every kind that the entry-point schema dispatches on has a type.
	entry := set["songbird.schema.json"]
	kindEnum := entry["properties"].(map[string]any)["kind"].(map[string]any)["enum"].([]any)
	var schemaKinds []string
	for _, k := range kindEnum {
		schemaKinds = append(schemaKinds, k.(string))
	}
	goKinds := v1alpha1.Kinds()
	sort.Strings(schemaKinds)
	sort.Strings(goKinds)
	if !reflect.DeepEqual(schemaKinds, goKinds) {
		t.Errorf("kinds in songbird.schema.json %v, kinds known to Decode %v", schemaKinds, goKinds)
	}
	if len(roots) != len(goKinds) {
		t.Errorf("%d root types checked, %d kinds", len(roots), len(goKinds))
	}
}

// ---------------------------------------------------------------------------
// Round trip over the valid corpus

func TestValidExamplesRoundTrip(t *testing.T) {
	fsys := os.DirFS(filepath.Join(schemaDir, "examples", "valid"))
	seen := map[string]int{}
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		f, err := fsys.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		dec := yaml.NewDecoder(f)
		for i := 1; ; i++ {
			var doc map[string]any
			if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			where := fmt.Sprintf("%s#%d", path, i)
			want, err := json.Marshal(doc)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			obj, err := v1alpha1.Decode(want)
			if err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			got, err := json.Marshal(obj)
			if err != nil {
				t.Errorf("%s: encode: %v", where, err)
				continue
			}
			if !jsonEqual(t, want, got) {
				t.Errorf("%s: lost information in the round trip\n  in:  %s\n  out: %s", where, want, got)
			}
			seen[obj.GetKind()]++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range v1alpha1.Kinds() {
		if seen[kind] == 0 {
			t.Errorf("no valid example of kind %s: the corpus does not exercise its type", kind)
		}
	}
	total := 0
	for _, n := range seen {
		total += n
	}
	t.Logf("%d objects round-tripped: %v", total, seen)
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}
