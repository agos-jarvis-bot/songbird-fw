package config_test

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

const validCorpus = "../../schema/examples/valid"

// validTree loads, validates and builds a directory that must be valid.
func validTree(t *testing.T, fsys fstest.MapFS) *config.Tree {
	t.Helper()
	docs, loadIssues, err := config.LoadDocuments(fsys)
	if err != nil || len(loadIssues) != 0 {
		t.Fatalf("loading: %v %v", err, loadIssues)
	}
	tree, issues, err := validate.Documents(docs)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range issues {
		t.Errorf("unexpected finding: %s", is)
	}
	return tree
}

func asMapFS(files map[string][]byte) fstest.MapFS {
	out := fstest.MapFS{}
	for p, b := range files {
		out[p] = &fstest.MapFile{Data: b}
	}
	return out
}

func corpusTree(t *testing.T) *config.Tree {
	t.Helper()
	docs, loadIssues, err := config.LoadDocuments(os.DirFS(validCorpus))
	if err != nil || len(loadIssues) != 0 {
		t.Fatalf("loading: %v %v", err, loadIssues)
	}
	tree, issues, err := validate.Documents(docs)
	if err != nil || len(issues) != 0 {
		t.Fatalf("the valid corpus is not valid: %v %v", err, issues)
	}
	return tree
}

// canonical returns every object of a tree as JSON, by kind and name, so that
// two trees can be compared whatever the order of their files.
func canonical(t *testing.T, tree *config.Tree) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, o := range tree.Objects() {
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		out[o.GetKind()+"/"+string(o.GetMetadata().Name)] = string(b)
	}
	return out
}

func sameFiles(t *testing.T, got, want map[string][]byte) {
	t.Helper()
	var gp, wp []string
	for p := range got {
		gp = append(gp, p)
	}
	for p := range want {
		wp = append(wp, p)
	}
	sort.Strings(gp)
	sort.Strings(wp)
	if !slices.Equal(gp, wp) {
		t.Fatalf("files differ\n got: %v\nwant: %v", gp, wp)
	}
	for _, p := range wp {
		if string(got[p]) != string(want[p]) {
			t.Errorf("%s differs\n--- got\n%s--- want\n%s", p, got[p], want[p])
		}
	}
}

// Verifies: R-020.1, R-020.7
func TestRoundTripOfTheValidCorpus(t *testing.T) {
	tree := corpusTree(t)
	files, err := config.Format(tree)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(tree.Objects()) {
		t.Errorf("%d files for %d objects: the export is one object per file", len(files), len(tree.Objects()))
	}
	for p := range files {
		if p != "system.yaml" && strings.Count(p, "/") != 1 {
			t.Errorf("%s is not <kind directory>/<name>.yaml", p)
		}
	}

	// export -> import: the same objects, and the output passes both layers.
	again := validTree(t, asMapFS(files))
	if want, got := canonical(t, tree), canonical(t, again); !equalMaps(want, got) {
		t.Errorf("import of the export differs from the original tree")
	}
	// export -> import -> export: byte-identical (R-020.1).
	files2, err := config.Format(again)
	if err != nil {
		t.Fatal(err)
	}
	sameFiles(t, files2, files)
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Verifies: R-020.7
func TestImportAcceptsAnyLayout(t *testing.T) {
	files, err := config.Format(corpusTree(t))
	if err != nil {
		t.Fatal(err)
	}

	// All objects concatenated in one multi-document file.
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var all strings.Builder
	for _, p := range paths {
		all.WriteString("---\n")
		all.Write(files[p])
	}
	multi := validTree(t, fstest.MapFS{"everything.yaml": {Data: []byte(all.String())}})
	got, err := config.Format(multi)
	if err != nil {
		t.Fatal(err)
	}
	sameFiles(t, got, files)

	// One flat directory with unrelated file names.
	flat := fstest.MapFS{}
	for i, p := range paths {
		flat["f"+string(rune('a'+i%26))+strings.ReplaceAll(p, "/", "_")] = &fstest.MapFile{Data: files[p]}
	}
	got, err = config.Format(validTree(t, flat))
	if err != nil {
		t.Fatal(err)
	}
	sameFiles(t, got, files)
}

// The bytes of a few objects, written down: this is the specification of the
// canonical form (ADR-0012). A change here is a change of the format.
func TestCanonicalBytes(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "strings quoted, numbers and booleans bare, a map with only scalars is inline, one that holds a list is a block",
			in: `apiVersion: config.songbird-fw.com/v1alpha1
kind: Interface
metadata: {name: lan, comment: 'Office LAN'}
spec:
  type: physical
  device: eth0
  mtu: 1500
  ipv4: {mode: static, addresses: [192.168.1.1/24]}
`,
			want: `apiVersion: "config.songbird-fw.com/v1alpha1"
kind: "Interface"
metadata: { name: "lan", comment: "Office LAN" }
spec:
  type: "physical"
  device: "eth0"
  mtu: 1500
  ipv4:
    mode: "static"
    addresses: ["192.168.1.1/24"]
`,
		},
		{
			name: "a map longer than the inline limit is written in block style; a list of maps is a block",
			in: `apiVersion: config.songbird-fw.com/v1alpha1
kind: RuleSet
metadata: {name: p}
spec:
  from: lan
  to: wan
  rules:
    - {name: r1, source: [any], destination: [any], service: [any], action: accept, comment: 'a rather long comment that does not fit'}
    - {name: r2, source: [any], destination: [any], service: [any], action: drop}
`,
			want: `apiVersion: "config.songbird-fw.com/v1alpha1"
kind: "RuleSet"
metadata: { name: "p" }
spec:
  from: "lan"
  to: "wan"
  rules:
    - name: "r1"
      comment: "a rather long comment that does not fit"
      source: ["any"]
      destination: ["any"]
      service: ["any"]
      action: "accept"
    - name: "r2"
      source: ["any"]
      destination: ["any"]
      service: ["any"]
      action: "drop"
`,
		},
		{
			name: "empty list stays inline",
			in: `apiVersion: config.songbird-fw.com/v1alpha1
kind: RuleSet
metadata: {name: p}
spec: {from: lan, to: wan, rules: []}
`,
			want: `apiVersion: "config.songbird-fw.com/v1alpha1"
kind: "RuleSet"
metadata: { name: "p" }
spec:
  from: "lan"
  to: "wan"
  rules: []
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs, issues := load(t, map[string]string{"in.yaml": tt.in})
			if len(issues) != 0 {
				t.Fatal(issues)
			}
			tree, buildIssues := config.BuildTree(docs)
			if len(buildIssues) != 0 {
				t.Fatal(buildIssues)
			}
			obj := tree.Objects()[0]
			got, err := config.FormatObject(obj)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// Text that YAML could misread must come back exactly as it went in.
func TestAwkwardTextSurvives(t *testing.T) {
	awkward := []string{
		"yes", "no", "null", "~", "010", "1e3", "0x1F", "2026-12-13", "12:30", "-", "- item", "# not a comment",
		"key: value", `say "hi"`, `back\slash`, "tab\there", "line one\nline two", "<tag> & more", "caffè ☕", " leading", "trailing ", "",
		"*alias", "&anchor", "!tag", "{braces}", "[brackets]", "%percent", "@at", "`tick",
	}
	for _, text := range awkward {
		t.Run(strings.ReplaceAll(text, "\n", "\\n"), func(t *testing.T) {
			comment := text
			obj := &v1alpha1.Address{
				TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.GroupVersion, Kind: v1alpha1.KindAddress},
				Metadata: v1alpha1.Metadata{Name: "a", Comment: &comment, Labels: map[string]string{"k": text, text: "v"}},
				Spec:     v1alpha1.AddressSpec{Subnet: ptr(v1alpha1.CIDR("10.0.0.0/8"))},
			}
			b, err := config.FormatObject(obj)
			if err != nil {
				t.Fatal(err)
			}
			docs, issues, err := config.LoadDocuments(fstest.MapFS{"a.yaml": {Data: b}})
			if err != nil || len(issues) != 0 {
				t.Fatalf("the output cannot be read back: %v %v\n%s", err, issues, b)
			}
			meta, _ := docs[0].Value["metadata"].(map[string]any)
			if got, _ := meta["comment"].(string); got != text {
				t.Errorf("comment came back as %q", got)
			}
			labels, _ := meta["labels"].(map[string]any)
			if got, _ := labels["k"].(string); got != text {
				t.Errorf("label value came back as %q", got)
			}
			if got, ok := labels[text].(string); !ok || got != "v" {
				t.Errorf("label key %q came back as %v\n%s", text, labels, b)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestFormatRefusesWhatHasNoCanonicalForm(t *testing.T) {
	docs, _ := load(t, map[string]string{
		"a.yaml": hdr + "kind: Zone\nmetadata: {name: z}\nspec: {interfaces: [lan]}\n",
		"b.yaml": hdr + "kind: Zone\nmetadata: {name: z}\nspec: {interfaces: [wan]}\n",
	})
	tree, _ := config.BuildTree(docs)
	if _, err := config.Format(tree); err == nil || !strings.Contains(err.Error(), "zones/z.yaml") {
		t.Errorf("two Zones named z must be reported, got %v", err)
	}
}

func TestPath(t *testing.T) {
	tree := corpusTree(t)
	seen := map[string]bool{}
	for _, o := range tree.Objects() {
		p, err := config.Path(o)
		if err != nil {
			t.Fatal(err)
		}
		seen[strings.Split(p, "/")[0]] = true
	}
	for _, d := range []string{"system.yaml", "interfaces", "zones", "addresses", "address-groups", "services", "service-groups", "colors", "rulesets"} {
		if !seen[d] {
			t.Errorf("no object of the corpus is exported to %s", d)
		}
	}
}
