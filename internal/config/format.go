package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

// The canonical form of ADR-0012, written by Format and by nothing else:
//
//   - every string is double-quoted, keys are not; numbers and booleans are bare;
//   - 2-space indent, block style; a map or list is written inline ({ a: "b" },
//     ["x", "y"]) only when all its members are scalars and the line stays short;
//   - fields appear in the order of the Go types, which is the order of the
//     schema; map keys (labels, DHCP pools) are sorted;
//   - no comments, no blank lines, one object per file, one final newline.

// maxInlineWidth is the longest inline map or list, in bytes, counted from its
// first character to its last. A longer one is written in block style.
const maxInlineWidth = 72

// kindDirectory is the directory of each kind in the export layout (ADR-0012
// point 2); the System singleton is system.yaml at the root.
var kindDirectory = map[string]string{
	v1alpha1.KindInterface:    "interfaces",
	v1alpha1.KindZone:         "zones",
	v1alpha1.KindAddress:      "addresses",
	v1alpha1.KindAddressGroup: "address-groups",
	v1alpha1.KindService:      "services",
	v1alpha1.KindServiceGroup: "service-groups",
	v1alpha1.KindColor:        "colors",
	v1alpha1.KindRuleSet:      "rulesets",
}

// Path returns where the canonical export puts an object, relative to the
// root: system.yaml, or <kind directory>/<metadata.name>.yaml.
func Path(obj v1alpha1.Object) (string, error) {
	if obj.GetKind() == v1alpha1.KindSystem {
		return "system.yaml", nil
	}
	dir, ok := kindDirectory[obj.GetKind()]
	if !ok {
		return "", fmt.Errorf("no export directory for kind %q", obj.GetKind())
	}
	return dir + "/" + string(obj.GetMetadata().Name) + ".yaml", nil
}

// Format returns the canonical files of a Tree: path (forward slashes,
// relative to the root) to bytes. It is the single writer of canonical bytes
// (ADR-0012 point 4): `Format(Load(Format(t)))` equals `Format(t)` byte for
// byte, and loading the files gives back the same objects (R-020.1).
//
// A tree that is not valid can have no canonical form: two objects of one kind
// and name, or two Systems, would be written to the same file, and Format
// reports that instead of overwriting one of them. Run the validator first.
func Format(t *Tree) (map[string][]byte, error) {
	files := make(map[string][]byte, len(t.Objects()))
	var errs []error
	for _, obj := range t.Objects() {
		p, err := Path(obj)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := files[p]; dup {
			errs = append(errs, fmt.Errorf("%s: more than one object would be written to this file (%s %q)", p, obj.GetKind(), obj.GetMetadata().Name))
			continue
		}
		b, err := FormatObject(obj)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		files[p] = b
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return files, nil
}

// FormatObject returns the canonical bytes of one object.
func FormatObject(obj v1alpha1.Object) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false) // "<" and "&" stay readable
	if err := enc.Encode(obj); err != nil {
		return nil, fmt.Errorf("encoding %s: %w", obj.GetKind(), err)
	}
	// JSON is YAML: reading it back as a node tree keeps the field order.
	var doc yaml.Node
	if err := yaml.Unmarshal(raw.Bytes(), &doc); err != nil {
		return nil, fmt.Errorf("reading the encoded %s: %w", obj.GetKind(), err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s did not encode to a mapping", obj.GetKind())
	}
	var out strings.Builder
	if err := writeBlockMapping(&out, doc.Content[0], 0); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

func writeBlockMapping(out *strings.Builder, n *yaml.Node, indent int) error {
	pad := strings.Repeat("  ", indent)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		k, err := keyText(key)
		if err != nil {
			return err
		}
		if inline, ok, err := inlineText(val); err != nil {
			return err
		} else if ok {
			out.WriteString(pad + k + ": " + inline + "\n")
			continue
		}
		out.WriteString(pad + k + ":\n")
		if err := writeBlock(out, val, indent+1); err != nil {
			return err
		}
	}
	return nil
}

func writeBlock(out *strings.Builder, n *yaml.Node, indent int) error {
	switch n.Kind {
	case yaml.MappingNode:
		return writeBlockMapping(out, n, indent)
	case yaml.SequenceNode:
		return writeBlockSequence(out, n, indent)
	default:
		return fmt.Errorf("a scalar cannot be a block")
	}
}

func writeBlockSequence(out *strings.Builder, n *yaml.Node, indent int) error {
	pad := strings.Repeat("  ", indent)
	for _, item := range n.Content {
		if inline, ok, err := inlineText(item); err != nil {
			return err
		} else if ok {
			out.WriteString(pad + "- " + inline + "\n")
			continue
		}
		switch item.Kind {
		case yaml.MappingNode:
			// "- key: value" with the following keys aligned under the first.
			var sub strings.Builder
			if err := writeBlockMapping(&sub, item, indent+1); err != nil {
				return err
			}
			text := sub.String()
			out.WriteString(pad + "- " + strings.TrimPrefix(text, strings.Repeat("  ", indent+1)))
		case yaml.SequenceNode:
			out.WriteString(pad + "-\n")
			if err := writeBlockSequence(out, item, indent+1); err != nil {
				return err
			}
		default:
			return fmt.Errorf("a scalar item must be inline")
		}
	}
	return nil
}

// inlineText returns the one-line form of a node when it has one: any scalar,
// an empty map or list, a map or list whose members are all scalars.
func inlineText(n *yaml.Node) (string, bool, error) {
	switch n.Kind {
	case yaml.ScalarNode:
		s, err := scalarText(n)
		return s, true, err
	case yaml.MappingNode:
		if len(n.Content) == 0 {
			return "{}", true, nil
		}
		parts := make([]string, 0, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i+1].Kind != yaml.ScalarNode {
				return "", false, nil
			}
			k, err := keyText(n.Content[i])
			if err != nil {
				return "", false, err
			}
			v, err := scalarText(n.Content[i+1])
			if err != nil {
				return "", false, err
			}
			parts = append(parts, k+": "+v)
		}
		return short("{ " + strings.Join(parts, ", ") + " }")
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return "[]", true, nil
		}
		parts := make([]string, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return "", false, nil
			}
			v, err := scalarText(c)
			if err != nil {
				return "", false, err
			}
			parts = append(parts, v)
		}
		return short("[" + strings.Join(parts, ", ") + "]")
	default:
		return "", false, fmt.Errorf("unexpected node kind %d", n.Kind)
	}
}

// short accepts an inline map or list only if it stays within maxInlineWidth.
func short(text string) (string, bool, error) {
	if len(text) > maxInlineWidth {
		return "", false, nil
	}
	return text, true, nil
}

// keyText writes a mapping key: bare when it is a plain word, double-quoted
// when YAML would read it as something else (a number, a boolean, a name with a
// special character).
func keyText(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", fmt.Errorf("a mapping key must be a string")
	}
	if plainKey(n.Value) {
		return n.Value, nil
	}
	return scalarText(n)
}

// scalarText writes a scalar as ADR-0012 says: strings double-quoted (the
// escapes of JSON are those of a YAML double-quoted string), numbers, booleans
// and null as they are.
func scalarText(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("expected a scalar")
	}
	switch n.Tag {
	case "!!str":
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(n.Value); err != nil {
			return "", err
		}
		return strings.TrimSuffix(b.String(), "\n"), nil
	case "!!int", "!!float", "!!bool", "!!null":
		return n.Value, nil
	default:
		return "", fmt.Errorf("scalar %q has the unexpected tag %s", n.Value, n.Tag)
	}
}

// plainKey reports whether a key can be written without quotes and be read
// back as the same text. Every field name of the schema is a word; keys that
// come from user data (DHCP pools are keyed by Interface name, labels by their
// label) are quoted when they are not.
func plainKey(k string) bool {
	if k == "" {
		return false
	}
	for i, r := range k {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case (r >= '0' && r <= '9' || r == '-' || r == '.' || r == '/') && i > 0:
		default:
			return false
		}
	}
	switch strings.ToLower(k) {
	case "true", "false", "yes", "no", "on", "off", "null", "y", "n":
		return false // YAML 1.1 would read these as booleans or null
	}
	return true
}
