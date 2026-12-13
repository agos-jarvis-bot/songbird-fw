package config

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Tree is one complete Configuration: every object of a revision, typed.
// Objects are in file order. The shipped objects that the files lack are
// appended (see predefined.go).
//
// A Tree can hold things that are not valid together (two Systems, two objects
// with the same name): finding those is the job of the semantic layer, which
// needs to see them.
type Tree struct {
	Systems       []*v1alpha1.System
	Interfaces    []*v1alpha1.Interface
	Zones         []*v1alpha1.Zone
	Addresses     []*v1alpha1.Address
	AddressGroups []*v1alpha1.AddressGroup
	Services      []*v1alpha1.Service
	ServiceGroups []*v1alpha1.ServiceGroup
	Colors        []*v1alpha1.Color
	RuleSets      []*v1alpha1.RuleSet

	objects []v1alpha1.Object
	docs    map[v1alpha1.Object]*Document
}

// BuildTree decodes documents into typed objects. It expects documents that
// passed the schema layer; a document that still fails to decode is reported
// as an issue with the rule "decode", which would be a bug in the schema or in
// the types.
func BuildTree(docs []*Document) (*Tree, []diag.Issue) {
	t := &Tree{docs: map[v1alpha1.Object]*Document{}}
	var issues []diag.Issue
	for _, d := range docs {
		raw, err := json.Marshal(d.Value)
		if err == nil {
			var obj v1alpha1.Object
			if obj, err = v1alpha1.Decode(raw); err == nil {
				t.add(obj)
				t.docs[obj] = d
				continue
			}
		}
		issues = append(issues, diag.Issue{
			Severity: diag.Error, Rule: "decode", Kind: d.Kind, Name: d.Name,
			Origin: d.Origin(""), Message: fmt.Sprintf("a document that passed the schema cannot be decoded: %v", err),
		})
	}
	t.addShipped()
	return t, issues
}

func (t *Tree) add(obj v1alpha1.Object) {
	t.objects = append(t.objects, obj)
	switch o := obj.(type) {
	case *v1alpha1.System:
		t.Systems = append(t.Systems, o)
	case *v1alpha1.Interface:
		t.Interfaces = append(t.Interfaces, o)
	case *v1alpha1.Zone:
		t.Zones = append(t.Zones, o)
	case *v1alpha1.Address:
		t.Addresses = append(t.Addresses, o)
	case *v1alpha1.AddressGroup:
		t.AddressGroups = append(t.AddressGroups, o)
	case *v1alpha1.Service:
		t.Services = append(t.Services, o)
	case *v1alpha1.ServiceGroup:
		t.ServiceGroups = append(t.ServiceGroups, o)
	case *v1alpha1.Color:
		t.Colors = append(t.Colors, o)
	case *v1alpha1.RuleSet:
		t.RuleSets = append(t.RuleSets, o)
	}
}

// addShipped adds Address any and any6 and Service any when no object of the
// same namespace has that name (Address and AddressGroup share a namespace,
// Service and ServiceGroup another).
func (t *Tree) addShipped() {
	has := func(kinds []string, name string) bool {
		return slices.ContainsFunc(t.objects, func(o v1alpha1.Object) bool {
			return slices.Contains(kinds, o.GetKind()) && string(o.GetMetadata().Name) == name
		})
	}
	addressKinds := []string{v1alpha1.KindAddress, v1alpha1.KindAddressGroup}
	serviceKinds := []string{v1alpha1.KindService, v1alpha1.KindServiceGroup}
	if !has(addressKinds, AnyAddress) {
		t.add(shippedAddress(AnyAddress, "0.0.0.0/0"))
	}
	if !has(addressKinds, Any6Address) {
		t.add(shippedAddress(Any6Address, "::/0"))
	}
	if !has(serviceKinds, AnyService) {
		t.add(shippedAnyService())
	}
}

// Objects returns every object, in file order, shipped ones last.
func (t *Tree) Objects() []v1alpha1.Object { return t.objects }

// System returns the System object, or nil when there is none. When there are
// several the tree is invalid; this is the first.
func (t *Tree) System() *v1alpha1.System {
	if len(t.Systems) == 0 {
		return nil
	}
	return t.Systems[0]
}

// Origin returns where the value at a JSON pointer inside obj was written. For
// a shipped object, which is in no file, only File is set (ShippedFile).
func (t *Tree) Origin(obj v1alpha1.Object, pointer string) diag.Origin {
	if d, ok := t.docs[obj]; ok {
		return d.Origin(pointer)
	}
	return diag.Origin{File: ShippedFile}
}

// Shipped reports whether obj was added by BuildTree rather than read from a file.
func (t *Tree) Shipped(obj v1alpha1.Object) bool {
	_, fromFile := t.docs[obj]
	return !fromFile
}
