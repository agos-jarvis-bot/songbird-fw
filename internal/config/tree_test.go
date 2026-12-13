package config_test

import (
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/config"
)

const hdr = "apiVersion: config.songbird-fw.com/v1alpha1\n"

func build(t *testing.T, files map[string]string) *config.Tree {
	t.Helper()
	docs, issues := load(t, files)
	if len(issues) != 0 {
		t.Fatalf("loading: %v", issues)
	}
	tree, buildIssues := config.BuildTree(docs)
	if len(buildIssues) != 0 {
		t.Fatalf("building: %v", buildIssues)
	}
	return tree
}

func TestBuildTreeTypesAndOrder(t *testing.T) {
	tree := build(t, map[string]string{
		"b.yaml": hdr + "kind: Zone\nmetadata: {name: z}\nspec: {interfaces: [lan]}\n",
		"a.yaml": hdr + "kind: Interface\nmetadata: {name: lan}\nspec: {type: physical, device: eth0}\n",
		"s.yaml": hdr + "kind: System\nmetadata: {name: system}\nspec: {hostname: fw01}\n",
	})
	if len(tree.Interfaces) != 1 || len(tree.Zones) != 1 || len(tree.Systems) != 1 {
		t.Fatalf("interfaces %d, zones %d, systems %d", len(tree.Interfaces), len(tree.Zones), len(tree.Systems))
	}
	if tree.System() != tree.Systems[0] || tree.System().Spec.Hostname != "fw01" {
		t.Errorf("System() = %+v", tree.System())
	}
	var order []string
	for _, o := range tree.Objects() {
		order = append(order, o.GetKind()+"/"+string(o.GetMetadata().Name))
	}
	// File order (a.yaml before b.yaml), then the shipped objects.
	want := []string{"Interface/lan", "Zone/z", "System/system", "Address/any", "Address/any6", "Service/any"}
	if len(order) != len(want) {
		t.Fatalf("objects %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("objects %v, want %v", order, want)
		}
	}
}

// Verifies: R-010.1, R-012.1
func TestShippedObjects(t *testing.T) {
	tree := build(t, map[string]string{})
	if len(tree.Addresses) != 2 || len(tree.Services) != 1 || tree.System() != nil {
		t.Fatalf("addresses %d, services %d, system %v", len(tree.Addresses), len(tree.Services), tree.System())
	}
	for _, o := range tree.Objects() {
		if !tree.Shipped(o) {
			t.Errorf("%s/%s should be shipped", o.GetKind(), o.GetMetadata().Name)
		}
		if got := tree.Origin(o, "/spec"); got.File != config.ShippedFile || got.Line != 0 {
			t.Errorf("origin of a shipped object = %+v", got)
		}
	}
	anyAddr := tree.Addresses[0]
	if anyAddr.Spec.Subnet == nil || *anyAddr.Spec.Subnet != "0.0.0.0/0" || anyAddr.Spec.Predefined == nil || !*anyAddr.Spec.Predefined {
		t.Errorf("shipped any = %+v", anyAddr.Spec)
	}
}

func TestShippedObjectIsNotAddedWhenTheNameIsTaken(t *testing.T) {
	// A group named any holds the name in the address namespace: nothing is added for it.
	tree := build(t, map[string]string{
		"g.yaml": hdr + "kind: AddressGroup\nmetadata: {name: any}\nspec: {members: [a]}\n",
	})
	for _, a := range tree.Addresses {
		if a.Metadata.Name == "any" {
			t.Errorf("Address any was added although AddressGroup any exists")
		}
	}
	if len(tree.Addresses) != 1 || tree.Addresses[0].Metadata.Name != "any6" {
		t.Errorf("addresses = %d, want only any6", len(tree.Addresses))
	}
}

func TestTreeOriginOfFileObject(t *testing.T) {
	tree := build(t, map[string]string{
		"z.yaml": hdr + "kind: Zone\nmetadata: {name: z}\nspec:\n  interfaces:\n    - lan\n",
	})
	z := tree.Zones[0]
	if tree.Shipped(z) {
		t.Error("a Zone read from a file is not shipped")
	}
	if got := tree.Origin(z, "/spec/interfaces/0"); got.File != "z.yaml" || got.Line != 6 {
		t.Errorf("origin = %+v, want z.yaml:6", got)
	}
}

func TestBuildTreeReportsADocumentThatCannotBeDecoded(t *testing.T) {
	// Not a state the schema layer lets through: a field of the wrong type.
	docs, _ := load(t, map[string]string{"bad.yaml": hdr + "kind: Zone\nmetadata: {name: z}\nspec: {interfaces: lan}\n"})
	tree, issues := config.BuildTree(docs)
	if len(issues) != 1 || issues[0].Rule != "decode" || issues[0].Origin.File != "bad.yaml" {
		t.Fatalf("issues = %v", issues)
	}
	if len(tree.Zones) != 0 {
		t.Errorf("the undecodable Zone is in the tree")
	}
}
