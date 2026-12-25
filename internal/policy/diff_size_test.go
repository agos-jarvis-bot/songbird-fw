package policy_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/config/configtest"
	"github.com/songbird-fw/songbird-fw/internal/policy"
)

// largest builds n rules that all have their own source, destination and port: the
// worst case for the number of classes.
func largest(t testing.TB, n int, changed string) *compile.Model {
	o := configtest.Object
	objects := []string{
		o("Interface", "lan", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.0.1/16"]}}`),
		o("Interface", "wan", `{type: physical, device: eth2, ipv4: {mode: dhcp}}`),
	}
	var rules []string
	for i := range n {
		objects = append(objects,
			o("Address", fmt.Sprintf("s%d", i), fmt.Sprintf(`{subnet: 10.0.%d.%d/32}`, 1+i/250, 1+i%250)),
			o("Address", fmt.Sprintf("d%d", i), fmt.Sprintf(`{subnet: 198.51.%d.%d/32}`, i/250, 1+i%250)),
			o("Service", fmt.Sprintf("p%d", i), fmt.Sprintf(`{protocols: [{protocol: tcp, port: %d}]}`, 1000+i)))
		action := "accept"
		if i == n/2 {
			action = changed
		}
		// Every tenth rule is wide, so that rules overlap.
		source := fmt.Sprintf("s%d", i)
		if i%10 == 0 {
			source = "any"
		}
		rules = append(rules, fmt.Sprintf(`{name: r%d, source: [%s], destination: [d%d], service: [p%d], action: %s}`, i, source, i, i, action))
	}
	objects = append(objects, o("RuleSet", "rs", `{from: lan, to: wan, rules: [`+strings.Join(rules, ", ")+`]}`))
	m, err := compile.NewModel(configtest.Tree(t, objects...))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestDiffManyRules has far more than 64 rules, and one of them changes.
// Verifies-part: R-062
func TestDiffManyRules(t *testing.T) {
	diffs := policy.Diff(largest(t, 200, "accept"), largest(t, 200, "drop"))
	if len(diffs) != 1 {
		t.Fatalf("%d differences, want 1", len(diffs))
	}
	d, port := diffs[0], compile.ServiceNumber(6, 1100)
	dst := compile.AddressNumber(netip.MustParseAddr("198.51.0.101"))
	if d.Kind != policy.Closes || !slices.Equal(d.Dst, compile.Set{{Lo: dst, Hi: dst}}) || !slices.Equal(d.Service, compile.Set{{Lo: port, Hi: port}}) {
		t.Errorf("got %+v, want 198.51.0.101 tcp/1100 closed", d)
	}
}

func BenchmarkDiffLargest(b *testing.B) {
	old, next := largest(b, 1024, "accept"), largest(b, 1024, "drop")
	b.ReportAllocs()
	for b.Loop() {
		if n := len(policy.Diff(old, next)); n != 1 {
			b.Fatalf("%d differences, want 1", n)
		}
	}
}
