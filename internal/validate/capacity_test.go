package validate_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

const capacityRule = "capacity"

func acceptRule(i int) string {
	return fmt.Sprintf(`{name: r%d, source: [any], destination: [any], service: [any], action: accept}`, i)
}

func rulesSpec(n int) string {
	rules := make([]string, n)
	for i := range rules {
		rules[i] = acceptRule(i)
	}
	return strings.Join(rules, ", ")
}

func ruleSetYAML(name, from, to string, n int) string {
	return obj("RuleSet", name, fmt.Sprintf(`{from: %s, to: %s, rules: [%s]}`, from, to, rulesSpec(n)))
}

// loadCapacity returns the findings of the rule capacity only: some configurations here
// break other rules too.
func loadCapacity(t *testing.T, files map[string]string) []diag.Issue {
	t.Helper()
	docs, loadIssues, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	if len(loadIssues) != 0 {
		t.Fatalf("loading: %v", loadIssues)
	}
	return slices.DeleteFunc(runDocuments(t, docs), func(is diag.Issue) bool { return is.Rule != capacityRule })
}

func wantCapacity(t *testing.T, issues []diag.Issue, n int) []diag.Issue {
	t.Helper()
	var want []string
	for range n {
		want = append(want, capacityRule)
	}
	if got := rulesOf(issues); !slices.Equal(got, want) {
		t.Fatalf("rules %v, want %v\n%v", got, want, issues)
	}
	return issues
}

func TestCapacityRulesPerPair(t *testing.T) {
	smallNetwork := base()
	zoneAllow := func(name string, members []string, traffic string) string {
		return obj("Zone", name, fmt.Sprintf(`{interfaces: [%s], intraZoneTraffic: %s}`, strings.Join(members, ", "), traffic))
	}
	tests := []struct {
		name   string
		files  map[string]string
		want   int
		object string
		path   string
		parts  []string
	}{
		{
			name:  "1024 rules in a list is accepted",
			files: with(smallNetwork, map[string]string{"rs.yaml": ruleSetYAML("rs", "lan", "wan", 1024)}),
		},
		{
			name:   "1025 rules in a list is rejected",
			files:  with(smallNetwork, map[string]string{"rs.yaml": ruleSetYAML("rs", "lan", "wan", 1025)}),
			want:   1,
			object: "rs",
			path:   "/spec/rules",
			parts:  []string{"lan -> wan", "1025", "1024", "RuleSet 'rs' (1025)"},
		},
		{
			name: "1024 rules with intra-zone accept count the built-in rule",
			files: with(smallNetwork, map[string]string{
				"z.yaml":  zoneAllow("z", []string{"lan", "wan"}, "allow"),
				"rs.yaml": ruleSetYAML("rs", "lan", "wan", 1024),
			}),
			want:   1,
			object: "rs",
			path:   "/spec/rules",
			parts:  []string{"1025", "1024", "RuleSet 'rs' (1024)", "built-in intra-zone rule (1)"},
		},
		{
			name: "1023 rules with intra-zone accept is accepted",
			files: with(smallNetwork, map[string]string{
				"z.yaml":  zoneAllow("z", []string{"lan", "wan"}, "allow"),
				"rs.yaml": ruleSetYAML("rs", "lan", "wan", 1023),
			}),
		},
		{
			name: "1024 rules inside a Zone that denies are accepted",
			files: with(smallNetwork, map[string]string{
				"z.yaml":  zoneAllow("z", []string{"lan", "wan"}, "deny"),
				"rs.yaml": ruleSetYAML("rs", "lan", "wan", 1024),
			}),
		},
		{
			name: "1024 rules between two Zones that allow inside are accepted",
			files: with(smallNetwork, map[string]string{
				"z1.yaml": zoneAllow("z1", []string{"lan"}, "allow"),
				"z2.yaml": zoneAllow("z2", []string{"wan"}, "allow"),
				"rs.yaml": ruleSetYAML("rs", "z1", "z2", 1024),
			}),
		},
		{
			name: "Interface RuleSet and Zone RuleSet reach the limit together",
			files: with(smallNetwork, map[string]string{
				"z.yaml": zoneAllow("inside", []string{"lan"}, "deny"),
				"a.yaml": ruleSetYAML("a", "lan", "wan", 512),
				"b.yaml": ruleSetYAML("b", "inside", "wan", 512),
			}),
		},
		{
			name: "Interface RuleSet and Zone RuleSet one over the limit",
			files: with(smallNetwork, map[string]string{
				"z.yaml": zoneAllow("inside", []string{"lan"}, "deny"),
				"a.yaml": ruleSetYAML("a", "lan", "wan", 513),
				"b.yaml": ruleSetYAML("b", "inside", "wan", 512),
			}),
			want:   1,
			object: "a",
			path:   "/spec/rules",
			parts:  []string{"1025", "RuleSet 'a' (513)", "RuleSet 'b' (512)"},
		},
		{
			name: "two equal RuleSets report the first in the list",
			files: with(smallNetwork, map[string]string{
				"z.yaml": zoneAllow("inside", []string{"lan"}, "deny"),
				"a.yaml": ruleSetYAML("a", "lan", "wan", 600),
				"b.yaml": ruleSetYAML("b", "inside", "wan", 600),
			}),
			want:   1,
			object: "a",
			path:   "/spec/rules",
			parts:  []string{"1200", "RuleSet 'a' (600)", "RuleSet 'b' (600)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := wantCapacity(t, loadCapacity(t, tt.files), tt.want)
			if tt.want == 0 {
				return
			}
			got := issues[0]
			if got.Kind != "RuleSet" || got.Name != tt.object || got.Path != tt.path {
				t.Errorf("finding on %s/%s at %s, want RuleSet/%s at %s", got.Kind, got.Name, got.Path, tt.object, tt.path)
			}
			for _, part := range tt.parts {
				if !strings.Contains(got.Message, part) {
					t.Errorf("message %q does not contain %q", got.Message, part)
				}
			}
		})
	}
}

func TestCapacitySharedLists(t *testing.T) {
	files := base()
	members := make([]string, 16)
	for i := range members {
		name := fmt.Sprintf("i%02d", i+1)
		members[i] = name
		files[name+".yaml"] = obj("Interface", name, fmt.Sprintf(`{type: physical, device: eth%d}`, i+10))
	}
	files["wan2.yaml"] = obj("Interface", "wan2", `{type: physical, device: eth2}`)
	files["zone.yaml"] = obj("Zone", "z", `{interfaces: [`+strings.Join(members, ", ")+`]}`)
	// Each RuleSet covers sixteen pairs, but all those pairs share one effective
	// list. So there are two different lists, and two findings, not thirty-two.
	files["a.yaml"] = ruleSetYAML("a", "z", "wan", 1025)
	files["b.yaml"] = ruleSetYAML("b", "z", "wan2", 1025)

	issues := wantCapacity(t, loadCapacity(t, files), 2)
	seen := map[string]bool{}
	for _, is := range issues {
		if is.Kind != "RuleSet" || is.Path != "/spec/rules" {
			t.Errorf("finding %v", is)
		}
		seen[is.Name] = true
		if got := strings.Count(is.Message, " -> "); got != 1 {
			t.Errorf("message names %d pairs, want one: %q", got, is.Message)
		}
	}
	if !seen["a"] || !seen["b"] {
		t.Errorf("findings on RuleSets %v, want a and b", seen)
	}
}

func TestCapacityDisabledObjects(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
	}{
		{
			name: "disabled rules do not count",
			files: with(base(), map[string]string{
				"rs.yaml": obj("RuleSet", "rs", fmt.Sprintf(`{from: lan, to: wan, rules: [%s, {name: off, enabled: false, source: [any], destination: [any], service: [any], action: accept}]}`, rulesSpec(1024))),
			}),
		},
		{
			name: "a disabled Interface is not a pair",
			files: with(base(), map[string]string{
				"lan.yaml": obj("Interface", "lan", `{type: physical, device: eth1, enabled: false, ipv4: {mode: static, addresses: ["192.168.1.1/24"]}}`),
				"rs.yaml":  ruleSetYAML("rs", "wan", "lan", 1025),
			}),
		},
		{
			name: "a VLAN whose parent is disabled is down",
			files: with(base(), map[string]string{
				"wan.yaml":  obj("Interface", "wan", `{type: physical, device: eth0, enabled: false, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
				"vlan.yaml": obj("Interface", "vlan10", `{type: vlan, parent: wan, vlanId: 10}`),
				"rs.yaml":   ruleSetYAML("rs", "vlan10", "lan", 1025),
			}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantCapacity(t, loadCapacity(t, tt.files), 0)
		})
	}
}

// listNetwork makes nInterfaces Interfaces and one RuleSet of one rule for
// every selected ordered pair, so every RuleSet gives one different list.
func listNetwork(nInterfaces, lists int, extraZoneOnLast bool) map[string]string {
	files := map[string]string{}
	names := make([]string, nInterfaces)
	for i := range names {
		names[i] = fmt.Sprintf("i%02d", i)
		files[names[i]+".yaml"] = obj("Interface", names[i], fmt.Sprintf(`{type: physical, device: eth%d}`, i))
	}
	idx := 0
	for a := range nInterfaces {
		for b := range nInterfaces {
			if a == b {
				continue
			}
			if idx >= lists {
				break
			}
			name := fmt.Sprintf("rs%03d", idx)
			files[name+".yaml"] = obj("RuleSet", name, fmt.Sprintf(`{from: %s, to: %s, rules: [%s]}`, names[a], names[b], acceptRule(idx)))
			if extraZoneOnLast && idx == lists-1 {
				files["zone.yaml"] = obj("Zone", "z", `{interfaces: [`+names[a]+`]}`)
				files["rs-zone.yaml"] = obj("RuleSet", "rszone", fmt.Sprintf(`{from: z, to: %s, rules: [%s]}`, names[b], acceptRule(idx+1000)))
			}
			idx++
		}
	}
	return files
}

func TestCapacityNumberOfLists(t *testing.T) {
	t.Run("256 lists is accepted", func(t *testing.T) {
		wantCapacity(t, loadCapacity(t, listNetwork(17, 256, false)), 0)
	})
	t.Run("257 lists is rejected on the last RuleSet of the list", func(t *testing.T) {
		issues := wantCapacity(t, loadCapacity(t, listNetwork(17, 257, true)), 1)
		got := issues[0]
		if got.Kind != "RuleSet" || got.Name != "rszone" || got.Path != "/spec" {
			t.Errorf("finding on %s/%s %s, want RuleSet/rszone /spec", got.Kind, got.Name, got.Path)
		}
		if !strings.Contains(got.Message, "256") {
			t.Errorf("message %q does not name the limit 256", got.Message)
		}
	})
	t.Run("257 lists with the last list only built-in reports on the Zone", func(t *testing.T) {
		files := listNetwork(17, 256, false)
		files["z0.yaml"] = obj("Interface", "z0", `{type: physical, device: eth20}`)
		files["z1.yaml"] = obj("Interface", "z1", `{type: physical, device: eth21}`)
		files["zone.yaml"] = obj("Zone", "z", `{interfaces: [z0, z1], intraZoneTraffic: allow}`)
		issues := wantCapacity(t, loadCapacity(t, files), 1)
		got := issues[0]
		if got.Kind != "Zone" || got.Name != "z" || got.Path != "/spec" {
			t.Errorf("finding on %s/%s %s, want Zone/z /spec", got.Kind, got.Name, got.Path)
		}
	})
}

func totalPoliciesNetwork(extra bool) map[string]string {
	files := base()
	names := make([]string, 64)
	for i := range names {
		names[i] = fmt.Sprintf("a%02d", i+1)
		files[names[i]+".yaml"] = obj("Interface", names[i], fmt.Sprintf(`{type: physical, device: eth%d}`, i+10))
	}
	files["b.yaml"] = obj("Interface", "b", `{type: physical, device: eth99}`)
	files["zone.yaml"] = obj("Zone", "za", `{interfaces: [`+strings.Join(names, ", ")+`]}`)
	files["big.yaml"] = ruleSetYAML("big", "za", "b", 1023)
	for i, name := range names {
		rs := fmt.Sprintf("x%02d", i+1)
		files[rs+".yaml"] = obj("RuleSet", rs, fmt.Sprintf(`{from: %s, to: b, rules: [%s]}`, name, acceptRule(i)))
	}
	if extra {
		// The first RuleSet of all, to show that the largest one is reported.
		files["a-extra.yaml"] = obj("RuleSet", "extra", fmt.Sprintf(`{from: b, to: %s, rules: [%s]}`, names[0], acceptRule(999)))
	}
	return files
}

func TestCapacityTotalEffectivePolicies(t *testing.T) {
	t.Run("65536 effective rules is accepted", func(t *testing.T) {
		wantCapacity(t, loadCapacity(t, totalPoliciesNetwork(false)), 0)
	})
	t.Run("65537 effective rules is rejected on the largest contributor", func(t *testing.T) {
		issues := wantCapacity(t, loadCapacity(t, totalPoliciesNetwork(true)), 1)
		got := issues[0]
		if got.Kind != "RuleSet" || got.Name != "big" || got.Path != "/spec/rules" {
			t.Errorf("finding on %s/%s %s, want RuleSet/big /spec/rules", got.Kind, got.Name, got.Path)
		}
		for _, part := range []string{"65537", "65536"} {
			if !strings.Contains(got.Message, part) {
				t.Errorf("message %q does not contain %q", got.Message, part)
			}
		}
	})
}

func dnatFiles(ruleSets string, extra map[string]string) map[string]string {
	return with(base(), with(map[string]string{"rs.yaml": ruleSets}, extra))
}

func portService(name string, width int) string {
	return obj("Service", name, fmt.Sprintf(`{protocols: [{protocol: tcp, port: "%d-%d"}]}`, 10000, 10000+width-1))
}

func TestCapacityDNATLimit(t *testing.T) {
	t.Run("16384 entries is accepted", func(t *testing.T) {
		files := dnatFiles(obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [net], translateServiceFrom: orig}}]}`),
			map[string]string{
				"net.yaml":  obj("Address", "net", `{subnet: "10.0.0.0/24"}`),
				"orig.yaml": portService("orig", 64),
				"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "20000-20063"}]}`),
			})
		wantCapacity(t, loadCapacity(t, files), 0)
	})
	t.Run("16385 entries is rejected on its rule", func(t *testing.T) {
		files := dnatFiles(obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [pub], translateServiceFrom: orig}}]}`),
			map[string]string{
				"orig.yaml": portService("orig", 16385),
				"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "30000-46384"}]}`),
			})
		issues := wantCapacity(t, loadCapacity(t, files), 1)
		got := issues[0]
		if got.Kind != "RuleSet" || got.Name != "rs" || got.Path != "/spec/rules/0/nat" {
			t.Errorf("finding on %s/%s %s, want RuleSet/rs /spec/rules/0/nat", got.Kind, got.Name, got.Path)
		}
		for _, part := range []string{"16385", "16384"} {
			if !strings.Contains(got.Message, part) {
				t.Errorf("message %q does not contain %q", got.Message, part)
			}
		}
	})
	t.Run("the rule that passes the limit is reported", func(t *testing.T) {
		rules := `{from: wan, to: lan, rules: [
			{name: first, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [net], translateServiceFrom: orig}},
			{name: second, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat, translateDestinationFrom: [pub]}}]}`
		files := dnatFiles(obj("RuleSet", "rs", rules),
			map[string]string{
				"net.yaml":  obj("Address", "net", `{subnet: "10.0.0.0/24"}`),
				"orig.yaml": portService("orig", 64),
				"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "20000-20063"}]}`),
			})
		issues := wantCapacity(t, loadCapacity(t, files), 1)
		got := issues[0]
		if got.Path != "/spec/rules/1/nat" {
			t.Errorf("finding at %s, want /spec/rules/1/nat", got.Path)
		}
		if !strings.Contains(got.Message, "second") {
			t.Errorf("message %q does not name the rule", got.Message)
		}
	})
}

func TestCapacityDNATAddressCount(t *testing.T) {
	staticTwo := `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24", "203.0.113.3/24"]}}`
	dhcp := `{type: physical, device: eth0, ipv4: {mode: dhcp}}`
	dnatRule := func(service string) string {
		return obj("RuleSet", "rs", fmt.Sprintf(`{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [%s], action: accept, nat: {type: dnat}}]}`, service))
	}
	ruleFromZone := func(service string) string {
		return obj("RuleSet", "rs", fmt.Sprintf(`{from: out, to: lan, rules: [{name: r, source: [any], destination: [host], service: [%s], action: accept, nat: {type: dnat}}]}`, service))
	}
	zoneOfThree := func(ports int) map[string]string {
		return map[string]string{
			"wanb.yaml": obj("Interface", "wanb", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["198.51.100.2/24"]}}`),
			"wanc.yaml": obj("Interface", "wanc", `{type: physical, device: eth3, enabled: false, ipv4: {mode: static, addresses: ["192.0.2.3/24"]}}`),
			"zone.yaml": obj("Zone", "out", `{interfaces: [wan, wanb, wanc]}`),
			"svc.yaml":  portService("svc", ports),
			"rs.yaml":   ruleFromZone("svc"),
		}
	}
	tests := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{
			name: "two static addresses times 8192 ports is the limit",
			files: with(base(), map[string]string{
				"wan.yaml":  obj("Interface", "wan", staticTwo),
				"svc.yaml":  portService("svc", 8192),
				"rs.yaml":   dnatRule("svc"),
				"orig.yaml": obj("Service", "orig", `{protocols: [{protocol: tcp, port: 443}]}`),
			}),
		},
		{
			name: "two static addresses one port more is rejected",
			files: with(base(), map[string]string{
				"wan.yaml":  obj("Interface", "wan", staticTwo),
				"svc2.yaml": obj("Service", "svc2", `{protocols: [{protocol: tcp, port: "10000-18192"}]}`),
				"rs.yaml":   dnatRule("svc2"),
			}),
			want: 1,
		},
		{
			name: "DHCP Interface counts as one address at the limit",
			files: with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", dhcp),
				"svc.yaml": portService("svc", 16384),
				"rs.yaml":  dnatRule("svc"),
			}),
		},
		{
			name: "DHCP Interface one port more is rejected",
			files: with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", dhcp),
				"svc.yaml": portService("svc", 16385),
				"rs.yaml":  dnatRule("svc"),
			}),
			want: 1,
		},
		{
			// The addresses of both members are published on both of them (dataplane.md §7.4).
			name:  "2 Zone members x 2 addresses x 4096 ports is the limit, a disabled member does not count",
			files: with(base(), zoneOfThree(4096)),
		},
		{
			name:  "2 Zone members x 2 addresses x 4097 ports is rejected",
			files: with(base(), zoneOfThree(4097)),
			want:  1,
		},
		{
			name: "a rule that publishes an IPv6 server has no entries",
			files: with(base(), map[string]string{
				"host.yaml": obj("Address", "host", `{subnet: "2001:db8::10/128"}`),
				"svc.yaml":  portService("svc", 20000),
				"rs.yaml":   dnatRule("svc"),
			}),
		},
		{
			name: "same address twice counts once",
			files: with(base(), map[string]string{
				"pub2.yaml": obj("Address", "pub2", `{subnet: "203.0.113.10/32"}`),
				"svc.yaml":  portService("svc", 16384),
				"rs.yaml":   obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [svc], action: accept, nat: {type: dnat, translateDestinationFrom: [pub, pub2]}}]}`),
			}),
		},
		{
			name: "any counts as one address",
			files: with(base(), map[string]string{
				"svc.yaml": portService("svc", 16384),
				"rs.yaml":  obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [svc], action: accept, nat: {type: dnat, translateDestinationFrom: [any]}}]}`),
			}),
		},
		{
			name: "a half address space times all ports does not overflow",
			files: with(base(), map[string]string{
				"half.yaml": obj("Address", "half", `{subnet: "0.0.0.0/1"}`),
				"orig.yaml": obj("Service", "orig", `{protocols: [{protocol: tcp, port: "1-65535"}]}`),
				"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "1-65535"}]}`),
				"rs.yaml":   obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [half], translateServiceFrom: orig}}]}`),
			}),
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantCapacity(t, loadCapacity(t, tt.files), tt.want)
		})
	}
}

func TestCapacityDNATIgnored(t *testing.T) {
	bigServices := map[string]string{
		"net.yaml":  obj("Address", "net", `{subnet: "10.0.0.0/24"}`),
		"orig.yaml": obj("Service", "orig", `{protocols: [{protocol: tcp, port: "1-65535"}]}`),
		"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "1-65535"}]}`),
	}
	tests := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{
			name: "a disabled dnat rule does not count",
			files: with(base(), with(map[string]string{
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: off, enabled: false, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [net], translateServiceFrom: orig}}]}`),
			}, bigServices)),
		},
		{
			name: "an snat rule does not count",
			files: with(base(), with(map[string]string{
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: s, source: [any], destination: [host], service: [dest], action: accept, nat: {type: snat}}]}`),
			}, bigServices)),
		},
		{
			name: "a RuleSet from a disabled Interface does not count",
			files: with(base(), with(map[string]string{
				"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, enabled: false, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
				"rs.yaml":  obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [net], translateServiceFrom: orig}}]}`),
			}, bigServices)),
		},
		{
			name: "both counts its dnat entries",
			files: with(base(), map[string]string{
				"net.yaml":  obj("Address", "net", `{subnet: "10.0.0.0/24"}`),
				"orig.yaml": obj("Service", "orig", `{protocols: [{protocol: tcp, port: "10000-10064"}]}`),
				"dest.yaml": obj("Service", "dest", `{protocols: [{protocol: tcp, port: "20000-20064"}]}`),
				"rs.yaml":   obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: rb, source: [any], destination: [host], service: [dest], action: accept, nat: {type: both, translateDestinationFrom: [net], translateServiceFrom: orig}}]}`),
			}),
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantCapacity(t, loadCapacity(t, tt.files), tt.want)
		})
	}
}

// A protocol without ports takes one entry, like a whole protocol: next to 16382 ports two
// of them fit and three do not.
func TestCapacityDNATWithoutPorts(t *testing.T) {
	files := with(base(), map[string]string{
		"svc.yaml":  portService("svc", 16382),
		"icmp.yaml": obj("Service", "icmp", `{protocols: [{protocol: icmp}]}`),
		"tcp.yaml":  obj("Service", "all-udp", `{protocols: [{protocol: ip, protocolNumber: 17}]}`),
		"gre.yaml":  obj("Service", "gre", `{protocols: [{protocol: ip, protocolNumber: 47}]}`),
	})
	for services, want := range map[string]int{"svc, icmp, all-udp": 0, "svc, icmp, all-udp, gre": 1, "svc, any": 0} {
		files["rs.yaml"] = obj("RuleSet", "rs", dnatRule("host", services, "type: dnat"))
		wantCapacity(t, loadCapacity(t, files), want)
	}
	files["net.yaml"] = obj("Address", "net", `{subnet: "10.0.0.0/24"}`)
	files["rs.yaml"] = obj("RuleSet", "rs", dnatRule("host", "any", "type: dnat, translateDestinationFrom: [net]"))
	wantCapacity(t, loadCapacity(t, files), 0) // 256 addresses, not 256 addresses x 256 protocols
}
