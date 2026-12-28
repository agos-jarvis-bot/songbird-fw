package validate_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// rulesOf returns the sorted rule IDs of issues.
func rulesOf(issues []diag.Issue) []string {
	var out []string
	for _, is := range issues {
		out = append(out, is.Rule)
	}
	sort.Strings(out)
	return out
}

func runDocuments(t *testing.T, docs []*config.Document) []diag.Issue {
	t.Helper()
	_, issues, err := validate.Documents(docs)
	if err != nil {
		t.Fatal(err)
	}
	return issues
}

// TestRulesMatchReadme keeps the list of rules in the code and the table in
// schema/README.md ("Semantic rules") equal.
func TestRulesMatchReadme(t *testing.T) {
	raw, err := os.ReadFile("../../schema/README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "## Semantic rules")
	end := strings.Index(text, "## Usage")
	if start < 0 || end < start {
		t.Fatal("the rules table is not where the test expects it")
	}
	idPattern := regexp.MustCompile("`([a-z0-9]+(?:-[a-z0-9]+)*)`")
	inReadme := map[string]bool{}
	for _, row := range strings.Split(text[start:end], "\n") {
		if !strings.HasPrefix(row, "|") {
			continue
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(row, "|"), "|")
		for _, m := range idPattern.FindAllStringSubmatch(first, -1) {
			inReadme[m[1]] = true
		}
	}
	inCode := map[string]bool{}
	for _, r := range validate.Rules {
		inCode[r] = true
	}
	for r := range inReadme {
		if !inCode[r] {
			t.Errorf("rule %q is in the README table but not in validate.Rules", r)
		}
	}
	for r := range inCode {
		if !inReadme[r] {
			t.Errorf("rule %q is in validate.Rules but not in the README table", r)
		}
	}
}

// --- rules without a case in the corpus, and the behaviours around them

func obj(kind, name, spec string) string {
	return fmt.Sprintf("apiVersion: config.songbird-fw.com/v1alpha1\nkind: %s\nmetadata: {name: %s}\nspec: %s\n", kind, name, spec)
}

// A small valid network: two Interfaces, a Zone-free policy, two hosts and a service.
func base() map[string]string {
	return map[string]string{
		"wan.yaml":   obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
		"lan.yaml":   obj("Interface", "lan", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["192.168.1.1/24"]}}`),
		"pub.yaml":   obj("Address", "pub", `{subnet: "203.0.113.10/32"}`),
		"host.yaml":  obj("Address", "host", `{subnet: "192.168.1.10/32"}`),
		"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}]}`),
		"alt.yaml":   obj("Service", "alt", `{protocols: [{protocol: tcp, port: 8443}]}`),
	}
}

func with(files map[string]string, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range files {
		out[k] = v
	}
	for k, v := range extra {
		if v == "" {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

// dnatRule publishes on wan -> lan. The destination and service are the
// translated ones (ADR-0021); fields is the content of nat.
func dnatRule(destination, service, fields string) string {
	return `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [` + destination + `], service: [` + service + `], action: accept, nat: {` + fields + `}}]}`
}

func systemWithDHCP(pool string, listen string) string {
	return obj("System", "system", `{hostname: fw01, systemServices: {dns: {mode: forwarder, upstreams: ["1.1.1.1"], listenOn: [`+listen+`]}, dhcp: {lan: `+pool+`}}}`)
}

// Verifies: R-012.4, R-012.5, R-014.5, R-017.6, R-020.4
func TestSemanticRules(t *testing.T) {
	const okPool = `{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"]}`
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"the small network is valid", base(), nil},
		{"shipped objects are added when the files lack them",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: all, source: [any], destination: [any6], service: [any], action: accept}]}`)}),
			nil},
		{"vlan parent is a vlan",
			with(base(), map[string]string{
				"v1.yaml": obj("Interface", "v1", `{type: vlan, parent: lan, vlanId: 10}`),
				"v2.yaml": obj("Interface", "v2", `{type: vlan, parent: v1, vlanId: 20}`)}),
			[]string{"vlan-parent"}},
		{"vlan parent is a zone: wrong kind, and not a physical Interface",
			with(base(), map[string]string{
				"z.yaml": obj("Zone", "z", `{interfaces: [lan]}`),
				"v.yaml": obj("Interface", "v", `{type: vlan, parent: z, vlanId: 10}`)}),
			[]string{"vlan-parent", "wrong-kind"}},
		{"same vlan twice on one parent",
			with(base(), map[string]string{
				"a.yaml": obj("Interface", "va", `{type: vlan, parent: lan, vlanId: 10}`),
				"b.yaml": obj("Interface", "vb", `{type: vlan, parent: lan, vlanId: 10}`)}),
			[]string{"duplicate-vlan"}},
		{"same device twice",
			with(base(), map[string]string{"dup.yaml": obj("Interface", "other", `{type: physical, device: eth1}`)}),
			[]string{"duplicate-device"}},
		{"prefix delegation from an interface that is not dhcpv6-pd",
			with(base(), map[string]string{"lan.yaml": obj("Interface", "lan", `{type: physical, device: eth1, ipv6: {mode: slaac, routerAdvertisement: {enabled: true, delegatedPrefixFrom: wan}}}`)}),
			[]string{"pd-source"}},
		{"range across IP families",
			with(base(), map[string]string{"r.yaml": obj("Address", "r", `{range: {start: "10.0.0.1", end: "::1"}}`)}),
			[]string{"range-family"}},
		{"subnet that the schema pattern lets through but is not a prefix",
			with(base(), map[string]string{"s.yaml": obj("Address", "s", `{subnet: "1:2:3/64"}`)}),
			[]string{"cidr"}},
		{"ruleset from an interface to itself",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: lan, rules: []}`)}),
			[]string{"same-endpoint"}},
		{"bound address as source of a RuleSet from its Interface",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: r, source: [hostlan], destination: [pub], service: [https], action: accept}]}`)}),
			nil},
		{"bound address as source of a RuleSet from its Zone",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"z.yaml":  obj("Zone", "internal", `{interfaces: [lan]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: internal, to: wan, rules: [{name: r, source: [hostlan], destination: [pub], service: [https], action: accept}]}`)}),
			nil},
		{"bound address as source of a RuleSet from another Interface",
			with(base(), map[string]string{
				"d.yaml":  obj("Interface", "dmz", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.30.1/24"]}}`),
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: dmz, to: wan, rules: [{name: r, source: [hostlan], destination: [pub], service: [https], action: accept}]}`)}),
			[]string{"bound-address"}},
		{"bound address as destination of a RuleSet to its Interface",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [pub], destination: [hostlan], service: [https], action: accept}]}`)}),
			nil},
		{"bound address as destination of a RuleSet to another Interface",
			with(base(), map[string]string{
				"d.yaml":  obj("Interface", "dmz", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.30.1/24"]}}`),
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: dmz, rules: [{name: r, source: [pub], destination: [hostlan], service: [https], action: accept}]}`)}),
			[]string{"bound-address"}},
		{"dnat original destination bound to the incoming Interface is published, not a violation",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "pubwan", `{interface: wan, subnet: "203.0.113.2/32"}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat, translateDestinationFrom: [pubwan]"))}),
			nil},
		{"dnat translated destination bound to the outgoing Interface",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "hostlan", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("hostlan", "https", "type: dnat"))}),
			nil},
		{"dnat translated destination bound to the incoming Interface is matched on to, not from (ADR-0021)",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "pubwan", `{interface: wan, subnet: "203.0.113.2/32"}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("pubwan", "https", "type: dnat"))}),
			[]string{"bound-address"}},
		{"bound address group as source of a RuleSet from its Interface",
			with(base(), map[string]string{
				"host.yaml": obj("Address", "host", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"g.yaml":    obj("AddressGroup", "grplan", `{interface: lan, members: [host]}`),
				"rs.yaml":   obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: r, source: [grplan], destination: [pub], service: [https], action: accept}]}`)}),
			nil},
		{"bound address group as destination of a RuleSet to another Interface",
			with(base(), map[string]string{
				"d.yaml":    obj("Interface", "dmz", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.30.1/24"]}}`),
				"host.yaml": obj("Address", "host", `{interface: lan, subnet: "192.168.1.10/32"}`),
				"g.yaml":    obj("AddressGroup", "grplan", `{interface: lan, members: [host]}`),
				"rs.yaml":   obj("RuleSet", "rs", `{from: wan, to: dmz, rules: [{name: r, source: [pub], destination: [grplan], service: [https], action: accept}]}`)}),
			[]string{"bound-address"}},
		{"address group bound to an unknown Interface is only a dangling reference",
			with(base(), map[string]string{"g.yaml": obj("AddressGroup", "grpx", `{interface: nope, members: [host]}`)}),
			[]string{"dangling-ref"}},
		{"bound address whose interface does not exist is only a dangling reference",
			with(base(), map[string]string{
				"h.yaml":  obj("Address", "hostx", `{interface: nope, subnet: "192.168.9.10/32"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [hostx], destination: [pub], service: [https], action: accept}]}`)}),
			[]string{"dangling-ref"}},
		{"ruleset from a zone to itself (internal -> internal)",
			with(base(), map[string]string{
				"z.yaml":  obj("Zone", "z", `{interfaces: [lan]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: z, to: z, rules: []}`)}),
			[]string{"same-endpoint"}},
		{"a member and its zone are different objects, in both directions",
			with(base(), map[string]string{
				"z.yaml":   obj("Zone", "z", `{interfaces: [lan]}`),
				"rs1.yaml": obj("RuleSet", "rs1", `{from: lan, to: z, rules: []}`),
				"rs2.yaml": obj("RuleSet", "rs2", `{from: z, to: lan, rules: []}`)}),
			nil},
		{"rule name repeated",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [pub], service: [https], action: accept}, {name: x, source: [host], destination: [pub], service: [https], action: drop}]}`)}),
			[]string{"duplicate-rule"}},
		{"mac address as destination of an enabled rule",
			with(base(), map[string]string{
				"mac.yaml": obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:01"}`),
				"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [m], service: [https], action: accept}]}`)}),
			[]string{"mac-as-destination", "unsupported-address-kind"}},
		{"mac address as source of a disabled rule",
			with(base(), map[string]string{
				"mac.yaml": obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:01"}`),
				"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, enabled: false, source: [m], destination: [pub], service: [https], action: accept}]}`)}),
			nil},
		{"fqdn address inside a group used by an enabled rule",
			with(base(), map[string]string{
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"g.yaml":  obj("AddressGroup", "g", `{members: [f]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [g], service: [https], action: accept}]}`)}),
			[]string{"unsupported-address-kind"}},
		{"translateSourceTo is an fqdn address",
			with(base(), map[string]string{
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: r, source: [host], destination: [pub], service: [https], action: accept, nat: {type: snat, translateSourceTo: f}}]}`)}),
			[]string{"nat-address-kind"}},
		{"dnat with every nat field omitted: from addresses, port unchanged",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "https, alt", "type: dnat"))}),
			nil},
		{"dnat to a range is a single host enough",
			with(base(), map[string]string{
				"rg.yaml": obj("Address", "rg", `{range: {start: "192.168.1.10", end: "192.168.1.20"}}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("rg", "https", "type: dnat"))}),
			nil},
		{"dnat to a group or to two destinations",
			with(base(), map[string]string{
				"g.yaml":  obj("AddressGroup", "g", `{members: [host]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: a, source: [any], destination: [g], service: [https], action: accept, nat: {type: dnat}}, {name: b, source: [any], destination: [host, pub], service: [alt], action: accept, nat: {type: both}}]}`)}),
			[]string{"dnat-destination", "dnat-destination"}},
		{"several original destinations, groups included, translate to one host",
			with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24", "203.0.113.3/24"]}}`),
				"pub.yaml": obj("Address", "pub", `{subnet: "203.0.113.2/32"}`),
				"p2.yaml":  obj("Address", "pub2", `{subnet: "203.0.113.3/32"}`),
				"g.yaml":   obj("AddressGroup", "pubs", `{members: [pub2]}`),
				"rs.yaml":  obj("RuleSet", "rs", dnatRule("host", "alt", "type: dnat, translateDestinationFrom: [pub, pubs], translateServiceFrom: https"))}),
			nil},
		{"any as original destination with an explicit service",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat, translateDestinationFrom: [any]"))}),
			nil},
		{"any6 as original destination with port translation",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "alt", "type: dnat, translateDestinationFrom: [any6], translateServiceFrom: https"))}),
			nil},
		{"mac and fqdn as original destination",
			with(base(), map[string]string{
				"m.yaml":  obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:ff"}`),
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat, translateDestinationFrom: [m, f]"))}),
			[]string{"mac-as-destination", "unsupported-address-kind", "unsupported-address-kind"}},
		{"fqdn as original destination of a disabled rule",
			with(base(), map[string]string{
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, enabled: false, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat, translateDestinationFrom: [f]}}]}`)}),
			nil},
		{"original destination that does not exist",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat, translateDestinationFrom: [nope]"))}),
			[]string{"dangling-ref"}},
		{"port range translated to a range of the same width",
			with(base(), map[string]string{
				"r1.yaml": obj("Service", "r1", `{protocols: [{protocol: udp, port: "10000-10009"}]}`),
				"r2.yaml": obj("Service", "r2", `{protocols: [{protocol: udp, port: "20000-20009"}]}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "r2", "type: dnat, translateServiceFrom: r1"))}),
			nil},
		{"port range translated to a range of another width, or to a single port",
			with(base(), map[string]string{
				"r1.yaml": obj("Service", "r1", `{protocols: [{protocol: udp, port: "10000-10009"}]}`),
				"r2.yaml": obj("Service", "r2", `{protocols: [{protocol: udp, port: "20000-20004"}]}`),
				"r3.yaml": obj("Service", "r3", `{protocols: [{protocol: udp, port: "30000-30004"}]}`),
				"u.yaml":  obj("Service", "u", `{protocols: [{protocol: udp, port: 20000}]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: a, source: [any], destination: [host], service: [r2], action: accept, nat: {type: dnat, translateServiceFrom: r1}}, {name: b, source: [any], destination: [host], service: [u], action: accept, nat: {type: dnat, translateServiceFrom: r3}}]}`)}),
			[]string{"dnat-service-mismatch", "dnat-service-mismatch"}},
		{"port translation to two services, to a group or to any",
			with(base(), map[string]string{
				"sg.yaml":    obj("ServiceGroup", "sg", `{members: [alt]}`),
				"from1.yaml": obj("Service", "from1", `{protocols: [{protocol: tcp, port: 10001}]}`),
				"from2.yaml": obj("Service", "from2", `{protocols: [{protocol: tcp, port: 10002}]}`),
				"from3.yaml": obj("Service", "from3", `{protocols: [{protocol: tcp, port: 10003}]}`),
				"rs.yaml":    obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: a, source: [any], destination: [host], service: [alt, https], action: accept, nat: {type: dnat, translateServiceFrom: from1}}, {name: b, source: [any], destination: [host], service: [sg], action: accept, nat: {type: dnat, translateServiceFrom: from2}}, {name: c, source: [any], destination: [host], service: [any], action: accept, nat: {type: dnat, translateServiceFrom: from3}}]}`)}),
			[]string{"dnat-service-mismatch", "dnat-service-mismatch", "dnat-service-mismatch"}},
		{"translateServiceFrom is not a single protocol with a port",
			with(base(), map[string]string{
				"i.yaml":  obj("Service", "icmp", `{protocols: [{protocol: icmp}]}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule("host", "alt", "type: dnat, translateServiceFrom: icmp"))}),
			[]string{"dnat-service-from-shape"}},
		{"both: snat and dnat checks apply together",
			with(base(), map[string]string{
				"f.yaml":   obj("Address", "f", `{fqdn: "example.org"}`),
				"pub.yaml": obj("Address", "pub", `{subnet: "203.0.113.2/32"}`),
				"rs.yaml":  obj("RuleSet", "rs", dnatRule("any", "alt", "type: both, translateDestinationFrom: [pub], translateServiceFrom: https, translateSourceTo: f"))}),
			[]string{"dnat-destination", "nat-address-kind"}},
		{"both with a pool and port translation",
			with(base(), map[string]string{
				"pool.yaml": obj("Address", "pool", `{range: {start: "192.168.1.200", end: "192.168.1.210"}}`),
				"pub.yaml":  obj("Address", "pub", `{subnet: "203.0.113.2/32"}`),
				"rs.yaml":   obj("RuleSet", "rs", dnatRule("host", "alt", "type: both, translateDestinationFrom: [pub], translateServiceFrom: https, translateSourceTo: pool"))}),
			nil},
		{"dhcp range reversed",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.200", end: "192.168.1.100"}, dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-range-order"}},
		{"dhcp range starts at the firewall address",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.1", end: "192.168.1.50"}, dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-range-own-address"}},
		{"dhcp gateway outside the subnet",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "10.0.0.1", dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-gateway-subnet"}},
		{"dhcp reservations: outside the subnet, same MAC, same address",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.50"}, {mac: "AA:BB:CC:DD:EE:01", address: "192.168.1.50"}, {mac: "aa:bb:cc:dd:ee:02", address: "10.9.9.9"}]}`, "lan")}),
			[]string{"dhcp-reservation-dup", "dhcp-reservation-dup", "dhcp-reservation-subnet"}},
		{"dhcp advertises the firewall as dns but dns listens on the zone of the interface",
			with(base(), map[string]string{
				"z.yaml":   obj("Zone", "internal", `{interfaces: [lan]}`),
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}}`, "internal")}),
			nil},
		{"dhcp pool without dnsServers needs dns on the interface",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}}`, "wan")}),
			[]string{"dhcp-advertises-silent-service"}},
		{"dhcp pool is fine with an explicit upstream",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(okPool, "wan")}),
			nil},
		{"dhcp pool advertises the firewall as ntp server",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], ntpServers: ["192.168.1.1"]}`, "lan")}),
			[]string{"dhcp-advertises-silent-service"}},
		{"recursive dns with upstreams",
			with(base(), map[string]string{"sys.yaml": obj("System", "system", `{hostname: fw01, systemServices: {dns: {mode: recursive, upstreams: ["1.1.1.1"]}}}`)}),
			[]string{"recursive-upstreams"}},
		{"predefined flag on objects that do not ship",
			with(base(), map[string]string{
				"p.yaml":  obj("Address", "mine", `{subnet: "10.0.0.0/8", predefined: true}`),
				"ps.yaml": obj("Service", "mysvc", `{protocols: [{protocol: udp, port: 53}], predefined: true}`),
				"pc.yaml": obj("Color", "mycolor", `{hex: "#112233", predefined: true}`)}),
			[]string{"predefined-unknown", "predefined-unknown", "predefined-unknown"}},
		{"reference to a color that is an address",
			with(base(), map[string]string{"x.yaml": "apiVersion: config.songbird-fw.com/v1alpha1\nkind: Zone\nmetadata: {name: z, color: host}\nspec: {interfaces: [lan]}\n"}),
			[]string{"dangling-ref"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs, loadIssues, err := config.LoadDocuments(toMapFS(tt.files))
			if err != nil || len(loadIssues) != 0 {
				t.Fatalf("loading: %v %v", err, loadIssues)
			}
			issues := runDocuments(t, docs)
			if got := rulesOf(issues); !slices.Equal(got, tt.want) {
				t.Errorf("rules %v, want %v\n%v", got, tt.want, issues)
			}
		})
	}
}

// A value that is not an IP address is stopped by the schema formats first, so
// the rule is a second line of defence: it is exercised without the schema.
func TestIPAddressRuleWithoutSchema(t *testing.T) {
	files := with(base(), map[string]string{"r.yaml": obj("Address", "r", `{range: {start: "1:2", end: "::1"}}`)})
	docs, _, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	tree, _ := config.BuildTree(docs)
	got := rulesOf(validate.Semantic(tree))
	if want := []string{"ip-address"}; !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
	// With the schema in front, the same document is rejected there.
	if got := rulesOf(runDocuments(t, docs)); !slices.Equal(got, []string{"schema:anyOf"}) {
		t.Errorf("with the schema: rules %v, want [schema:anyOf]", got)
	}
}

func toMapFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for k, v := range files {
		out[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return out
}

// Findings in a document that passed the schema must not be hidden by one that
// did not, and the other way round.
func TestSchemaAndSemanticFindingsTogether(t *testing.T) {
	files := with(base(), map[string]string{
		"bad.yaml": obj("Address", "bad", `{subnet: "10.0.0.0/8", fqdn: "example.org"}`), // schema: two forms
		"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: nowhere, rules: []}`),          // semantic: dangling
	})
	docs, _, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	got := rulesOf(runDocuments(t, docs))
	want := []string{"dangling-ref", "schema:oneOf"}
	if !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
}

func TestSemanticIsPureAndRepeatable(t *testing.T) {
	docs, _ := loadDir(t, filepath.Join(corpus, "invalid", "08-dangling-ref"))
	first := runDocuments(t, docs)
	second := runDocuments(t, docs)
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("runs differ: %d and %d findings", len(first), len(second))
	}
	for i := range first {
		if first[i].String() != second[i].String() {
			t.Errorf("finding %d differs between runs:\n%s\n%s", i, first[i], second[i])
		}
	}
}
