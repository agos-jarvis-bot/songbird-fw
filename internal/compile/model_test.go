package compile_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/config/configtest"
	"github.com/songbird-fw/songbird-fw/internal/limits"
)

func model(t testing.TB, objects ...string) *compile.Model {
	t.Helper()
	m, err := compile.NewModel(configtest.Tree(t, objects...))
	if err != nil {
		t.Fatalf("NewModel: %v", err)
	}
	return m
}

func modelUnchecked(t testing.TB, objects ...string) *compile.Model {
	t.Helper()
	m, err := compile.NewModel(configtest.Unchecked(t, objects...))
	if err != nil {
		t.Fatalf("NewModel: %v", err)
	}
	return m
}

func network(extra ...string) []string {
	o := configtest.Object
	return append([]string{
		o("Interface", "lan1", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`),
		o("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`),
		o("Interface", "wan1", `{type: physical, device: eth3, ipv4: {mode: static, addresses: ["203.0.113.2/24", "203.0.113.3/24"], gateway: 203.0.113.1}}`),
		o("Interface", "wan2", `{type: physical, device: eth4, ipv4: {mode: dhcp}}`),
		o("Zone", "internal", `{interfaces: [lan1, lan2]}`),
		o("Zone", "outside", `{interfaces: [wan1, wan2]}`),
		o("Address", "host-a", `{subnet: 10.0.1.10/32}`),
		o("Address", "v6", `{subnet: "2001:db8::/32"}`),
		o("Service", "web", `{protocols: [{protocol: tcp, port: 80}, {protocol: tcp, port: 443}]}`),
	}, extra...)
}

func ruleNames(p *compile.Pair) string {
	var out []string
	for _, r := range p.Rules {
		out = append(out, string(r.Spec.Name))
	}
	return strings.Join(out, " ")
}

const accept = `source: [any], destination: [any], service: [any], action: accept`

// Verifies-part: R-046.1, R-009.2
func TestEffectiveList(t *testing.T) {
	o := configtest.Object
	// In the file the RuleSets are in the opposite order.
	m := model(t, network(
		o("RuleSet", "zz", `{from: internal, to: outside, rules: [{name: zz1, `+accept+`}]}`),
		o("RuleSet", "zi", `{from: internal, to: wan1, rules: [{name: zi1, `+accept+`}]}`),
		o("RuleSet", "iz", `{from: lan1, to: outside, rules: [{name: iz1, `+accept+`}, {name: off, enabled: false, `+accept+`}]}`),
		o("RuleSet", "ii", `{from: lan1, to: wan1, rules: [{name: ii1, `+accept+`}, {name: ii2, `+accept+`}]}`),
	)...)
	for _, c := range []struct{ from, to, want string }{
		{"lan1", "wan1", "ii1 ii2 iz1 zi1 zz1"},
		{"lan1", "wan2", "iz1 zz1"},
		{"lan2", "wan1", "zi1 zz1"},
		{"lan2", "wan2", "zz1"},
		{"lan1", "lan2", ""},
		{"wan1", "lan1", ""},
	} {
		if got := ruleNames(m.Pair(m.Interface(c.from), m.Interface(c.to))); got != c.want {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, got, c.want)
		}
	}
	if n := len(m.Pairs()); n != 12 {
		t.Errorf("%d pairs for 4 interfaces, want 12", n)
	}
	if p := m.Pair(m.Interface("lan1"), m.Interface("lan1")); p != nil {
		t.Error("there is a pair lan1 -> lan1 (W-007)")
	}
}

// The Validator rejects FQDN and MAC Addresses in a rule. If one got past it, the rule
// must not silently lose it.
// Verifies-part: R-012.4
func TestAddressWithoutIPInARule(t *testing.T) {
	o := configtest.Object
	tree := configtest.Tree(t, network(
		o("Address", "name", `{fqdn: www.example.com}`),
		o("RuleSet", "rs", `{from: lan1, to: wan1, rules: [{name: r, source: [any], destination: [host-a], service: [any], action: drop}]}`))...)
	tree.RuleSets[0].Spec.Rules[0].Destination = append(tree.RuleSets[0].Spec.Rules[0].Destination, "name")
	if _, err := compile.NewModel(tree); err == nil || !strings.Contains(err.Error(), "address name is neither") {
		t.Errorf("got %v, want an error that names the address", err)
	}
}

// The Validator rejects these configurations with rule capacity (DM-36); NewModel
// keeps its own check as a safety net: the data plane cannot hold more, and nobody
// may get an answer about a configuration that cannot be loaded.
// Verifies-part: R-061
func TestTooManyRules(t *testing.T) {
	o := configtest.Object
	build := func(n int, intraZone string) error {
		rules := make([]string, n)
		for i := range rules {
			rules[i] = fmt.Sprintf(`{name: r%d, %s}`, i, accept)
		}
		_, err := compile.NewModel(configtest.Unchecked(t,
			o("Interface", "lan1", `{type: physical, device: eth1}`),
			o("Interface", "lan2", `{type: physical, device: eth2}`),
			o("Zone", "internal", `{interfaces: [lan1, lan2], intraZoneTraffic: `+intraZone+`}`),
			// Half of them in another RuleSet: the limit is for the whole list.
			o("RuleSet", "a", `{from: lan1, to: lan2, rules: [`+strings.Join(rules[:n/2], ", ")+`]}`),
			o("RuleSet", "b", `{from: lan1, to: internal, rules: [`+strings.Join(rules[n/2:], ", ")+`]}`),
		))
		return err
	}
	for _, c := range []struct {
		n         int
		intraZone string
		ok        bool
	}{{1024, "deny", true}, {1025, "deny", false}, {1023, "allow", true}, {1024, "allow", false}} {
		err := build(c.n, c.intraZone)
		if (err == nil) != c.ok || (err != nil && !strings.Contains(err.Error(), "lan1 -> lan2 has")) {
			t.Errorf("%d rules, traffic inside the zone %s: %v", c.n, c.intraZone, err)
		}
	}
}

// At the limit the Validator and the compiler must count alike: NewModel and
// Classifier accept the same configurations (DM-36, ADR-0006).
func TestCapacityLimitsAgree(t *testing.T) {
	o := configtest.Object
	rules := func(prefix string, n int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(`{name: %s%d, %s}`, prefix, i, accept)
		}
		return strings.Join(out, ", ")
	}
	ruleSet := func(name, from, to, body string) string {
		return o("RuleSet", name, fmt.Sprintf(`{from: %s, to: %s, rules: [%s]}`, from, to, body))
	}
	ids := func(names []string) map[string]uint16 {
		m := map[string]uint16{}
		for i, n := range names {
			m[n] = uint16(i + 1) // #nosec G115 -- small test networks
		}
		return m
	}

	t.Run("rules per list", func(t *testing.T) {
		objects := []string{
			o("Interface", "lan1", `{type: physical, device: eth1}`),
			o("Interface", "lan2", `{type: physical, device: eth2}`),
			o("Zone", "internal", `{interfaces: [lan1, lan2], intraZoneTraffic: allow}`),
			ruleSet("a", "lan1", "lan2", rules("a", 512)),
			ruleSet("b", "lan1", "internal", rules("b", 511)),
		}
		m := model(t, objects...)
		list, err := m.Classifier(ids([]string{"lan1", "lan2"}))
		if err != nil {
			t.Fatalf("Classifier at the limit: %v", err)
		}
		found := false
		for _, rs := range list {
			if rs.InIf == 1 && rs.OutIf == 2 {
				found = true
				if len(rs.Rules) != limits.RulesPerRuleset {
					t.Errorf("lan1 -> lan2 has %d rules, want %d", len(rs.Rules), limits.RulesPerRuleset)
				}
			}
		}
		if !found {
			t.Error("Classifier has no RuleSet for lan1 -> lan2")
		}
		above := append(objects[:4:4], ruleSet("b", "lan1", "internal", rules("b", 512)))
		if _, err := compile.NewModel(configtest.Unchecked(t, above...)); err == nil || !strings.Contains(err.Error(), "lan1 -> lan2 has") {
			t.Errorf("one rule above the list limit: %v", err)
		}
	})

	t.Run("number of lists", func(t *testing.T) {
		const ifaceCount = 17
		var objects []string
		names := make([]string, ifaceCount)
		for i := range names {
			names[i] = fmt.Sprintf("i%02d", i)
			objects = append(objects, o("Interface", names[i], fmt.Sprintf(`{type: physical, device: eth%d}`, i)))
		}
		build := func(n int) []string {
			objs := append([]string(nil), objects...)
			idx := 0
			for a := range ifaceCount {
				for b := range ifaceCount {
					if a == b || idx >= n {
						continue
					}
					objs = append(objs, ruleSet(fmt.Sprintf("rs%03d", idx), names[a], names[b], rules("r", 1)))
					idx++
				}
			}
			return objs
		}
		m := model(t, build(limits.Rulesets)...)
		list, err := m.Classifier(ids(names))
		if err != nil || len(list) != limits.Rulesets {
			t.Fatalf("Classifier at %d lists: %v, %d lists", limits.Rulesets, err, len(list))
		}
		seen := map[uint16]bool{}
		for _, rs := range list {
			seen[rs.ID] = true
		}
		if len(seen) != limits.Rulesets {
			t.Errorf("classifier used %d different list IDs, want %d", len(seen), limits.Rulesets)
		}
		above, err := compile.NewModel(configtest.Unchecked(t, build(limits.Rulesets+1)...))
		if err != nil {
			t.Fatalf("NewModel above list limit: %v", err)
		}
		if _, err := above.Classifier(ids(names)); err == nil || !strings.Contains(err.Error(), "more than 256 different lists") {
			t.Errorf("one list above the limit: %v", err)
		}
	})

	t.Run("total effective policies only counted", func(t *testing.T) {
		var objects []string
		names := make([]string, 64)
		for i := range names {
			names[i] = fmt.Sprintf("a%02d", i+1)
			objects = append(objects, o("Interface", names[i], fmt.Sprintf(`{type: physical, device: eth%d}`, i+10)))
		}
		objects = append(objects,
			o("Interface", "b", `{type: physical, device: eth99}`),
			o("Zone", "za", `{interfaces: [`+strings.Join(names, ", ")+`]}`),
			ruleSet("big", "za", "b", rules("big", 1023)),
		)
		for i, name := range names {
			objects = append(objects, ruleSet(fmt.Sprintf("x%02d", i+1), name, "b", rules("x", 1)))
		}
		m := model(t, objects...)
		list, err := m.Classifier(ids(append(names, "b")))
		if err != nil {
			t.Fatalf("Classifier at the total limit: %v", err)
		}
		var sum int
		for _, rs := range list {
			sum += len(rs.Rules)
		}
		if sum != limits.EffectivePolicies {
			t.Errorf("compiler counts %d effective policies, want %d", sum, limits.EffectivePolicies)
		}
	})

	t.Run("DNAT entries", func(t *testing.T) {
		objects := []string{
			o("Interface", "wan1", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
			o("Interface", "lan1", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.1.1/24"]}}`),
			o("Address", "net", `{subnet: "10.0.0.0/24"}`),
			o("Address", "host", `{subnet: "192.168.1.10/32"}`),
			o("Service", "orig", `{protocols: [{protocol: tcp, port: "10000-10063"}]}`),
			o("Service", "dest", `{protocols: [{protocol: tcp, port: "20000-20063"}]}`),
			o("RuleSet", "rs", `{from: wan1, to: lan1, rules: [{name: r, source: [any], destination: [host], service: [dest], action: accept, nat: {type: dnat, translateDestinationFrom: [net], translateServiceFrom: orig}}]}`),
		}
		m := model(t, objects...)
		if _, err := m.Classifier(ids([]string{"wan1", "lan1"})); err != nil {
			t.Fatalf("Classifier at the DNAT limit: %v", err)
		}
	})
}

func TestInterfacesThatAreDown(t *testing.T) {
	o := configtest.Object
	m := model(t,
		o("Interface", "trunk", `{type: physical, device: eth0, enabled: false}`),
		o("Interface", "vlan10", `{type: vlan, parent: trunk, vlanId: 10, ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`),
		o("Interface", "lan", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`),
		o("Interface", "off", `{type: physical, device: eth2, enabled: false, ipv4: {mode: static, addresses: ["10.0.3.1/24"], gateway: 10.0.3.254}}`),
	)
	if n := len(m.Pairs()); n != 0 {
		t.Errorf("%d pairs, want none: only lan is up", n)
	}
	for _, a := range []string{"10.0.1.5", "10.0.3.5", "8.8.8.8"} {
		if r := m.Route(netip.MustParseAddr(a)); len(r.Interfaces) != 0 {
			t.Errorf("%s leaves through %s, which is down", a, r.Interfaces[0].Name)
		}
	}
	if m.Owner(netip.MustParseAddr("10.0.3.1")) != nil {
		t.Error("the address of an interface that is down is the firewall's")
	}
}

// A rule with IPv6 addresses only must not turn into a rule for every address: that is
// what an empty list means to the classifier.
// Verifies-part: R-012, R-057
func TestIPv6MatchesNoIPv4Packet(t *testing.T) {
	o := configtest.Object
	m := model(t, network(
		o("Service", "ping6", `{protocols: [{protocol: icmpv6, icmpType: 128}]}`),
		o("Service", "ping-both", `{protocols: [{protocol: icmp, icmpType: 8}, {protocol: icmpv6, icmpType: 128}]}`),
		o("RuleSet", "rs", `{from: lan1, to: wan1, rules: [
			{name: from-v6, source: [any6], destination: [any], service: [any], action: accept},
			{name: to-v6, source: [any], destination: [v6], service: [any], action: accept},
			{name: service-v6, source: [any], destination: [any], service: [ping6], action: accept},
			{name: mixed, source: [v6, host-a], destination: [any6, any], service: [ping-both], action: accept}]}`),
	)...)
	rules := m.Pair(m.Interface("lan1"), m.Interface("wan1")).Rules
	if len(rules[0].Source) != 0 || len(rules[1].Destination) != 0 || len(rules[2].Service) != 0 {
		t.Errorf("IPv6 matches IPv4: %v %v %v", rules[0].Source, rules[1].Destination, rules[2].Service)
	}
	host := compile.AddressNumber(netip.MustParseAddr("10.0.1.10"))
	if !slices.Equal(rules[3].Source, compile.Set{{Lo: host, Hi: host}}) || !slices.Equal(rules[3].Destination, compile.EveryAddress) {
		t.Errorf("mixed rule: %v -> %v", rules[3].Source, rules[3].Destination)
	}
	if !slices.Equal(rules[3].Service, compile.Set{{Lo: 1<<16 | 8<<8, Hi: 1<<16 | 8<<8 | 255}}) {
		t.Errorf("mixed rule: service %v", rules[3].Service)
	}
}

// Verifies-part: R-010, R-011, R-013
func TestNamesAreResolved(t *testing.T) {
	o := configtest.Object
	m := model(t, network(
		o("Address", "range", `{range: {start: 10.0.1.5, end: 10.0.1.10}}`),
		o("Address", "host-bits", `{subnet: 10.0.9.77/24}`),
		o("AddressGroup", "group", `{members: [range, host-bits]}`),
		o("Service", "mixed", `{protocols: [{protocol: udp, port: "5000-5010"}, {protocol: sctp, port: 5060}, {protocol: ip, protocolNumber: 47},
			{protocol: icmp, icmpType: 3, icmpCode: 4}, {protocol: icmp, icmpType: 8}]}`),
		o("Service", "every-icmp", `{protocols: [{protocol: icmp}]}`),
		o("ServiceGroup", "services", `{members: [mixed, web]}`),
		o("RuleSet", "rs", `{from: lan1, to: wan1, rules: [
			{name: r, source: [group, host-a], destination: [any], service: [services], action: accept},
			{name: s, source: [any], destination: [any], service: [every-icmp], action: drop},
			{name: t, source: [any], destination: [any], service: [any], action: drop}]}`),
	)...)
	rules := m.Pair(m.Interface("lan1"), m.Interface("wan1")).Rules
	in := func(s compile.Set, a string) bool { return s.Contains(compile.AddressNumber(netip.MustParseAddr(a))) }
	for a, want := range map[string]bool{
		"10.0.1.4": false, "10.0.1.5": true, "10.0.1.10": true, "10.0.1.11": false,
		"10.0.9.0": true, "10.0.9.255": true, "10.0.10.0": false,
	} {
		if in(rules[0].Source, a) != want {
			t.Errorf("source contains %s: %v", a, !want)
		}
	}
	for _, c := range []struct {
		proto uint8
		port  uint16
		want  bool
	}{
		{17, 4999, false},
		{17, 5000, true},
		{17, 5010, true},
		{17, 5011, false},
		{6, 5000, false},
		{132, 5060, true},
		{132, 5061, false},
		{47, 0, true},
		{50, 0, false},
		{1, 3<<8 | 4, true},
		{1, 3<<8 | 1, false},
		{1, 8 << 8, true},
		{1, 8<<8 | 9, true},
		{1, 9 << 8, false},
		{6, 80, true},
		{6, 443, true},
		{6, 81, false},
	} {
		n := compile.ServiceNumber(c.proto, c.port)
		if rules[0].Service.Contains(n) != c.want {
			t.Errorf("service contains %s: %v", compile.ServiceString(n), !c.want)
		}
	}
	if !slices.Equal(rules[1].Service, compile.Set{{Lo: 1 << 16, Hi: 1<<16 | 0xffff}}) {
		t.Errorf("every ICMP: %v", rules[1].Service)
	}
	if !slices.Equal(rules[2].Service, compile.EveryService) {
		t.Errorf("any: %v", rules[2].Service)
	}
}

// Verifies-part: R-046.2
func TestIntraZoneTraffic(t *testing.T) {
	o := configtest.Object
	objects := network(
		o("Interface", "dmz1", `{type: physical, device: eth5}`),
		o("Interface", "dmz2", `{type: physical, device: eth6}`),
		o("Zone", "servers", `{interfaces: [dmz1, dmz2], intraZoneTraffic: deny}`))
	for i, s := range objects {
		if strings.Contains(s, "name: internal}") {
			objects[i] = o("Zone", "internal", `{interfaces: [lan1, lan2], intraZoneTraffic: allow}`)
		}
	}
	m := model(t, objects...)
	for _, c := range []struct {
		from, to string
		accept   bool
	}{{"lan1", "lan2", true}, {"lan2", "lan1", true}, {"wan1", "wan2", false}, {"dmz1", "dmz2", false}, {"lan1", "wan1", false}} {
		if got := m.Pair(m.Interface(c.from), m.Interface(c.to)).DefaultAccept(); got != c.accept {
			t.Errorf("%s -> %s without a rule: accepted %v, want %v", c.from, c.to, got, c.accept)
		}
	}
}

// Verifies-part: R-003
func TestTranslation(t *testing.T) {
	o := configtest.Object
	m := model(t, network(
		o("Service", "public", `{protocols: [{protocol: tcp, port: "8000-8010"}]}`),
		o("Service", "other", `{protocols: [{protocol: tcp, port: "9000-9010"}]}`),
		o("Service", "inside", `{protocols: [{protocol: tcp, port: "80-90"}]}`),
		o("Address", "vip", `{subnet: 203.0.113.100/32}`),
		o("RuleSet", "rs", `{from: outside, to: lan1, rules: [
			{name: own-address, source: [any], destination: [host-a], service: [inside], action: accept, nat: {type: dnat, translateServiceFrom: public}},
			{name: vip, source: [any], destination: [host-a], service: [web], action: accept, nat: {type: both, translateDestinationFrom: [vip]}},
			{name: every-address, source: [any], destination: [host-a], service: [public], action: accept, nat: {type: dnat, translateServiceFrom: other, translateDestinationFrom: [any]}},
			{name: only-snat, source: [any], destination: [host-a], service: [web], action: accept, nat: {type: snat}}]}`),
	)...)
	rules := m.Pair(m.Interface("wan1"), m.Interface("lan1")).Rules
	own, vip, every := rules[0].Translation, rules[1].Translation, rules[2].Translation
	tcp := func(p uint16) uint32 { return compile.ServiceNumber(6, p) }
	addr := netip.MustParseAddr
	unknown := netip.Addr{}
	for _, c := range []struct {
		name    string
		t       *compile.Translation
		dst     netip.Addr
		owner   string
		service uint32
		want    bool
	}{
		{"first address of wan1", own, addr("203.0.113.2"), "wan1", tcp(8000), true},
		{"second address of wan1", own, addr("203.0.113.3"), "wan1", tcp(8010), true},
		{"unknown address of wan2", own, unknown, "wan2", tcp(8000), true},
		{"address of lan1", own, addr("10.0.1.1"), "lan1", tcp(8000), false},
		{"another address", own, addr("203.0.113.9"), "", tcp(8000), false},
		{"the translated port", own, addr("203.0.113.2"), "wan1", tcp(80), false},
		{"vip", vip, addr("203.0.113.100"), "", tcp(443), true},
		{"vip, other port", vip, addr("203.0.113.100"), "", tcp(8000), false},
		{"vip rule, address of wan1", vip, addr("203.0.113.2"), "wan1", tcp(443), false},
		{"vip rule, unknown address", vip, unknown, "wan2", tcp(443), false},
		{"every address", every, addr("9.9.9.9"), "", tcp(9005), true},
		{"every address, unknown one", every, unknown, "wan2", tcp(9005), true},
	} {
		if got := c.t.Matches(c.dst, c.owner, c.service); got != c.want {
			t.Errorf("%s: translated %v, want %v", c.name, got, c.want)
		}
	}
	if own.Shift != 80-8000 || vip.Shift != 0 {
		t.Errorf("shift %d and %d, want -7920 and 0", own.Shift, vip.Shift)
	}
	if rules[3].Translation != nil {
		t.Error("snat translates the destination")
	}
}

// Verifies-part: R-056, R-058
func TestAccess(t *testing.T) {
	o := configtest.Object
	m := model(t,
		o("Interface", "lan1", `{type: physical, device: eth1, allowAccess: [https, ping, ssh], ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`),
		o("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`),
		o("Interface", "wan", `{type: physical, device: eth3, ipv4: {mode: dhcp}}`),
		o("Zone", "internal", `{interfaces: [lan1, lan2]}`),
		o("Address", "admin", `{subnet: 10.0.1.10/32}`),
		o("Address", "laptop", `{mac: "00:11:22:33:44:55"}`),
		o("System", "system", `{hostname: fw, admin: {httpsPort: 8443, trustedHosts: [admin, laptop]}, systemServices: {
			dns: {mode: forwarder, upstreams: [9.9.9.9], listenOn: [internal]},
			ntp: {enabled: false, listenOn: [internal]},
			dhcp: {lan2: {range: {start: 10.0.2.100, end: 10.0.2.200}}}}}`),
	)
	names := func(i string) string {
		var out []string
		for _, a := range m.Interface(i).Access {
			out = append(out, a.Name)
		}
		return strings.Join(out, " ")
	}
	for i, want := range map[string]string{"lan1": "https ping ssh dns", "lan2": "dns dhcp", "wan": "dhcp-client"} {
		if got := names(i); got != want {
			t.Errorf("%s offers %q, want %q", i, got, want)
		}
	}
	https := m.Interface("lan1").Access[0]
	if !https.Service.Contains(compile.ServiceNumber(6, 8443)) || https.Service.Contains(compile.ServiceNumber(6, 443)) {
		t.Errorf("https is on %v, want port 8443", https.Service)
	}
	host := compile.AddressNumber(netip.MustParseAddr("10.0.1.10"))
	if !https.Source.Contains(host) || https.Source.Contains(host+1) || !slices.Equal(https.Unresolved, []string{"laptop"}) {
		t.Errorf("https is open for %v, not resolved %v", https.Source, https.Unresolved)
	}
	if ssh := m.Interface("lan1").Access[2]; !slices.Equal(ssh.Source, compile.EveryAddress) {
		t.Errorf("trustedHosts limits ssh: %v", ssh.Source)
	}
}

func TestRoute(t *testing.T) {
	o := configtest.Object
	// Overlapping subnets are forbidden by DM-04; this test checks which one
	// the router picks, so the tree skips the semantic rules on purpose.
	m := modelUnchecked(t, network(
		o("Interface", "host", `{type: physical, device: eth5, ipv4: {mode: static, addresses: ["10.0.1.129/25"]}}`),
		o("Interface", "site", `{type: physical, device: eth6, ipv4: {mode: static, addresses: ["10.0.0.1/16"]}}`))...)
	for a, want := range map[string]string{
		"10.0.1.5":    "lan1 connected",
		"10.0.1.200":  "host connected", // the longer prefix wins
		"10.0.7.7":    "site connected",
		"203.0.113.9": "wan1 connected",
		"8.8.8.8":     "wan1 wan2",
	} {
		r := m.Route(netip.MustParseAddr(a))
		var got []string
		for _, i := range r.Interfaces {
			got = append(got, i.Name)
		}
		if r.Connected {
			got = append(got, "connected")
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", a, got, want)
		}
	}
	for a, want := range map[string]bool{
		"8.8.8.8": true, "10.0.2.254": true, "10.0.2.255": false, "10.0.3.255": true,
		"255.255.255.255": false, "224.0.0.1": false, "127.0.0.1": false, "0.0.0.0": false,
	} {
		if m.Forwardable(netip.MustParseAddr(a)) != want {
			t.Errorf("%s forwardable: %v", a, !want)
		}
	}
}
