// Package policytest compares the answers of Explain with a classifier: the reference
// in Go, the compiled tables, or the eBPF program in the kernel. A tool that says
// something else than the firewall does would be worse than none.
package policytest

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/configtest"
	"github.com/songbird-fw/songbird-fw/internal/policy"
)

// Case is a configuration as the classifier sees it, with packets.
type Case struct {
	RuleSets []classify.RuleSet
	Packets  []Packet
}

// Packet is one packet, the answer of Explain and the verdict that agrees with it.
type Packet struct {
	Packet classify.Packet
	Answer *policy.Answer
	Want   classify.Verdict
}

// Random builds a random configuration and asks Explain about n random packets.
// Packets that are decided before any rule is asked are left out.
func Random(t testing.TB, rng *rand.Rand, n int) Case {
	t.Helper()
	m, published := RandomModel(t, rng)
	ids := map[string]uint16{}
	for i, itf := range m.Interfaces {
		ids[itf.Name] = uint16(i + 1) // #nosec G115 -- a few interfaces
	}
	var c Case
	var err error
	if c.RuleSets, err = m.Classifier(ids); err != nil {
		t.Fatalf("Classifier: %v", err)
	}
	for range n {
		q := RandomQuery(rng, published)
		a, err := policy.Explain(m, q)
		if errors.Is(err, policy.ErrQuery) {
			continue
		} else if err != nil {
			t.Fatalf("%+v: %v", q, err)
		}
		if a.Pair == nil {
			continue
		}
		c.Packets = append(c.Packets, packet(ids, c.RuleSets, a))
	}
	return c
}

// RandomModel builds a random configuration. It also returns how many ports are
// published, from 8000 up. The Interfaces always have the same names.
func RandomModel(t testing.TB, rng *rand.Rand) (*compile.Model, int) {
	t.Helper()
	objects, published := randomObjects(rng)
	m, err := compile.NewModel(configtest.Tree(t, objects...))
	if err != nil {
		t.Fatalf("NewModel: %v", err)
	}
	return m, published
}

// RandomUnvalidated builds a random configuration without the semantic rules of
// the Validator. Dnat Policies that overlap each other occur in some of the trees,
// so that a test can check that the Validator rejects them (DM-41). It also returns
// how many ports are published, from 8000 up.
func RandomUnvalidated(t testing.TB, rng *rand.Rand) (*config.Tree, int) {
	t.Helper()
	objects, published := randomObjectsWithOverlaps(rng, true)
	return configtest.Unchecked(t, objects...), published
}

func packet(ids map[string]uint16, rulesets []classify.RuleSet, a *policy.Answer) Packet {
	proto, port := compile.SplitService(a.Service)
	p := classify.Packet{
		InIf: ids[a.From.Name], OutIf: ids[a.To.Name], Proto: proto, Dport: port,
		Src: a.Query.Src.As16(), Dst: a.Dst.As16(),
	}
	if a.Translated != nil {
		p.IsDNAT = true
		p.DNATRuleIdx = uint16(slices.Index(a.Pair.Rules, a.Translated)) // #nosec G115 -- a few rules
	}

	want := classify.Verdict{DropReason: classify.DropNoRuleset}
	for _, rs := range rulesets {
		if rs.InIf == p.InIf && rs.OutIf == p.OutIf {
			want = classify.Verdict{RulesetID: rs.ID, DropReason: classify.DropDefaultDeny}
		}
	}
	matched := func(index int, accept bool) {
		want.Matched, want.RuleIdx, want.DropReason = true, uint16(index), classify.DropPolicyDrop // #nosec G115 -- a few rules
		if accept {
			want.Action, want.DropReason = classify.ActionAccept, classify.DropNone
		}
	}
	switch a.Reason {
	case policy.ByRule:
		matched(slices.Index(a.Pair.Rules, a.Rule), a.Accept)
	case policy.ShadowedByRule:
		// The classifier finds the other rule; the program drops because it is not the
		// one that translated. The other rule can be the built-in one of the Zone.
		index := len(a.Pair.Rules)
		if a.Rule != nil {
			index = slices.Index(a.Pair.Rules, a.Rule)
		}
		matched(index, true)
	case policy.ByIntraZone:
		matched(len(a.Pair.Rules), true)
	}
	return Packet{Packet: p, Answer: a, Want: want}
}

func pick[T any](rng *rand.Rand, from []T) T { return from[rng.IntN(len(from))] }

// RandomQuery takes most values from the ones that the rules use, or from next to them.
func RandomQuery(rng *rand.Rand, published int) policy.Query {
	hosts := []string{
		"10.0.1.10", "10.0.1.11", "10.0.1.99", "10.0.2.10", "10.0.2.77", "10.0.3.10", "10.0.3.20", "10.0.3.21",
		"203.0.113.2", "203.0.113.50", "198.51.100.7", "9.9.9.9", "10.0.1.1", "10.0.2.1",
	}
	services := []uint32{
		compile.ServiceNumber(6, 80), compile.ServiceNumber(6, 443), compile.ServiceNumber(6, 444),
		compile.ServiceNumber(6, 8000+uint16(rng.IntN(published+1))), // #nosec G115 -- small
		compile.ServiceNumber(17, 53), compile.ServiceNumber(17, 5000), compile.ServiceNumber(132, 5060),
		compile.ServiceNumber(132, 5061), compile.ServiceNumber(47, 0), compile.ServiceNumber(50, 0),
		compile.ServiceNumber(0, 0), compile.ServiceNumber(255, 0),
		compile.ServiceNumber(1, 0), compile.ServiceNumber(1, 8<<8), compile.ServiceNumber(1, 3<<8|4), compile.ServiceNumber(1, 3<<8|1),
	}
	if rng.IntN(4) == 0 { // to a published port, from outside or from lan1
		q := policy.Query{
			From: "wan", Src: netip.MustParseAddr(pick(rng, []string{"9.9.9.9", "198.51.100.7"})),
			Dst:     netip.MustParseAddr(pick(rng, []string{"203.0.113.2", "203.0.113.50"})),
			Service: compile.ServiceNumber(6, 8000+uint16(rng.IntN(published+1))), // #nosec G115 -- small
		}
		if rng.IntN(2) == 0 {
			q.From, q.Src = "lan1", netip.MustParseAddr(pick(rng, []string{"10.0.1.10", "10.0.1.99"}))
			q.Dst = netip.MustParseAddr(pick(rng, []string{"10.0.1.1", "203.0.113.50"}))
		}
		return q
	}
	if rng.IntN(10) == 0 { // DHCP
		return policy.Query{
			From:    pick(rng, []string{"lan1", "lan2", "wan"}),
			Src:     netip.MustParseAddr(pick(rng, []string{"0.0.0.0", "10.0.1.99", "10.0.2.77"})),
			Dst:     netip.MustParseAddr(pick(rng, []string{"255.255.255.255", "10.0.1.1", "10.0.2.1", "10.0.3.10"})),
			Service: pick(rng, []uint32{compile.DHCPServer, compile.DHCPServer, compile.DHCPClient}),
		}
	}
	return policy.Query{
		From: pick(rng, []string{"", "lan1", "lan2", "dmz", "wan"}),
		Src:  netip.MustParseAddr(pick(rng, hosts)), Dst: netip.MustParseAddr(pick(rng, hosts)),
		Service: pick(rng, services),
	}
}

// randomObjects also returns how many ports are published, from 8000 up.
func randomObjects(rng *rand.Rand) (objects []string, published int) {
	return randomObjectsWithOverlaps(rng, false)
}

// dnatOriginal is the original destination and service of a dnat rule of the
// random configuration, so that a later rule can reuse them and overlap.
type dnatOriginal struct {
	service, dest string
}

func randomObjectsWithOverlaps(rng *rand.Rand, overlaps bool) (objects []string, published int) {
	prior := map[string][]dnatOriginal{} // incoming side -> enabled dnat rules so far
	o := configtest.Object
	// Mostly the network with the server; sometimes a smaller, a larger or another one.
	dmz := []string{`"10.0.3.1/24"`, `"10.0.3.1/24"`, `"10.0.3.1/24"`, `"10.0.3.1/24", "198.51.100.1/24"`, `"10.0.3.1/27"`, `"10.0.4.1/24"`}
	access := []string{"[]", "[ping]", "[https]", "[https, ping]"}
	// Sometimes the servers are in the Zone inside, so that its built-in rule and the
	// published ports meet.
	zones := pick(rng, [][2]string{{"lan2", "dmz"}, {"dmz", "lan2"}})
	dhcp := pick(rng, []string{"", `, systemServices: {dhcp: {lan1: {range: {start: 10.0.1.100, end: 10.0.1.200}, dnsServers: [9.9.9.9]}}}`})
	objects = []string{
		o("System", "system", fmt.Sprintf(`{hostname: fw, admin: {%s}%s}`, pick(rng, []string{"", "trustedHosts: [a1]", "httpsPort: 444"}), dhcp)),
		o("Interface", "lan1", fmt.Sprintf(`{type: physical, device: eth1, allowAccess: %s, ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`, pick(rng, access))),
		o("Interface", "lan2", fmt.Sprintf(`{type: physical, device: eth2, allowAccess: %s, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`, pick(rng, access))),
		o("Interface", "dmz", fmt.Sprintf(`{type: physical, device: eth3, ipv4: {mode: static, addresses: [%s]}}`, pick(rng, dmz))),
		o("Interface", "wan", `{type: physical, device: eth4, ipv4: {mode: static, addresses: ["203.0.113.2/24"], gateway: 203.0.113.1}}`),
		o("Zone", "inside", fmt.Sprintf(`{interfaces: [lan1, %s], intraZoneTraffic: %s}`, zones[0], pick(rng, []string{"allow", "deny"}))),
		o("Zone", "servers", fmt.Sprintf(`{interfaces: [%s]}`, zones[1])),
		o("Address", "a1", `{subnet: 10.0.1.10/32}`),
		o("Address", "a2", `{range: {start: 10.0.1.11, end: 10.0.2.10}}`),
		o("Address", "a3", `{subnet: 10.0.0.0/8}`),
		o("Address", "a4", `{subnet: 10.0.3.0/24}`),
		o("Address", "a5", `{subnet: 198.51.100.0/24}`),
		o("Address", "a6", `{subnet: "2001:db8::/32"}`),
		o("Address", "server", `{subnet: 10.0.3.20/32}`),
		o("Address", "vip", `{subnet: 203.0.113.50/32}`),
		o("AddressGroup", "g1", `{members: [a1, a5]}`),
		o("AddressGroup", "g2", `{members: [a4, a6]}`),
		o("Service", "web", `{protocols: [{protocol: tcp, port: 80}, {protocol: tcp, port: 443}]}`),
		o("Service", "dns", `{protocols: [{protocol: udp, port: 53}, {protocol: tcp, port: 53}]}`),
		o("Service", "high", `{protocols: [{protocol: udp, port: "1024-65535"}, {protocol: tcp, port: "1024-65535"}]}`),
		o("Service", "sctp", `{protocols: [{protocol: sctp, port: 5060}]}`),
		o("Service", "gre", `{protocols: [{protocol: ip, protocolNumber: 47}]}`),
		o("Service", "proto0", `{protocols: [{protocol: ip, protocolNumber: 0}]}`),
		o("Service", "ping", `{protocols: [{protocol: icmp, icmpType: 8}, {protocol: icmpv6, icmpType: 128}]}`),
		o("Service", "frag", `{protocols: [{protocol: icmp, icmpType: 3, icmpCode: 4}]}`),
		o("Service", "pong", `{protocols: [{protocol: icmp, icmpType: 0}]}`),
		o("Service", "ping6", `{protocols: [{protocol: icmpv6, icmpType: 128}]}`),
		o("ServiceGroup", "sg", `{members: [web, ping, sctp]}`),
	}
	addresses := []string{"any", "any", "any", "any", "any6", "a1", "a2", "a3", "a4", "a5", "a6", "g1", "g2", "server"}
	services := []string{"any", "any", "any", "any", "web", "dns", "high", "sctp", "gre", "proto0", "ping", "pong", "frag", "ping6", "sg"}
	list := func(from []string) string {
		names := []string{pick(rng, from)}
		if other := pick(rng, from); rng.IntN(3) == 0 && other != names[0] {
			names = append(names, other)
		}
		return "[" + strings.Join(names, ", ") + "]"
	}
	ends := []string{"lan1", "lan2", "dmz", "wan", "inside", "servers"}
	for _, from := range ends {
		for _, to := range ends {
			if from == to || rng.IntN(3) == 0 {
				continue
			}
			var rules []string
			for i := range rng.IntN(9) {
				enabled := rng.IntN(6) != 0
				if (to == "dmz" || to == "servers") && rng.IntN(3) == 0 {
					translated := pick(rng, []string{"p80", "p444"})
					dest := pick(rng, []string{"", ", translateDestinationFrom: [vip]"})
					service := fmt.Sprintf("pub%d", published)
					// Every published port is used once, or the translation would be
					// ambiguous. With overlaps, sometimes reuse an earlier dnat rule
					// of the same incoming side, so that the Validator must reject it.
					if overlaps && enabled && len(prior[from]) > 0 && rng.IntN(2) == 0 {
						p := pick(rng, prior[from])
						service, dest = p.service, p.dest
					} else {
						objects = append(objects, o("Service", service, fmt.Sprintf(`{protocols: [{protocol: tcp, port: %d}]}`, 8000+published)))
						published++
						if overlaps && enabled {
							prior[from] = append(prior[from], dnatOriginal{service: service, dest: dest})
						}
					}
					rules = append(rules, fmt.Sprintf(`{name: r%d, enabled: %v, source: %s, destination: [server], service: [%s], action: accept, nat: {type: dnat, translateServiceFrom: %s%s}}`,
						i, enabled, list(addresses), translated, service, dest))
					continue
				}
				rules = append(rules, fmt.Sprintf(`{name: r%d, enabled: %v, source: %s, destination: %s, service: %s, action: %s}`,
					i, enabled, list(addresses), list(addresses), list(services),
					pick(rng, []string{"accept", "accept", "drop", "drop", "accept, nat: {type: snat}", "accept, nat: {type: snat, translateSourceTo: vip}"})))
			}
			objects = append(objects, o("RuleSet", from+"-"+to, fmt.Sprintf(`{from: %s, to: %s, rules: [%s]}`, from, to, strings.Join(rules, ", "))))
		}
	}
	return append(objects,
		o("Service", "p80", `{protocols: [{protocol: tcp, port: 80}]}`),
		o("Service", "p444", `{protocols: [{protocol: tcp, port: 444}]}`)), published
}
