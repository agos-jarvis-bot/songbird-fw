// Package classifytest has test cases shared by the unit tests of classify and the
// tests of the BPF classifier (suite S3).
package classifytest

import "github.com/songbird-fw/songbird-fw/internal/compile/classify"

// ProtocolCase is one Service and one packet.
type ProtocolCase struct {
	Name    string
	Service classify.ServiceEntry
	Packet  classify.Packet
	Match   bool // the Service matches the packet
}

// RuleSets has one rule with the Service, and after a drop rule "accept any".
func (c ProtocolCase) RuleSets(first classify.Action) []classify.RuleSet {
	rules := []classify.Rule{{Name: "first", Services: []classify.ServiceEntry{c.Service}, Action: first}}
	if first == classify.ActionDrop {
		rules = append(rules, classify.Rule{Name: "any", Action: classify.ActionAccept})
	}
	return []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: rules}}
}

// Want is the verdict of RuleSets(first).
func (c ProtocolCase) Want(first classify.Action) classify.Action {
	if c.Match == (first == classify.ActionAccept) {
		return classify.ActionAccept
	}
	return classify.ActionDrop
}

// ProtocolCases covers protocols with ports, ICMP types and codes, and protocols
// that have neither.
func ProtocolCases() []ProtocolCase {
	packet := func(proto uint8, dport uint16) classify.Packet {
		return classify.Packet{
			InIf: 1, OutIf: 2, Proto: proto, Dport: dport,
			Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2),
		}
	}
	port := func(p uint16) []classify.PortRange { return []classify.PortRange{{Min: p, Max: p}} }
	fragNeeded := classify.ServiceEntry{Proto: classify.ProtoICMP, Ports: port(classify.ICMPPort(3, 4))}
	return []ProtocolCase{
		{"GRE", classify.ServiceEntry{Proto: 47}, packet(47, 0), true},
		{"GRE rule, ESP packet", classify.ServiceEntry{Proto: 47}, packet(50, 0), false},
		{"GRE rule, TCP packet", classify.ServiceEntry{Proto: 47}, packet(classify.ProtoTCP, 47), false},
		{"SCTP port", classify.ServiceEntry{Proto: classify.ProtoSCTP, Ports: port(5060)}, packet(classify.ProtoSCTP, 5060), true},
		{"SCTP rule, other port", classify.ServiceEntry{Proto: classify.ProtoSCTP, Ports: port(5060)}, packet(classify.ProtoSCTP, 5061), false},
		{"SCTP rule, TCP packet", classify.ServiceEntry{Proto: classify.ProtoSCTP, Ports: port(5060)}, packet(classify.ProtoTCP, 5060), false},
		{"SCTP, every port", classify.ServiceEntry{Proto: classify.ProtoSCTP}, packet(classify.ProtoSCTP, 1), true},
		{"ICMP type, code 0", classify.ServiceEntry{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(3)}}, packet(classify.ProtoICMP, classify.ICMPPort(3, 0)), true},
		{"ICMP type, code 13", classify.ServiceEntry{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(3)}}, packet(classify.ProtoICMP, classify.ICMPPort(3, 13)), true},
		{"ICMP rule, other type", classify.ServiceEntry{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(3)}}, packet(classify.ProtoICMP, classify.ICMPPort(4, 0)), false},
		{"ICMP type and code", fragNeeded, packet(classify.ProtoICMP, classify.ICMPPort(3, 4)), true},
		{"ICMP rule, other code", fragNeeded, packet(classify.ProtoICMP, classify.ICMPPort(3, 1)), false},
		{"protocol 0", classify.ServiceEntry{Proto: 0}, packet(0, 0), true},
		{"rule for protocol 0, TCP packet", classify.ServiceEntry{Proto: 0}, packet(classify.ProtoTCP, 80), false},
		{"rule for protocol 0, GRE packet", classify.ServiceEntry{Proto: 0}, packet(47, 0), false},
		{"protocol 255", classify.ServiceEntry{Proto: 255}, packet(255, 0), true},
		{"rule for protocol 255, GRE packet", classify.ServiceEntry{Proto: 255}, packet(47, 0), false},
		{"TCP as a protocol number", classify.ServiceEntry{Proto: classify.ProtoTCP}, packet(classify.ProtoTCP, 8080), true},
		{"every protocol, GRE packet", classify.ServiceEntry{Proto: classify.ProtoAny}, packet(47, 0), true},
		{"every protocol, SCTP packet", classify.ServiceEntry{Proto: classify.ProtoAny}, packet(classify.ProtoSCTP, 9), true},
	}
}
