package classify

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

// TestFirstMatchSemantics verifies R-014.4 first-match ordering.
// Verifies-part: R-014.4
func TestFirstMatchSemantics(t *testing.T) {
	p10 := netip.MustParsePrefix("10.0.0.0/8")
	p101 := netip.MustParsePrefix("10.1.0.0/16")

	pkt := Packet{
		InIf: 1, OutIf: 2,
		Src: IPv4Mapped(10, 1, 2, 3), Dst: IPv4Mapped(192, 0, 2, 10),
		Proto: ProtoTCP, Dport: 443,
	}

	// Drop then Accept -> Drop (rule 0).
	rs1 := []RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []Rule{
			{Name: "deny-sub", Src: []netip.Prefix{p101}, Action: ActionDrop},
			{Name: "allow-all", Src: []netip.Prefix{p10}, Action: ActionAccept},
		},
	}}
	c1, err := Compile(rs1)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	vRef := ReferenceClassify(rs1, pkt)
	vBM := c1.Classify(pkt)
	if vRef != vBM || vBM.Action != ActionDrop || vBM.RuleIdx != 0 || vBM.DropReason != DropPolicyDrop {
		t.Fatalf("drop-then-accept: ref=%+v bm=%+v", vRef, vBM)
	}

	// Reverse order: Accept then Drop -> Accept (rule 0).
	rs2 := []RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []Rule{
			{Name: "allow-all", Src: []netip.Prefix{p10}, Action: ActionAccept},
			{Name: "deny-sub", Src: []netip.Prefix{p101}, Action: ActionDrop},
		},
	}}
	c2, err := Compile(rs2)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	vRef = ReferenceClassify(rs2, pkt)
	vBM = c2.Classify(pkt)
	if vRef != vBM || vBM.Action != ActionAccept || vBM.RuleIdx != 0 {
		t.Fatalf("accept-then-drop: ref=%+v bm=%+v", vRef, vBM)
	}
}

// TestZoneSpecificityOrder verifies R-046.1 evaluation order.
// Verifies-part: R-046.1
func TestZoneSpecificityOrder(t *testing.T) {
	applicable := []ScopedRuleSet{
		{Name: "zone-zone", InSpecific: false, OutSpecific: false, Rules: []Rule{{Name: "zz", Action: ActionDrop}}},
		{Name: "zone-if", InSpecific: false, OutSpecific: true, Rules: []Rule{{Name: "zi", Action: ActionAccept}}},
		{Name: "if-zone", InSpecific: true, OutSpecific: false, Rules: []Rule{{Name: "iz", Action: ActionDrop}}},
		{Name: "if-if", InSpecific: true, OutSpecific: true, Rules: []Rule{{Name: "ii", Action: ActionAccept}}},
	}
	eff := ExpandEffectiveRules(applicable)
	want := []string{"ii", "iz", "zi", "zz"}
	if len(eff) != len(want) {
		t.Fatalf("len=%d, want %d", len(eff), len(want))
	}
	for i, w := range want {
		if eff[i].Name != w {
			t.Errorf("eff[%d] = %q, want %q", i, eff[i].Name, w)
		}
	}
}

func TestEmptyAndMissingRuleSet(t *testing.T) {
	rs := []RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: nil}}
	c, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	vEmpty := c.Classify(Packet{InIf: 1, OutIf: 2, Src: IPv4Mapped(10, 0, 0, 1), Dst: IPv4Mapped(10, 0, 0, 2), Proto: ProtoTCP, Dport: 80})
	if vEmpty.Action != ActionDrop || vEmpty.Matched || vEmpty.DropReason != DropDefaultDeny {
		t.Fatalf("empty ruleset: %+v", vEmpty)
	}

	vMiss := c.Classify(Packet{InIf: 9, OutIf: 8, Src: IPv4Mapped(10, 0, 0, 1), Dst: IPv4Mapped(10, 0, 0, 2), Proto: ProtoTCP, Dport: 80})
	if vMiss.Action != ActionDrop || vMiss.Matched || vMiss.DropReason != DropNoRuleset {
		t.Fatalf("missing ruleset: %+v", vMiss)
	}
}

func TestDNATMaskPostTranslation(t *testing.T) {
	rs := []RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []Rule{
			{Name: "web-dnat", Dst: []netip.Prefix{netip.MustParsePrefix("10.0.1.50/32")}, Services: []ServiceEntry{{Proto: ProtoTCP, Ports: []PortRange{{80, 80}}}}, Action: ActionAccept, IsDNAT: true},
			{Name: "deny-direct", Dst: []netip.Prefix{netip.MustParsePrefix("10.0.1.50/32")}, Action: ActionDrop},
		},
	}}
	c, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Direct packet to internal address (not DNAT'd) must skip rule 0 and hit rule 1 (drop).
	direct := Packet{InIf: 1, OutIf: 2, Src: IPv4Mapped(198, 51, 100, 1), Dst: IPv4Mapped(10, 0, 1, 50), Proto: ProtoTCP, Dport: 80}
	if v := c.Classify(direct); v != ReferenceClassify(rs, direct) || v.Action != ActionDrop || v.RuleIdx != 1 {
		t.Fatalf("direct packet: got %+v", v)
	}

	// DNAT'd packet with candidate rule_idx == 0 matches rule 0 (accept).
	dnat := direct
	dnat.IsDNAT = true
	dnat.DNATRuleIdx = 0
	if v := c.Classify(dnat); v != ReferenceClassify(rs, dnat) || v.Action != ActionAccept || v.RuleIdx != 0 {
		t.Fatalf("dnat packet: got %+v", v)
	}
}

func TestCompileRejectsServices(t *testing.T) {
	for name, s := range map[string]ServiceEntry{
		"GRE with a port":          {Proto: 47, Ports: []PortRange{{Min: 1, Max: 1}}},
		"every protocol, one port": {Proto: ProtoAny, Ports: []PortRange{{Min: 80, Max: 80}}},
		"not a protocol number":    {Proto: 300},
	} {
		if _, err := Compile([]RuleSet{{InIf: 1, OutIf: 2, Rules: []Rule{{Services: []ServiceEntry{s}}}}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestBitmapVsReferenceRandom runs 100,000 random packets in CI-fast to verify
// exact equivalence between the compiled bitmap tables and the reference oracle.
func TestBitmapVsReferenceRandom(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99)) // #nosec G404 -- deterministic PRNG for fuzz equivalence test
	rs := GenerateRandomRuleSets(rng, 4, 48)
	c, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for i := range 100_000 {
		pkt := GenerateRandomPacket(rng, rs)
		got := c.Classify(pkt)
		want := ReferenceClassify(rs, pkt)
		if got != want {
			t.Fatalf("mismatch at packet %d (%+v): compiled=%+v, ref=%+v", i, pkt, got, want)
		}
	}
}

// GenerateRandomRuleSets builds deterministic pseudo-random RuleSets exercising
// nested CIDRs, port ranges, multi-protocol services, DNAT masks and actions.
func GenerateRandomRuleSets(rng *rand.Rand, nRulesets, maxRules int) []RuleSet {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("10.1.2.0/24"),
		netip.MustParsePrefix("10.1.2.3/32"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	portSets := []PortRange{
		{22, 22}, {53, 53}, {80, 80}, {443, 443}, {8000, 8080}, {1024, 65535},
	}
	protos := []uint16{ProtoTCP, ProtoUDP, ProtoICMP, ProtoSCTP, 47, 50, 0, 255}

	out := make([]RuleSet, nRulesets)
	for i := range nRulesets {
		nRules := rng.IntN(maxRules + 1)
		rules := make([]Rule, nRules)
		for j := range nRules {
			var src, dst []netip.Prefix
			if rng.IntN(3) != 0 {
				src = []netip.Prefix{prefixes[rng.IntN(len(prefixes))]}
			}
			if rng.IntN(3) != 0 {
				dst = []netip.Prefix{prefixes[rng.IntN(len(prefixes))]}
			}
			var svcs []ServiceEntry
			if rng.IntN(3) != 0 {
				p := protos[rng.IntN(len(protos))]
				var pr []PortRange
				switch {
				case rng.IntN(3) == 0 || !HasPorts(p):
				case p == ProtoICMP:
					pr = []PortRange{ICMPType(uint8(rng.IntN(16)))} // #nosec G115 -- 0..15
				default:
					pr = []PortRange{portSets[rng.IntN(len(portSets))]}
				}
				svcs = []ServiceEntry{{Proto: p, Ports: pr}}
			}
			act := ActionDrop
			if rng.IntN(2) == 0 {
				act = ActionAccept
			}
			rules[j] = Rule{
				Src:      src,
				Dst:      dst,
				Services: svcs,
				Action:   act,
				IsDNAT:   rng.IntN(8) == 0,
			}
		}
		out[i] = RuleSet{
			ID:    uint16(i),      // #nosec G115 -- small test count
			InIf:  uint16(i + 1),  // #nosec G115 -- small test count
			OutIf: uint16(i + 10), // #nosec G115 -- small test count
			Rules: rules,
		}
	}
	return out
}

// GenerateRandomPacket builds a random packet covering hit and miss cases.
func GenerateRandomPacket(rng *rand.Rand, rulesets []RuleSet) Packet {
	addrs := [][4]byte{
		{10, 1, 2, 3}, {10, 1, 2, 99}, {10, 1, 9, 1}, {10, 99, 0, 1},
		{192, 168, 1, 10}, {192, 168, 9, 1}, {172, 20, 1, 1}, {198, 51, 100, 42}, {203, 0, 113, 7},
	}
	ports := []uint16{0, 8, 22, 53, 80, 443, 8050, 50000}
	protos := []uint8{ProtoTCP, ProtoUDP, ProtoICMP, ProtoSCTP, 47, 50, 0, 255, 2, 89}

	var inIf, outIf uint16
	var maxRules int
	if len(rulesets) > 0 && rng.IntN(10) != 0 {
		rs := rulesets[rng.IntN(len(rulesets))]
		inIf, outIf = rs.InIf, rs.OutIf
		maxRules = len(rs.Rules)
	} else {
		inIf, outIf = 99, 98 // missing ruleset
	}

	s := addrs[rng.IntN(len(addrs))]
	d := addrs[rng.IntN(len(addrs))]
	proto := protos[rng.IntN(len(protos))]
	dport := ports[rng.IntN(len(ports))]
	if proto == ProtoICMP {
		dport = ICMPPort(uint8(rng.IntN(16)), uint8(rng.IntN(4))) // #nosec G115 -- 0..15
	}

	isDNAT := false
	var dnatIdx uint16
	if maxRules > 0 && rng.IntN(6) == 0 {
		isDNAT = true
		dnatIdx = uint16(rng.IntN(maxRules)) // #nosec G115 -- maxRules <= 1024
	}

	return Packet{
		InIf: inIf, OutIf: outIf,
		Src: IPv4Mapped(s[0], s[1], s[2], s[3]), Dst: IPv4Mapped(d[0], d[1], d[2], d[3]),
		Proto: proto, Dport: dport,
		IsDNAT: isDNAT, DNATRuleIdx: dnatIdx,
	}
}
