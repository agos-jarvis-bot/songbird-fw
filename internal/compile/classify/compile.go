package classify

import (
	"fmt"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
)

// LPMEntry is one folded entry for the `lpm_policy` LPM_TRIE map.
// Dir is 0 for source prefixes and 1 for destination prefixes.
type LPMEntry struct {
	RulesetID uint16
	Dir       uint8 // 0 = src, 1 = dst
	Prefix    netip.Prefix
	Bitmap    Bitmap
}

// Compiled holds the compiled bit-vector classifier tables for one generation,
// ready to load into eBPF maps (or evaluate in Go for fast unit verification).
type Compiled struct {
	RulesetByPair map[[2]uint16]uint16
	LPM           []LPMEntry
	PortClassTCP  [65536]uint16
	PortClassUDP  [65536]uint16
	PortClassSCTP [65536]uint16
	PortClassICMP [65536]uint16 // index: ICMPPort
	ProtoClass    [256]uint16   // protocols without ports; index: protocol number
	NumClasses    uint16
	SvcBitmap     map[uint32]Bitmap // key = uint32(rulesetID)*MaxPortClasses + uint32(class)
	DNATMask      map[uint16]Bitmap
	RuleAction    map[uint16]Bitmap // bit i == 1 => ActionAccept
	NumRules      map[uint16]uint16
	CounterBase   map[uint16]uint32
}

// portTable is the class table of one protocol while it is built.
type portTable struct {
	proto uint16
	cuts  map[int]struct{} // first port of every interval, and 65536
	class []uint16
}

// Compile turns effective RuleSets into the bit-vector classifier tables
// described in docs/detailed-design/data-plane.md §7.
func Compile(rulesets []RuleSet) (*Compiled, error) {
	if len(rulesets) > MaxRulesets {
		return nil, fmt.Errorf("too many rulesets: %d > %d", len(rulesets), MaxRulesets)
	}

	c := &Compiled{
		RulesetByPair: make(map[[2]uint16]uint16, len(rulesets)),
		SvcBitmap:     make(map[uint32]Bitmap),
		DNATMask:      make(map[uint16]Bitmap, len(rulesets)),
		RuleAction:    make(map[uint16]Bitmap, len(rulesets)),
		NumRules:      make(map[uint16]uint16, len(rulesets)),
		CounterBase:   make(map[uint16]uint32, len(rulesets)),
	}

	// 1. Collect the split points of the ports, and the protocols without ports that
	// a rule names, for global equivalence classes.
	tables := []*portTable{
		{proto: ProtoTCP, class: c.PortClassTCP[:]},
		{proto: ProtoUDP, class: c.PortClassUDP[:]},
		{proto: ProtoSCTP, class: c.PortClassSCTP[:]},
		{proto: ProtoICMP, class: c.PortClassICMP[:]},
	}
	for _, t := range tables {
		t.cuts = map[int]struct{}{0: {}, 65536: {}}
	}
	named := map[uint16]struct{}{}

	var totalEffective uint32
	for _, rs := range rulesets {
		if int(rs.ID) >= MaxRulesets {
			return nil, fmt.Errorf("ruleset_id %d >= %d", rs.ID, MaxRulesets)
		}
		if len(rs.Rules) > MaxRulesPerRuleset {
			return nil, fmt.Errorf("ruleset %d has %d rules > %d", rs.ID, len(rs.Rules), MaxRulesPerRuleset)
		}
		c.RulesetByPair[[2]uint16{rs.InIf, rs.OutIf}] = rs.ID
		c.NumRules[rs.ID] = uint16(len(rs.Rules)) // #nosec G115 -- checked <= 1024
		c.CounterBase[rs.ID] = totalEffective
		totalEffective += uint32(len(rs.Rules)) // #nosec G115 -- checked <= 1024

		for _, r := range rs.Rules {
			for _, s := range r.Services {
				if s.Proto > ProtoAny {
					return nil, fmt.Errorf("ruleset %d: %d is not an IP protocol", rs.ID, s.Proto)
				}
				if !HasPorts(s.Proto) {
					if len(s.Ports) > 0 {
						return nil, fmt.Errorf("ruleset %d: protocol %d has no ports", rs.ID, s.Proto)
					}
					if s.Proto != ProtoAny {
						named[s.Proto] = struct{}{}
					}
					continue
				}
				for _, t := range tables {
					if t.proto != s.Proto {
						continue
					}
					for _, pr := range s.Ports {
						t.cuts[int(pr.Min)] = struct{}{}
						t.cuts[int(pr.Max)+1] = struct{}{}
					}
				}
			}
		}
	}

	// Class 0 is never assigned: the kernel uses it when a table is missing, and no
	// rule may match then. Then one class per interval of ports, one per named
	// protocol, and one for all the protocols that no rule names.
	type service struct {
		proto uint16 // unnamed for the protocols that no rule names
		port  uint16 // any port of the interval
		class uint16
	}
	const unnamed = ProtoAny + 1 // equal to no ServiceEntry, so only ProtoAny matches it
	var services []service
	nextClass := uint16(1)
	add := func(proto, port uint16) (uint16, error) {
		if int(nextClass) >= MaxPortClasses {
			return 0, fmt.Errorf("port equivalence classes exceed %d", MaxPortClasses)
		}
		class := nextClass
		nextClass++
		services = append(services, service{proto: proto, port: port, class: class})
		return class, nil
	}
	for _, t := range tables {
		pts := slices.Sorted(maps.Keys(t.cuts))
		for i := 0; i+1 < len(pts); i++ {
			class, err := add(t.proto, uint16(pts[i])) // #nosec G115 -- below 65536
			if err != nil {
				return nil, err
			}
			for p := pts[i]; p < pts[i+1]; p++ {
				t.class[p] = class
			}
		}
	}
	other, err := add(unnamed, 0)
	if err != nil {
		return nil, err
	}
	for p := range c.ProtoClass {
		c.ProtoClass[p] = other
	}
	for _, p := range slices.Sorted(maps.Keys(named)) {
		class, err := add(p, 0)
		if err != nil {
			return nil, err
		}
		c.ProtoClass[p] = class
	}
	c.NumClasses = nextClass

	// 2. For each RuleSet, build LPM folded bitmaps, svc_bitmap, dnat_mask and rule_action.
	for _, rs := range rulesets {
		var dnatMask, ruleAction Bitmap
		srcOwn := map[netip.Prefix]Bitmap{AnyPrefix: {}}
		dstOwn := map[netip.Prefix]Bitmap{AnyPrefix: {}}

		for idx, r := range rs.Rules {
			if r.IsDNAT {
				dnatMask.Set(idx)
			}
			if r.Action == ActionAccept {
				ruleAction.Set(idx)
			}

			// Src prefixes.
			if len(r.Src) == 0 {
				bm := srcOwn[AnyPrefix]
				bm.Set(idx)
				srcOwn[AnyPrefix] = bm
			} else {
				for _, p := range r.Src {
					mp := IPv4Prefix(p)
					bm := srcOwn[mp]
					bm.Set(idx)
					srcOwn[mp] = bm
				}
			}

			// Dst prefixes.
			if len(r.Dst) == 0 {
				bm := dstOwn[AnyPrefix]
				bm.Set(idx)
				dstOwn[AnyPrefix] = bm
			} else {
				for _, p := range r.Dst {
					mp := IPv4Prefix(p)
					bm := dstOwn[mp]
					bm.Set(idx)
					dstOwn[mp] = bm
				}
			}

			// Services: one packet stands for each class.
			for _, sv := range services {
				if matchServices(r.Services, sv.proto, sv.port) {
					key := uint32(rs.ID)*MaxPortClasses + uint32(sv.class)
					bm := c.SvcBitmap[key]
					bm.Set(idx)
					c.SvcBitmap[key] = bm
				}
			}
		}

		c.DNATMask[rs.ID] = dnatMask
		c.RuleAction[rs.ID] = ruleAction

		c.LPM = append(c.LPM, foldLPM(rs.ID, 0, srcOwn)...)
		c.LPM = append(c.LPM, foldLPM(rs.ID, 1, dstOwn)...)
	}

	return c, nil
}

// foldLPM computes for every prefix P the union of own bitmaps of P and all
// ancestor prefixes containing P (detailed-design/data-plane.md §7).
func foldLPM(rulesetID uint16, dir uint8, own map[netip.Prefix]Bitmap) []LPMEntry {
	prefixes := make([]netip.Prefix, 0, len(own))
	for p := range own {
		prefixes = append(prefixes, p)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Compare(prefixes[j].Addr()) < 0
	})

	out := make([]LPMEntry, 0, len(prefixes))
	for _, p := range prefixes {
		var folded Bitmap
		for _, anc := range prefixes {
			if anc.Bits() > p.Bits() {
				break
			}
			if anc.Contains(p.Addr()) {
				folded.Or(own[anc])
			}
		}
		out = append(out, LPMEntry{
			RulesetID: rulesetID,
			Dir:       dir,
			Prefix:    p,
			Bitmap:    folded,
		})
	}
	return out
}

// Classify evaluates pkt using the compiled bit-vector tables in pure Go.
func (c *Compiled) Classify(pkt Packet) Verdict {
	rsID, ok := c.RulesetByPair[[2]uint16{pkt.InIf, pkt.OutIf}]
	if !ok {
		return Verdict{Action: ActionDrop, DropReason: DropNoRuleset}
	}

	srcBM := c.longestMatch(rsID, 0, netip.AddrFrom16(pkt.Src))
	dstBM := c.longestMatch(rsID, 1, netip.AddrFrom16(pkt.Dst))

	var cls uint16
	switch pkt.Proto {
	case ProtoTCP:
		cls = c.PortClassTCP[pkt.Dport]
	case ProtoUDP:
		cls = c.PortClassUDP[pkt.Dport]
	case ProtoSCTP:
		cls = c.PortClassSCTP[pkt.Dport]
	case ProtoICMP:
		cls = c.PortClassICMP[pkt.Dport]
	default:
		cls = c.ProtoClass[pkt.Proto]
	}
	svcBM := c.SvcBitmap[uint32(rsID)*MaxPortClasses+uint32(cls)]
	dnatMask := c.DNATMask[rsID]

	var match Bitmap
	for w := range BitmapWords {
		allowed := ^dnatMask[w]
		if pkt.IsDNAT && int(pkt.DNATRuleIdx>>6) == w {
			allowed |= 1 << (pkt.DNATRuleIdx & 63)
		}
		match[w] = srcBM[w] & dstBM[w] & svcBM[w] & allowed
	}

	idx := firstSetBit(match)
	if idx < 0 {
		return Verdict{Action: ActionDrop, RulesetID: rsID, DropReason: DropDefaultDeny}
	}

	actBM := c.RuleAction[rsID]
	act := ActionDrop
	reason := DropPolicyDrop
	if actBM.Has(idx) {
		act = ActionAccept
		reason = DropNone
	}
	return Verdict{
		Action:     act,
		Matched:    true,
		RulesetID:  rsID,
		RuleIdx:    uint16(idx), // #nosec G115 -- idx < 1024
		DropReason: reason,
	}
}

func (c *Compiled) longestMatch(rsID uint16, dir uint8, addr netip.Addr) Bitmap {
	bestBits := -1
	var best Bitmap
	for _, e := range c.LPM {
		if e.RulesetID == rsID && e.Dir == dir && e.Prefix.Bits() > bestBits && e.Prefix.Contains(addr) {
			bestBits = e.Prefix.Bits()
			best = e.Bitmap
		}
	}
	return best
}

func firstSetBit(bm Bitmap) int {
	for w := range BitmapWords {
		if bm[w] != 0 {
			return w*64 + bits.TrailingZeros64(bm[w])
		}
	}
	return -1
}
