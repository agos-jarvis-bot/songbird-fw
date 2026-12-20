package classify

import (
	"fmt"
	"math/bits"
	"net/netip"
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
	PortClassICMP [256]uint16
	OtherClass    uint16 // class for non-TCP/UDP/ICMP protocols (only ProtoAny rules)
	NumClasses    uint16
	SvcBitmap     map[uint32]Bitmap // key = uint32(rulesetID)*MaxPortClasses + uint32(class)
	DNATMask      map[uint16]Bitmap
	RuleAction    map[uint16]Bitmap // bit i == 1 => ActionAccept
	NumRules      map[uint16]uint16
	CounterBase   map[uint16]uint32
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

	// 1. Collect port/type split points for global equivalence classes.
	tcpCuts := make(map[int]struct{})
	udpCuts := make(map[int]struct{})
	icmpCuts := make(map[int]struct{})
	tcpCuts[0] = struct{}{}
	tcpCuts[65536] = struct{}{}
	udpCuts[0] = struct{}{}
	udpCuts[65536] = struct{}{}
	icmpCuts[0] = struct{}{}
	icmpCuts[256] = struct{}{}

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
				switch s.Proto {
				case ProtoTCP:
					for _, pr := range s.Ports {
						tcpCuts[int(pr.Min)] = struct{}{}
						tcpCuts[int(pr.Max)+1] = struct{}{}
					}
				case ProtoUDP:
					for _, pr := range s.Ports {
						udpCuts[int(pr.Min)] = struct{}{}
						udpCuts[int(pr.Max)+1] = struct{}{}
					}
				case ProtoICMP:
					for _, pr := range s.Ports {
						lo := min(int(pr.Min), 255)
						hi := min(int(pr.Max), 255)
						icmpCuts[lo] = struct{}{}
						icmpCuts[hi+1] = struct{}{}
					}
				}
			}
		}
	}

	// Assign class IDs:
	//   class 0 = OtherClass (non-TCP/UDP/ICMP protocols, matches ProtoAny only)
	//   then TCP intervals, UDP intervals, ICMP intervals.
	c.OtherClass = 0
	nextClass := uint16(1)

	type interval struct {
		proto uint8
		lo    int
		hi    int // inclusive
		class uint16
	}
	var intervals []interval

	addIntervals := func(proto uint8, cuts map[int]struct{}, table []uint16) error {
		pts := make([]int, 0, len(cuts))
		for p := range cuts {
			pts = append(pts, p)
		}
		sort.Ints(pts)
		for i := 0; i+1 < len(pts); i++ {
			if int(nextClass) >= MaxPortClasses {
				return fmt.Errorf("port equivalence classes exceed %d", MaxPortClasses)
			}
			cls := nextClass
			nextClass++
			lo, hi := pts[i], pts[i+1]-1
			for p := lo; p <= hi; p++ {
				table[p] = cls
			}
			intervals = append(intervals, interval{proto: proto, lo: lo, hi: hi, class: cls})
		}
		return nil
	}

	if err := addIntervals(ProtoTCP, tcpCuts, c.PortClassTCP[:]); err != nil {
		return nil, err
	}
	if err := addIntervals(ProtoUDP, udpCuts, c.PortClassUDP[:]); err != nil {
		return nil, err
	}
	if err := addIntervals(ProtoICMP, icmpCuts, c.PortClassICMP[:]); err != nil {
		return nil, err
	}
	c.NumClasses = nextClass

	// 2. For each RuleSet, build LPM folded bitmaps, svc_bitmap, dnat_mask and rule_action.
	for _, rs := range rulesets {
		var dnatMask, ruleAction Bitmap
		srcOwn := map[netip.Prefix]Bitmap{AnyPrefix: {}}
		dstOwn := map[netip.Prefix]Bitmap{AnyPrefix: {}}

		// OtherClass (0) bitmap for this ruleset.
		var otherBM Bitmap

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

			// Services: check each class interval + OtherClass.
			if matchServices(r.Services, 255, 0) {
				otherBM.Set(idx)
			}
			for _, iv := range intervals {
				if matchServices(r.Services, iv.proto, uint16(iv.lo)) { // #nosec G115 -- iv.lo <= 65535
					key := uint32(rs.ID)*MaxPortClasses + uint32(iv.class)
					bm := c.SvcBitmap[key]
					bm.Set(idx)
					c.SvcBitmap[key] = bm
				}
			}
		}

		c.SvcBitmap[uint32(rs.ID)*MaxPortClasses+uint32(c.OtherClass)] = otherBM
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

	cls := c.OtherClass
	switch pkt.Proto {
	case ProtoTCP:
		cls = c.PortClassTCP[pkt.Dport]
	case ProtoUDP:
		cls = c.PortClassUDP[pkt.Dport]
	case ProtoICMP:
		if pkt.Dport < 256 {
			cls = c.PortClassICMP[pkt.Dport]
		}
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
