package classify

import "net/netip"

// ReferenceClassify evaluates pkt against rulesets using a direct linear scan
// (first-match semantics, R-014.4). It is the ground-truth oracle for suite S3
// fuzz equivalence against the eBPF bit-vector classifier.
func ReferenceClassify(rulesets []RuleSet, pkt Packet) Verdict {
	var rs *RuleSet
	for i := range rulesets {
		if rulesets[i].InIf == pkt.InIf && rulesets[i].OutIf == pkt.OutIf {
			rs = &rulesets[i]
			break
		}
	}
	if rs == nil {
		return Verdict{Action: ActionDrop, DropReason: DropNoRuleset}
	}

	srcAddr := netip.AddrFrom16(pkt.Src)
	dstAddr := netip.AddrFrom16(pkt.Dst)

	for idx, r := range rs.Rules {
		// ADR-0021: a dnat/both Policy matches only packets translated by that candidate.
		if r.IsDNAT && (!pkt.IsDNAT || int(pkt.DNATRuleIdx) != idx) {
			continue
		}
		if !matchPrefixes(r.Src, srcAddr) {
			continue
		}
		if !matchPrefixes(r.Dst, dstAddr) {
			continue
		}
		if !matchServices(r.Services, uint16(pkt.Proto), pkt.Dport) {
			continue
		}
		v := Verdict{
			Action:    r.Action,
			Matched:   true,
			RulesetID: rs.ID,
			RuleIdx:   uint16(idx), // #nosec G115 -- idx < MaxRulesPerRuleset (1024)
		}
		if r.Action == ActionDrop {
			v.DropReason = DropPolicyDrop
		}
		return v
	}

	return Verdict{
		Action:     ActionDrop,
		RulesetID:  rs.ID,
		DropReason: DropDefaultDeny,
	}
}

func matchPrefixes(prefixes []netip.Prefix, addr netip.Addr) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if IPv4Prefix(p).Contains(addr) {
			return true
		}
	}
	return false
}

func matchServices(svcs []ServiceEntry, proto, dport uint16) bool {
	if len(svcs) == 0 {
		return true
	}
	for _, s := range svcs {
		if s.Proto == ProtoAny {
			return true
		}
		if s.Proto != proto {
			continue
		}
		if len(s.Ports) == 0 {
			return true
		}
		for _, pr := range s.Ports {
			if dport >= pr.Min && dport <= pr.Max {
				return true
			}
		}
	}
	return false
}
