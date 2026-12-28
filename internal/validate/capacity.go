package validate

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/limits"
)

type capacityIface struct {
	obj  *v1alpha1.Interface
	name string
	up   bool
	zone *v1alpha1.Zone
}

type capacityRS struct {
	rs      *v1alpha1.RuleSet
	index   int
	enabled []int
}

type capacityRuleRef struct {
	rs   *capacityRS
	rule int
}

type capacityList struct {
	from, to     string
	refs         []capacityRuleRef
	builtin      bool
	zone         *v1alpha1.Zone
	contributors []*capacityRS
	counts       map[*capacityRS]int
}

// capacity checks the capacity limits of the Data Plane (DM-36, ADR-0006):
// the length of every effective Policy list, the number of different lists,
// the sum of all effective lists and the DNAT entries after expansion. The
// counts must agree with internal/compile (effectiveLists and Classifier).
func (c *checker) capacity() {
	if len(c.t.RuleSets) == 0 {
		return
	}
	type side struct{ from, to string }

	// Interfaces in file order, as compile's builder sees them.
	ifaces := make([]*capacityIface, 0, len(c.t.Interfaces))
	infoByName := map[string]*capacityIface{}
	parentByName := map[string]*v1alpha1.Interface{}
	for _, i := range c.t.Interfaces {
		parentByName[string(i.Metadata.Name)] = i // compile stores them in a map
	}
	for _, i := range c.t.Interfaces {
		info := &capacityIface{obj: i, name: string(i.Metadata.Name), up: isEnabled(i.Spec.Enabled)}
		if i.Spec.Parent != nil {
			parent := parentByName[string(*i.Spec.Parent)]
			info.up = info.up && parent != nil && isEnabled(parent.Spec.Enabled)
		}
		ifaces = append(ifaces, info)
		if _, seen := infoByName[info.name]; !seen {
			infoByName[info.name] = info
		}
	}
	for _, z := range c.t.Zones {
		for _, member := range z.Spec.Interfaces {
			if info := infoByName[string(member)]; info != nil {
				info.zone = z
			}
		}
	}

	// RuleSets whose references resolve, in tree order; the last RuleSet of a
	// (from, to) pair wins, as in compile's bySide map.
	rsInfos := make([]*capacityRS, 0, len(c.t.RuleSets))
	bySide := map[side]*capacityRS{}
	for index, rs := range c.t.RuleSets {
		from := c.ns[nsNetwork][string(rs.Spec.From)]
		to := c.ns[nsNetwork][string(rs.Spec.To)]
		if from == nil || to == nil || !capacityEndpoint(from) || !capacityEndpoint(to) {
			continue
		}
		ri := &capacityRS{rs: rs, index: index}
		for i := range rs.Spec.Rules {
			if isEnabled(rs.Spec.Rules[i].Enabled) {
				ri.enabled = append(ri.enabled, i)
			}
		}
		rsInfos = append(rsInfos, ri)
		bySide[side{string(rs.Spec.From), string(rs.Spec.To)}] = ri
	}

	// Effective lists of all ordered pairs of up Interfaces, in the order of
	// compile's Pairs(). Pairs with the same rules and built-in rule share a list.
	var lists []*capacityList
	byKey := map[string]int{}
	for _, from := range ifaces {
		for _, to := range ifaces {
			if from == to || !from.up || !to.up {
				continue
			}
			fromNames := []string{from.name}
			if from.zone != nil {
				fromNames = append(fromNames, string(from.zone.Metadata.Name))
			}
			toNames := []string{to.name}
			if to.zone != nil {
				toNames = append(toNames, string(to.zone.Metadata.Name))
			}
			var refs []capacityRuleRef
			var contributors []*capacityRS
			counts := map[*capacityRS]int{}
			for _, fn := range fromNames {
				for _, tn := range toNames {
					ri := bySide[side{fn, tn}]
					if ri == nil || len(ri.enabled) == 0 {
						continue
					}
					contributors = append(contributors, ri)
					counts[ri] += len(ri.enabled)
					for _, idx := range ri.enabled {
						refs = append(refs, capacityRuleRef{ri, idx})
					}
				}
			}
			builtin := from.zone != nil && from.zone == to.zone && capacityZoneAllow(from.zone)
			if len(refs) == 0 && !builtin {
				continue
			}
			key := capacityListKey(refs, builtin)
			if _, found := byKey[key]; found {
				continue
			}
			l := &capacityList{from: from.name, to: to.name, refs: refs, builtin: builtin,
				zone: from.zone, contributors: contributors, counts: counts}
			byKey[key] = len(lists)
			lists = append(lists, l)
		}
	}

	// 1. Rules per effective list.
	for _, l := range lists {
		total := len(l.refs)
		if l.builtin {
			total++
		}
		if total <= limits.RulesPerRuleset {
			continue
		}
		var chosen *capacityRS
		most := -1
		parts := make([]string, 0, len(l.contributors)+1)
		for _, ri := range l.contributors {
			parts = append(parts, fmt.Sprintf("RuleSet '%s' (%d)", name(ri.rs), l.counts[ri]))
			if l.counts[ri] > most {
				most, chosen = l.counts[ri], ri
			}
		}
		if l.builtin {
			parts = append(parts, "built-in intra-zone rule (1)")
		}
		if chosen == nil {
			continue
		}
		c.report(chosen.rs, RuleCapacity, "/spec/rules",
			"pair %s -> %s has %d rules in its effective list, more than %d (DM-36): %s",
			l.from, l.to, total, limits.RulesPerRuleset, strings.Join(parts, ", "))
	}

	// 2. Number of different lists: the 257th new list is the one that does
	// not fit, reported on the last RuleSet in it or on its Zone.
	if len(lists) > limits.Rulesets {
		l := lists[limits.Rulesets]
		msg := fmt.Sprintf("more than %d different effective lists of rules (DM-36); the list of pair %s -> %s does not fit",
			limits.Rulesets, l.from, l.to)
		if len(l.contributors) > 0 {
			c.report(l.contributors[len(l.contributors)-1].rs, RuleCapacity, "/spec", "%s", msg)
		} else if l.zone != nil {
			c.report(l.zone, RuleCapacity, "/spec", "%s", msg)
		}
	}

	// 3. Sum of the lengths of all different lists.
	var sum uint64
	contributed := map[*capacityRS]uint64{}
	for _, l := range lists {
		length := uint64(len(l.refs))
		if l.builtin {
			length++
		}
		sum = capacityAdd(sum, length)
		for _, ri := range l.contributors {
			contributed[ri] = capacityAdd(contributed[ri], uint64(l.counts[ri]))
		}
	}
	if sum > limits.EffectivePolicies {
		var chosen *capacityRS
		var most uint64
		for _, ri := range rsInfos {
			if contributed[ri] > most {
				most, chosen = contributed[ri], ri
			}
		}
		if chosen != nil {
			c.report(chosen.rs, RuleCapacity, "/spec/rules",
				"all effective lists together have %d rules, more than %d (DM-36)", sum, limits.EffectivePolicies)
		}
	}

	// 4. DNAT entries after expanding incoming Interfaces, addresses and ports.
	var dnatTotal uint64
	for _, ri := range rsInfos {
		rs := ri.rs
		incoming := capacityIncoming(c.ns[nsNetwork][string(rs.Spec.From)], ifaces)
		if len(incoming) == 0 {
			continue
		}
		for i := range rs.Spec.Rules {
			r := &rs.Spec.Rules[i]
			if !isEnabled(r.Enabled) || r.NAT == nil || !r.NAT.Type.DNAT() {
				continue
			}
			ports := c.capacityPorts(r)
			if ports == 0 {
				continue
			}
			var entries uint64
			if len(r.NAT.TranslateDestinationFrom) > 0 {
				addrCount := c.capacityAddressCount(r.NAT.TranslateDestinationFrom)
				for range incoming {
					entries = capacityAdd(entries, capacityMul(addrCount, ports))
				}
			} else {
				for _, itf := range incoming {
					entries = capacityAdd(entries, capacityMul(capacityInterfaceAddresses(itf.obj), ports))
				}
			}
			if entries == 0 {
				continue
			}
			total := capacityAdd(dnatTotal, entries)
			if total > limits.DNATEntries {
				c.report(rs, RuleCapacity, fmt.Sprintf("/spec/rules/%d/nat", i),
					"DNAT rule '%s' adds %d entries: %d in total, more than %d (DM-36)",
					r.Name, entries, total, limits.DNATEntries)
				return
			}
			dnatTotal = total
		}
	}
}

// capacityEndpoint reports whether a RuleSet side is an Interface or a Zone.
func capacityEndpoint(o v1alpha1.Object) bool {
	switch o.(type) {
	case *v1alpha1.Interface, *v1alpha1.Zone:
		return true
	}
	return false
}

func capacityZoneAllow(z *v1alpha1.Zone) bool {
	return z != nil && z.Spec.IntraZoneTraffic != nil &&
		*z.Spec.IntraZoneTraffic == v1alpha1.IntraZoneTrafficAllow
}

func isEnabled(b *bool) bool { return b == nil || *b }

// capacityListKey identifies a list by its built-in rule and its enabled rules
// in order. (rs index, rule index) is the identity of a *Rule in compile.
func capacityListKey(refs []capacityRuleRef, builtin bool) string {
	b := make([]byte, 0, 1+len(refs)*4)
	if builtin {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	for _, ref := range refs {
		b = binary.AppendUvarint(b, uint64(ref.rs.index))
		b = binary.AppendUvarint(b, uint64(ref.rule))
	}
	return string(b)
}

// capacityIncoming returns the up Interfaces that receive traffic for a RuleSet
// whose from side is the Interface or Zone object.
func capacityIncoming(from v1alpha1.Object, ifaces []*capacityIface) []*capacityIface {
	var out []*capacityIface
	switch o := from.(type) {
	case *v1alpha1.Interface:
		for _, itf := range ifaces {
			if itf.obj == o && itf.up {
				out = append(out, itf)
				break
			}
		}
	case *v1alpha1.Zone:
		for _, itf := range ifaces {
			if itf.up && itf.zone != nil && itf.zone.Metadata.Name == o.Metadata.Name {
				out = append(out, itf)
			}
		}
	}
	return out
}

// capacityInterfaceAddresses counts the IPv4 addresses of an Interface when
// translateDestinationFrom is omitted: its configured addresses, or 1 for DHCP.
func capacityInterfaceAddresses(i *v1alpha1.Interface) uint64 {
	if i == nil || i.Spec.IPv4 == nil {
		return 0
	}
	switch i.Spec.IPv4.Mode {
	case v1alpha1.IPv4ModeDHCP:
		return 1
	case v1alpha1.IPv4ModeStatic:
		var n uint64
		for _, a := range i.Spec.IPv4.Addresses {
			if p, err := a.Prefix(); err == nil && p.Addr().Is4() {
				n++
			}
		}
		return n
	}
	return 0
}

// capacityPorts counts the original ports of a DNAT rule: the single port or
// range of translateServiceFrom, or the ports of the rule's services. An entry
// without a port (ICMP, ip, any) counts as one.
func (c *checker) capacityPorts(r *v1alpha1.Rule) uint64 {
	names := r.Service
	if r.NAT.TranslateServiceFrom != nil {
		names = []v1alpha1.ObjectName{*r.NAT.TranslateServiceFrom}
	}
	type portRange = capacityRange
	byProto := map[uint8][]portRange{}
	var noPort uint64
	visited := map[string]bool{}
	var add func(v1alpha1.ObjectName)
	add = func(n v1alpha1.ObjectName) {
		if visited[string(n)] {
			return
		}
		visited[string(n)] = true
		switch o := c.ns[nsService][string(n)].(type) {
		case *v1alpha1.ServiceGroup:
			for _, m := range o.Spec.Members {
				add(m)
			}
		case *v1alpha1.Service:
			for _, p := range o.Spec.Protocols {
				var proto uint8
				switch p.Protocol {
				case v1alpha1.ProtocolTCP:
					proto = 6
				case v1alpha1.ProtocolUDP:
					proto = 17
				case v1alpha1.ProtocolSCTP:
					proto = 132
				case v1alpha1.ProtocolICMP, v1alpha1.ProtocolIP, v1alpha1.ProtocolAny:
					noPort++
					continue
				case v1alpha1.ProtocolICMPv6:
					continue
				default:
					continue
				}
				if p.Port == nil {
					noPort++
					continue
				}
				lo, hi := p.Port.Start, p.Port.End
				if lo < 0 || hi > 65535 || lo > hi {
					continue
				}
				byProto[proto] = append(byProto[proto], portRange{uint64(lo), uint64(hi)})
			}
		}
	}
	for _, n := range names {
		add(n)
	}
	total := noPort
	for _, ranges := range byProto {
		total = capacityAdd(total, capacityRangeCount(ranges))
	}
	return total
}

// capacityAddressCount counts the distinct IPv4 addresses in
// translateDestinationFrom. 0.0.0.0/0 ('any') is one entry, not 2^32.
func (c *checker) capacityAddressCount(names []v1alpha1.ObjectName) uint64 {
	var ranges []capacityRange
	var wildcard bool
	visited := map[string]bool{}
	var add func(v1alpha1.ObjectName)
	add = func(n v1alpha1.ObjectName) {
		if visited[string(n)] {
			return
		}
		visited[string(n)] = true
		switch o := c.ns[nsAddress][string(n)].(type) {
		case *v1alpha1.AddressGroup:
			for _, m := range o.Spec.Members {
				add(m)
			}
		case *v1alpha1.Address:
			switch {
			case o.Spec.Subnet != nil:
				p, err := o.Spec.Subnet.Prefix()
				if err != nil || !p.Addr().Is4() {
					return
				}
				if p.Bits() == 0 {
					wildcard = true
					return
				}
				p = p.Masked()
				lo := capacityAddrNumber(p.Addr())
				hi := lo | (uint64(1)<<(32-p.Bits()) - 1)
				ranges = append(ranges, capacityRange{lo, hi})
			case o.Spec.Range != nil:
				start, err1 := o.Spec.Range.Start.Addr()
				end, err2 := o.Spec.Range.End.Addr()
				if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() {
					return
				}
				lo, hi := capacityAddrNumber(start), capacityAddrNumber(end)
				if lo <= hi {
					ranges = append(ranges, capacityRange{lo, hi})
				}
			}
		}
	}
	for _, n := range names {
		add(n)
	}
	total := capacityRangeCount(ranges)
	if wildcard {
		total = capacityAdd(total, 1)
	}
	return total
}

type capacityRange struct{ lo, hi uint64 }

// capacityRangeCount counts the numbers in a union of inclusive ranges.
func capacityRangeCount(ranges []capacityRange) uint64 {
	if len(ranges) == 0 {
		return 0
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].lo != ranges[j].lo {
			return ranges[i].lo < ranges[j].lo
		}
		return ranges[i].hi < ranges[j].hi
	})
	var total uint64
	lo, hi := ranges[0].lo, ranges[0].hi
	for _, r := range ranges[1:] {
		if r.lo <= hi+1 {
			if r.hi > hi {
				hi = r.hi
			}
			continue
		}
		total = capacityAdd(total, hi-lo+1)
		lo, hi = r.lo, r.hi
	}
	return capacityAdd(total, hi-lo+1)
}

func capacityAddrNumber(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
}

func capacityAdd(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

func capacityMul(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > ^uint64(0)/b {
		return ^uint64(0)
	}
	return a * b
}
