package validate

import (
	"fmt"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/limits"
)

// effectiveList is what the Data Plane holds for an ordered pair of Interfaces (DM-42).
// Pairs with the same Policies share one list.
type effectiveList struct {
	from, to string         // the first pair that uses the list
	parts    []listPart     // the RuleSets with enabled Rules, in evaluation order
	zone     *v1alpha1.Zone // set if the built-in accept of this Zone is at the end
	length   int            // enabled Rules, and the built-in one
}

type listPart struct {
	ruleSet *v1alpha1.RuleSet
	rules   int
}

// capacity implements DM-36: the configuration fits into the tables of the Data Plane
// (ADR-0006). It counts like internal/compile.
func (c *checker) capacity() {
	lists := c.effectiveLists()
	total := 0
	inAllLists := map[*v1alpha1.RuleSet]int{}
	for _, l := range lists {
		total += l.length
		for _, p := range l.parts {
			inAllLists[p.ruleSet] += p.rules
		}
		if l.length > limits.RulesPerRuleset {
			c.listTooLong(l)
		}
	}
	if len(lists) > limits.Rulesets {
		l := lists[limits.Rulesets]
		var where v1alpha1.Object = l.zone
		if n := len(l.parts); n > 0 {
			where = l.parts[n-1].ruleSet
		}
		c.report(where, RuleCapacity, "/spec",
			"the pairs of Interfaces need %d different lists of rules, more than %d (DM-36); the first that does not fit is %s -> %s",
			len(lists), limits.Rulesets, l.from, l.to)
	}
	if total > limits.EffectivePolicies {
		var largest *v1alpha1.RuleSet
		for _, rs := range c.t.RuleSets {
			if inAllLists[rs] > inAllLists[largest] {
				largest = rs
			}
		}
		c.report(largest, RuleCapacity, "/spec/rules",
			"the lists of all pairs of Interfaces have %d rules together, more than %d (DM-36); this RuleSet adds %d",
			total, limits.EffectivePolicies, inAllLists[largest])
	}
	c.dnatCapacity()
}

func (c *checker) listTooLong(l *effectiveList) {
	largest := l.parts[0] // the built-in Rule alone is not too long
	var counts []string
	for _, p := range l.parts {
		counts = append(counts, fmt.Sprintf("RuleSet '%s' (%d)", name(p.ruleSet), p.rules))
		if p.rules > largest.rules {
			largest = p
		}
	}
	if l.zone != nil {
		counts = append(counts, "built-in intra-zone rule (1)")
	}
	c.report(largest.ruleSet, RuleCapacity, "/spec/rules",
		"%s -> %s has %d rules, more than %d (DM-36): %s", l.from, l.to, l.length, limits.RulesPerRuleset, strings.Join(counts, ", "))
}

// effectiveLists returns the different lists of all pairs of Interfaces that are up.
func (c *checker) effectiveLists() []*effectiveList {
	type side struct{ from, to string }
	enabled := map[side]listPart{}
	for _, rs := range c.t.RuleSets {
		n := 0
		for i := range rs.Spec.Rules {
			if ruleEnabled(&rs.Spec.Rules[i]) {
				n++
			}
		}
		if n > 0 {
			enabled[side{string(rs.Spec.From), string(rs.Spec.To)}] = listPart{rs, n}
		}
	}
	// names of an Interface in from and to, the most specific first.
	names := func(itf string) []string {
		if zone, ok := c.zoneOf[itf]; ok {
			return []string{itf, zone}
		}
		return []string{itf}
	}
	var up []string
	for _, itf := range c.t.Interfaces {
		if c.interfaceUp(itf) {
			up = append(up, name(itf))
		}
	}
	var lists []*effectiveList
	known := map[string]bool{}
	for _, from := range up {
		for _, to := range up {
			if from == to {
				continue
			}
			l := &effectiveList{from: from, to: to}
			key := ""
			for _, f := range names(from) {
				for _, t := range names(to) {
					if p, ok := enabled[side{f, t}]; ok {
						l.parts = append(l.parts, p)
						l.length += p.rules
						key += f + ">" + t + " "
					}
				}
			}
			if zone, ok := c.zoneOf[from]; ok && zone == c.zoneOf[to] {
				z, _ := c.ns[nsNetwork][zone].(*v1alpha1.Zone)
				if z != nil && z.Spec.IntraZoneTraffic != nil && *z.Spec.IntraZoneTraffic == v1alpha1.IntraZoneTrafficAllow {
					l.zone = z
					l.length++
					key += "accept"
				}
			}
			if l.length > 0 && !known[key] {
				known[key] = true
				lists = append(lists, l)
			}
		}
	}
	return lists
}

// dnatCapacity counts the entries of the translation table: one per incoming Interface,
// original address and original port (dataplane.md §7.4). It reports the first Rule that
// does not fit.
func (c *checker) dnatCapacity() {
	var total uint64
	for _, r := range c.dnatRules() {
		// At most 2^32 addresses and 2^18 ports: no overflow.
		interfaces, addresses, ports := uint64(len(r.incoming)), r.destination.size(), dnatPortCount(r.services)
		total += interfaces * addresses * ports
		if total > limits.DNATEntries {
			c.report(r.ruleSet, RuleCapacity, fmt.Sprintf("/spec/rules/%d/nat", r.index),
				"with rule '%s' the dnat rules need %d translations, more than %d (DM-36); this rule has %d incoming Interfaces x %d addresses x %d ports",
				r.rule.Name, total, limits.DNATEntries, interfaces, addresses, ports)
			return
		}
	}
}

// size is the number of addresses; all of them together are one entry.
func (d dnatDestination) size() uint64 {
	if d.coversAll {
		return 1
	}
	n := uint64(len(d.ownInterfaces))
	for _, r := range d.ranges {
		n += uint64(r.hi) - uint64(r.lo) + 1
	}
	return n
}

// dnatPortCount counts the ports of the Service ranges. A protocol without ports, a whole
// protocol and "any" are one entry each.
func dnatPortCount(services []dnatNumberRange) uint64 {
	var n uint64
	for _, r := range services {
		if r.lo == 0 && r.hi == dnatAnyService {
			return 1
		}
		for proto := r.lo >> 16; proto <= r.hi>>16; proto++ {
			lo, hi := max(r.lo, proto<<16), min(r.hi, proto<<16|dnatEveryPort)
			switch proto {
			case dnatProtoTCP, dnatProtoUDP, dnatProtoSCTP:
				if hi-lo < dnatEveryPort {
					n += uint64(hi-lo) + 1
					continue
				}
			}
			n++
		}
	}
	return n
}
