package validate

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

// Protocol numbers and Service number limits. A Service number is
// protocol << 16 | port, or protocol << 16 | type << 8 | code for ICMP, like
// in internal/compile (which validate must not import).
const (
	dnatProtoICMP   = 1
	dnatProtoTCP    = 6
	dnatProtoUDP    = 17
	dnatProtoICMPv6 = 58
	dnatProtoSCTP   = 132
	dnatAnyService  = 1<<24 - 1
	dnatEveryPort   = 1<<16 - 1
)

// dnatNumberRange is an inclusive range of IPv4 addresses or Service numbers.
type dnatNumberRange struct{ lo, hi uint32 }

// dnatDestination is the original destination of a dnat rule: known IPv4 ranges
// and the DHCP Interfaces whose unknown address is included (symbol address of if).
type dnatDestination struct {
	ranges        []dnatNumberRange
	ownInterfaces map[string]bool
	coversAll     bool
}

// dnatRule is one enabled dnat/both Rule that translates IPv4 packets, with its
// original traffic.
type dnatRule struct {
	ruleSet     *v1alpha1.RuleSet
	index       int
	rule        *v1alpha1.Rule
	incoming    []*v1alpha1.Interface
	incomingSet map[string]bool
	destination dnatDestination
	services    []dnatNumberRange
}

// dnatConflicts implements DM-41 (dnat-overlap), DM-35 (dnat-management-port)
// and DM-40 (dnat-foreign-address).
func (c *checker) dnatConflicts() {
	httpsPort := uint16(443)
	if sys := c.t.System(); sys != nil && sys.Spec.Admin != nil && sys.Spec.Admin.HTTPSPort != nil {
		httpsPort = uint16(*sys.Spec.Admin.HTTPSPort) // #nosec G115 -- schema port 1-65535
	}
	rules := c.dnatRules()
	for _, r := range rules {
		c.dnatManagement(r, httpsPort)
		c.dnatForeign(r)
	}
	for i := range rules {
		for j := 0; j < i; j++ {
			a, b := rules[j], rules[i]
			if !dnatRangesIntersect(a.services, b.services) {
				continue
			}
			itf, ok := c.sharedOverlapInterface(a, b)
			if !ok {
				continue
			}
			c.report(b.ruleSet, RuleDNATOverlap, fmt.Sprintf("/spec/rules/%d/nat", b.index),
				"rule '%s' overlaps rule '%s' of RuleSet '%s' (%s) on Interface '%s': both translate the same original destination and service (DM-41)",
				b.rule.Name, a.rule.Name, name(a.ruleSet), c.where(a.ruleSet), name(itf))
		}
	}
}

// dnatRules collects the enabled dnat/both Rules that translate IPv4 packets, in the
// order of the files.
func (c *checker) dnatRules() []*dnatRule {
	var rules []*dnatRule
	for _, rs := range c.t.RuleSets {
		incoming, ok := c.incomingInterfaces(rs.Spec.From)
		if !ok {
			continue // dangling or wrong kind: reported by another rule
		}
		for i := range rs.Spec.Rules {
			r := &rs.Spec.Rules[i]
			if !ruleEnabled(r) || r.NAT == nil || !r.NAT.Type.DNAT() || c.translatesToIPv6(r) {
				continue
			}
			info := &dnatRule{
				ruleSet: rs, index: i, rule: r, incoming: incoming,
				incomingSet: map[string]bool{},
			}
			for _, itf := range incoming {
				info.incomingSet[name(itf)] = true
			}
			info.destination = c.originalDestination(r, incoming)
			info.services = c.originalServices(r)
			rules = append(rules, info)
		}
	}
	return rules
}

// translatesToIPv6: the Data Plane translates only IPv4 so far, so such a rule takes no
// packet (as in internal/compile).
func (c *checker) translatesToIPv6(r *v1alpha1.Rule) bool {
	if len(r.Destination) != 1 {
		return false // dnat-destination reports it
	}
	o := c.ns[nsAddress][string(r.Destination[0])]
	a, ok := o.(*v1alpha1.Address)
	return ok && a.Spec.FQDN == nil && a.Spec.MAC == nil && len(addressObjectRanges(a)) == 0
}

func ruleEnabled(r *v1alpha1.Rule) bool { return r.Enabled == nil || *r.Enabled }

// interfaceUp reports whether an Interface counts as incoming: enabled, and so
// is the parent of a VLAN Interface.
func (c *checker) interfaceUp(itf *v1alpha1.Interface) bool {
	if itf.Spec.Enabled != nil && !*itf.Spec.Enabled {
		return false
	}
	if itf.Spec.Parent != nil {
		parent, ok := c.ns[nsNetwork][string(*itf.Spec.Parent)].(*v1alpha1.Interface)
		if !ok || (parent.Spec.Enabled != nil && !*parent.Spec.Enabled) {
			return false
		}
	}
	return true
}

// incomingInterfaces returns the Interfaces of a RuleSet's from: the Interface
// itself, or the members of a Zone. ok is false when from does not resolve to
// either; that is another rule's finding, so the caller skips the RuleSet.
func (c *checker) incomingInterfaces(from v1alpha1.ObjectName) ([]*v1alpha1.Interface, bool) {
	switch t := c.ns[nsNetwork][string(from)].(type) {
	case *v1alpha1.Interface:
		if c.interfaceUp(t) {
			return []*v1alpha1.Interface{t}, true
		}
		return nil, true
	case *v1alpha1.Zone:
		var out []*v1alpha1.Interface
		for _, member := range t.Spec.Interfaces {
			itf, ok := c.ns[nsNetwork][string(member)].(*v1alpha1.Interface)
			if !ok || !c.interfaceUp(itf) {
				continue
			}
			out = append(out, itf)
		}
		return out, true
	}
	return nil, false
}

// originalDestination is translateDestinationFrom as IPv4 ranges, or the
// addresses of the incoming Interfaces when it is omitted (ADR-0021).
func (c *checker) originalDestination(r *v1alpha1.Rule, incoming []*v1alpha1.Interface) dnatDestination {
	var d dnatDestination
	if len(r.NAT.TranslateDestinationFrom) > 0 {
		for _, entry := range r.NAT.TranslateDestinationFrom {
			d.ranges = append(d.ranges, c.addressRanges(c.ns[nsAddress][string(entry)])...)
		}
	} else {
		for _, itf := range incoming {
			if itf.Spec.IPv4 != nil && itf.Spec.IPv4.Mode == v1alpha1.IPv4ModeDHCP {
				if d.ownInterfaces == nil {
					d.ownInterfaces = map[string]bool{}
				}
				d.ownInterfaces[name(itf)] = true
				continue
			}
			for _, n := range ownAddressNumbers(itf) {
				d.ranges = append(d.ranges, dnatNumberRange{n, n})
			}
		}
	}
	d.ranges = dnatMerge(d.ranges)
	d.coversAll = len(d.ranges) > 0 && d.ranges[0].lo == 0 && d.ranges[0].hi == math.MaxUint32
	return d
}

// containsOwn reports whether the destination includes an address of itf: a
// known address, the unknown address of a DHCP Interface (also covered by any),
// or the symbol for it when translateDestinationFrom is omitted.
func (d dnatDestination) containsOwn(itf *v1alpha1.Interface) bool {
	if itf.Spec.IPv4 != nil && itf.Spec.IPv4.Mode == v1alpha1.IPv4ModeDHCP {
		return d.ownInterfaces[name(itf)] || d.coversAll
	}
	for _, n := range ownAddressNumbers(itf) {
		if dnatRangesContain(d.ranges, n) {
			return true
		}
	}
	return false
}

// ownAddressNumbers are the configured IPv4 addresses of an Interface.
func ownAddressNumbers(itf *v1alpha1.Interface) []uint32 {
	if itf.Spec.IPv4 == nil {
		return nil
	}
	var out []uint32
	for _, a := range itf.Spec.IPv4.Addresses {
		p, err := a.Prefix()
		if err != nil || !p.Addr().Is4() {
			continue
		}
		out = append(out, dnatIPv4Number(p.Addr()))
	}
	return out
}

// addressRanges is the union of the IPv4 ranges of an Address or AddressGroup.
// IPv6, FQDN and MAC have no IPv4 address here and are left out silently.
func (c *checker) addressRanges(o v1alpha1.Object) []dnatNumberRange {
	switch t := o.(type) {
	case *v1alpha1.Address:
		return addressObjectRanges(t)
	case *v1alpha1.AddressGroup:
		var out []dnatNumberRange
		for _, member := range t.Spec.Members {
			if a, ok := c.ns[nsAddress][string(member)].(*v1alpha1.Address); ok {
				out = append(out, addressObjectRanges(a)...)
			}
		}
		return out
	}
	return nil
}

func addressObjectRanges(a *v1alpha1.Address) []dnatNumberRange {
	if s := a.Spec.Subnet; s != nil {
		p, err := s.Prefix()
		if err != nil || !p.Addr().Is4() {
			return nil
		}
		lo := dnatIPv4Number(p.Masked().Addr())
		hi := lo | uint32((uint64(1)<<(32-p.Bits()))-1) // #nosec G115 -- at most 2^32-1
		return []dnatNumberRange{{lo, hi}}
	}
	if r := a.Spec.Range; r != nil {
		lo, err1 := netip.ParseAddr(string(r.Start))
		hi, err2 := netip.ParseAddr(string(r.End))
		if err1 != nil || err2 != nil || !lo.Is4() || !hi.Is4() {
			return nil
		}
		nlo, nhi := dnatIPv4Number(lo), dnatIPv4Number(hi)
		if nlo > nhi {
			return nil
		}
		return []dnatNumberRange{{nlo, nhi}}
	}
	return nil
}

func dnatIPv4Number(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// originalServices is translateServiceFrom when set, else the Rule's service,
// as Service number ranges (protocol, port, ICMP type/code or protocol number).
func (c *checker) originalServices(r *v1alpha1.Rule) []dnatNumberRange {
	var out []dnatNumberRange
	if r.NAT.TranslateServiceFrom != nil {
		if s, ok := c.ns[nsService][string(*r.NAT.TranslateServiceFrom)].(*v1alpha1.Service); ok {
			out = append(out, serviceObjectRanges(s)...)
		}
		return dnatMerge(out)
	}
	for _, n := range r.Service {
		out = append(out, c.serviceRanges(c.ns[nsService][string(n)])...)
	}
	return dnatMerge(out)
}

func (c *checker) serviceRanges(o v1alpha1.Object) []dnatNumberRange {
	switch t := o.(type) {
	case *v1alpha1.Service:
		return serviceObjectRanges(t)
	case *v1alpha1.ServiceGroup:
		var out []dnatNumberRange
		for _, member := range t.Spec.Members {
			if s, ok := c.ns[nsService][string(member)].(*v1alpha1.Service); ok {
				out = append(out, serviceObjectRanges(s)...)
			}
		}
		return out
	}
	return nil
}

func serviceObjectRanges(s *v1alpha1.Service) []dnatNumberRange {
	var out []dnatNumberRange
	for _, e := range s.Spec.Protocols {
		if r, ok := protocolEntryRange(e); ok {
			out = append(out, r)
		}
	}
	return out
}

func protocolEntryRange(e v1alpha1.ProtocolEntry) (dnatNumberRange, bool) {
	number := func(proto uint32, lo, hi int) (dnatNumberRange, bool) {
		if lo < 0 || hi > dnatEveryPort || lo > hi {
			return dnatNumberRange{}, false
		}
		return dnatNumberRange{proto<<16 | uint32(lo), proto<<16 | uint32(hi)}, true // #nosec G115 -- checked above
	}
	switch e.Protocol {
	case v1alpha1.ProtocolTCP:
		if e.Port == nil {
			return dnatNumberRange{}, false
		}
		return number(dnatProtoTCP, e.Port.Start, e.Port.End)
	case v1alpha1.ProtocolUDP:
		if e.Port == nil {
			return dnatNumberRange{}, false
		}
		return number(dnatProtoUDP, e.Port.Start, e.Port.End)
	case v1alpha1.ProtocolSCTP:
		if e.Port == nil {
			return dnatNumberRange{}, false
		}
		return number(dnatProtoSCTP, e.Port.Start, e.Port.End)
	case v1alpha1.ProtocolICMP:
		return icmpEntryRange(dnatProtoICMP, e)
	case v1alpha1.ProtocolICMPv6:
		return icmpEntryRange(dnatProtoICMPv6, e)
	case v1alpha1.ProtocolIP:
		if e.ProtocolNumber == nil || *e.ProtocolNumber < 0 || *e.ProtocolNumber > 255 {
			return dnatNumberRange{}, false
		}
		proto := uint32(*e.ProtocolNumber) // #nosec G115 -- checked above
		return dnatNumberRange{proto << 16, proto<<16 | dnatEveryPort}, true
	case v1alpha1.ProtocolAny:
		return dnatNumberRange{0, dnatAnyService}, true
	}
	return dnatNumberRange{}, false
}

func icmpEntryRange(proto uint32, e v1alpha1.ProtocolEntry) (dnatNumberRange, bool) {
	if e.ICMPType == nil {
		return dnatNumberRange{proto << 16, proto<<16 | dnatEveryPort}, true
	}
	if *e.ICMPType < 0 || *e.ICMPType > 255 {
		return dnatNumberRange{}, false
	}
	lo := uint32(*e.ICMPType) << 8 // #nosec G115 -- checked above
	if e.ICMPCode == nil {
		return dnatNumberRange{proto<<16 | lo, proto<<16 | lo | 0xff}, true
	}
	if *e.ICMPCode < 0 || *e.ICMPCode > 255 {
		return dnatNumberRange{}, false
	}
	n := lo | uint32(*e.ICMPCode) // #nosec G115 -- checked above
	return dnatNumberRange{proto<<16 | n, proto<<16 | n}, true
}

func dnatMerge(rs []dnatNumberRange) []dnatNumberRange {
	if len(rs) == 0 {
		return nil
	}
	sorted := slices.Clone(rs)
	slices.SortFunc(sorted, func(a, b dnatNumberRange) int { return cmp.Compare(a.lo, b.lo) })
	var out []dnatNumberRange
	for _, r := range sorted {
		if n := len(out); n > 0 && uint64(r.lo) <= uint64(out[n-1].hi)+1 {
			out[n-1].hi = max(out[n-1].hi, r.hi)
			continue
		}
		out = append(out, r)
	}
	return out
}

func dnatRangesIntersect(a, b []dnatNumberRange) bool {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case a[i].hi < b[j].lo:
			i++
		case b[j].hi < a[i].lo:
			j++
		default:
			return true
		}
	}
	return false
}

func dnatRangesContain(rs []dnatNumberRange, v uint32) bool {
	_, found := slices.BinarySearchFunc(rs, v, func(r dnatNumberRange, v uint32) int {
		switch {
		case r.hi < v:
			return -1
		case r.lo > v:
			return 1
		}
		return 0
	})
	return found
}

// sharedOverlapInterface returns the first incoming Interface that a and b share if
// their destinations overlap.
func (c *checker) sharedOverlapInterface(a, b *dnatRule) (*v1alpha1.Interface, bool) {
	if !a.destination.overlaps(b.destination) {
		return nil, false
	}
	for _, itf := range c.t.Interfaces {
		if a.incomingSet[name(itf)] && b.incomingSet[name(itf)] {
			return itf, true
		}
	}
	return nil, false
}

// overlaps: a known address in both, or the unknown address of the same DHCP Interface.
func (d dnatDestination) overlaps(e dnatDestination) bool {
	if dnatRangesIntersect(d.ranges, e.ranges) {
		return true
	}
	for itf := range d.ownInterfaces {
		if e.ownInterfaces[itf] || e.coversAll {
			return true
		}
	}
	return d.coversAll && len(e.ownInterfaces) > 0
}

// dnatManagement implements DM-35: a dnat rule must not take the management
// HTTPS (System.spec.admin.httpsPort, 443 by default) or SSH port of an
// incoming Interface that has that management service in allowAccess.
func (c *checker) dnatManagement(info *dnatRule, httpsPort uint16) {
	methods := []struct {
		name string
		port uint16
	}{
		{string(v1alpha1.AccessMethodHTTPS), httpsPort},
		{string(v1alpha1.AccessMethodSSH), 22},
	}
	for _, m := range methods {
		service := uint32(dnatProtoTCP)<<16 | uint32(m.port)
		if !dnatRangesContain(info.services, service) {
			continue
		}
		var names []string
		for _, itf := range info.incoming {
			if !slices.Contains(itf.Spec.AllowAccess, v1alpha1.AccessMethod(m.name)) {
				continue
			}
			if info.destination.containsOwn(itf) {
				names = append(names, name(itf))
			}
		}
		if len(names) == 0 {
			continue
		}
		label := "Interface"
		if len(names) > 1 {
			label = "Interfaces"
		}
		c.report(info.ruleSet, RuleDNATManagementPort, fmt.Sprintf("/spec/rules/%d/nat", info.index),
			"rule '%s' takes the %s management port (TCP %d) of %s %s: publish another port in translateServiceFrom, or remove '%s' from allowAccess",
			info.rule.Name, strings.ToUpper(m.name), m.port, label, quotedList(names), m.name)
	}
}

func quotedList(items []string) string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = "'" + item + "'"
	}
	return strings.Join(out, ", ")
}

// dnatForeign implements DM-40 (warning): an entry of translateDestinationFrom
// other than any/any6 should be an address of an incoming Interface. If one of
// them has DHCP we cannot know, so there is no finding.
func (c *checker) dnatForeign(info *dnatRule) {
	entries := info.rule.NAT.TranslateDestinationFrom
	if len(entries) == 0 || len(info.incoming) == 0 {
		return
	}
	own := map[uint32]bool{}
	for _, itf := range info.incoming {
		if itf.Spec.IPv4 != nil && itf.Spec.IPv4.Mode == v1alpha1.IPv4ModeDHCP {
			return
		}
		for _, n := range ownAddressNumbers(itf) {
			own[n] = true
		}
	}
	for k, entry := range entries {
		if string(entry) == config.AnyAddress || string(entry) == config.Any6Address {
			continue
		}
		obj := c.ns[nsAddress][string(entry)]
		if obj == nil || (obj.GetKind() != v1alpha1.KindAddress && obj.GetKind() != v1alpha1.KindAddressGroup) {
			continue // dangling or wrong kind: reported by another rule
		}
		ranges := dnatMerge(c.addressRanges(obj))
		if len(ranges) == 0 || allAddressesOwned(ranges, own) {
			continue
		}
		c.warn(info.ruleSet, RuleDNATForeignAddress,
			fmt.Sprintf("/spec/rules/%d/nat/translateDestinationFrom/%d", info.index, k),
			"translateDestinationFrom entry '%s' contains an IPv4 address that no incoming Interface has: the firewall does not normally receive traffic to it (DM-40; a provider can route the block to the firewall)",
			entry)
	}
}

func allAddressesOwned(ranges []dnatNumberRange, own map[uint32]bool) bool {
	for _, r := range ranges {
		if r.lo == r.hi {
			if !own[r.lo] {
				return false
			}
			continue
		}
		span := uint64(r.hi) - uint64(r.lo) + 1
		if span > uint64(len(own)) {
			return false
		}
		count := 0
		for a := range own {
			if a >= r.lo && a <= r.hi {
				count++
			}
		}
		if uint64(count) != span {
			return false
		}
	}
	return true
}
