package validate

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

// subnetOverlaps implements DM-04: Interfaces with IPs in overlapping subnets
// are rejected. Secondary addresses of one Interface may share a subnet.
func (c *checker) subnetOverlaps() {
	type item struct {
		index  int
		prefix netip.Prefix
	}
	prefixesOf := make([][]item, len(c.t.Interfaces))
	for i, itf := range c.t.Interfaces {
		if itf.Spec.IPv4 == nil {
			continue
		}
		for n, raw := range itf.Spec.IPv4.Addresses {
			p, err := netip.ParsePrefix(string(raw))
			if err != nil || !p.Addr().Is4() {
				continue
			}
			prefixesOf[i] = append(prefixesOf[i], item{n, p.Masked()})
		}
	}
	for i, later := range c.t.Interfaces {
		for _, lp := range prefixesOf[i] {
			var otherName, otherPrefix string
			found := false
			for j := 0; j < i && !found; j++ {
				for _, ep := range prefixesOf[j] {
					if ep.prefix.Overlaps(lp.prefix) {
						otherName, otherPrefix, found = name(c.t.Interfaces[j]), ep.prefix.String(), true
						break
					}
				}
			}
			if found {
				c.report(later, RuleSubnetOverlap, fmt.Sprintf("/spec/ipv4/addresses/%d", lp.index),
					"subnet %s overlaps %s of Interface '%s' (DM-04)", lp.prefix, otherPrefix, otherName)
			}
		}
	}
}

// gateways implements DM-46: an Interface's gateway lies in one of its subnets
// and is not one of its own addresses. Only for static mode.
func (c *checker) gateways() {
	for _, itf := range c.t.Interfaces {
		v4 := itf.Spec.IPv4
		if v4 == nil || v4.Mode != v1alpha1.IPv4ModeStatic || v4.Gateway == nil {
			continue
		}
		gw, err := netip.ParseAddr(string(*v4.Gateway))
		if err != nil || !gw.Is4() {
			continue
		}
		inside, own := false, false
		for _, raw := range v4.Addresses {
			p, err := netip.ParsePrefix(string(raw))
			if err != nil || !p.Addr().Is4() {
				continue
			}
			if p.Masked().Contains(gw) {
				inside = true
			}
			if p.Addr() == gw {
				own = true
			}
		}
		switch {
		case own:
			c.report(itf, RuleGatewaySubnet, "/spec/ipv4/gateway",
				"gateway %s is one of the Interface's own addresses (DM-46)", gw)
		case !inside:
			c.report(itf, RuleGatewaySubnet, "/spec/ipv4/gateway",
				"gateway %s is not inside any subnet of Interface '%s' (DM-46)", gw, name(itf))
		}
	}
}

// groupInterfaces implements DM-16: all members of an AddressGroup belong to
// the same Interface and the group's interface equals it, or none is bound.
func (c *checker) groupInterfaces() {
	for _, g := range c.t.AddressGroups {
		group, ok := c.binding(g.Spec.Interface)
		if !ok {
			continue
		}
		pointer := "/spec/members"
		if group != "" {
			pointer = "/spec/interface"
		}
		type member struct{ name, itf string }
		var members []member
		for _, m := range g.Spec.Members {
			if a, ok := c.ns[nsAddress][string(m)].(*v1alpha1.Address); ok {
				if itf, ok := c.binding(a.Spec.Interface); ok {
					members = append(members, member{string(m), itf})
				}
			}
		}
		if len(members) == 0 {
			continue
		}
		// first is a bound member if there is one; other is a member that differs, one
		// that is bound too if possible: no binding of the group can repair that.
		first := members[max(0, slices.IndexFunc(members, func(m member) bool { return m.itf != "" }))]
		other := first
		for _, m := range members {
			if m.itf != first.itf && (other == first || other.itf == "") {
				other = m
			}
		}
		switch {
		case other.itf != first.itf && other.itf != "":
			c.report(g, RuleGroupInterface, pointer,
				"members '%s' and '%s' are bound to different Interfaces, '%s' and '%s': split the group, or remove 'interface' from its members (DM-16)",
				first.name, other.name, first.itf, other.itf)
		case other.itf != first.itf:
			c.report(g, RuleGroupInterface, pointer,
				"member '%s' is bound to Interface '%s' but member '%s' is not bound (DM-16)", first.name, first.itf, other.name)
		case group == first.itf:
		case group == "":
			c.report(g, RuleGroupInterface, pointer,
				"all members are bound to Interface '%s': the group needs 'interface: %s' (DM-16)", first.itf, first.itf)
		case first.itf == "":
			c.report(g, RuleGroupInterface, pointer,
				"the group is bound to Interface '%s' but its members are not bound (DM-16)", group)
		default:
			c.report(g, RuleGroupInterface, pointer,
				"the group is bound to Interface '%s' but its members to '%s' (DM-16)", group, first.itf)
		}
	}
}

// binding is the name of the Interface that an Address or a group is bound to, or "".
// ok is false if the reference is wrong, which another rule reports.
func (c *checker) binding(itf *v1alpha1.ObjectName) (string, bool) {
	if itf == nil {
		return "", true
	}
	_, ok := c.ns[nsNetwork][string(*itf)].(*v1alpha1.Interface)
	return string(*itf), ok
}

// duplicateProtocols implements DM-17: a Service has no two identical
// protocol entries. Fields are compared after decoding, so port 80 equals
// 80-80. Overlapping but different ranges are allowed.
func (c *checker) duplicateProtocols() {
	for _, s := range c.t.Services {
		for i := 1; i < len(s.Spec.Protocols); i++ {
			for j := 0; j < i; j++ {
				if sameProtocolEntry(s.Spec.Protocols[i], s.Spec.Protocols[j]) {
					c.report(s, RuleDuplicateProtocol, fmt.Sprintf("/spec/protocols/%d", i),
						"protocol entry duplicates entry %d (DM-17)", j)
					break
				}
			}
		}
	}
}

func sameProtocolEntry(a, b v1alpha1.ProtocolEntry) bool {
	return a.Protocol == b.Protocol &&
		samePort(a.Port, b.Port) &&
		sameInt(a.ICMPType, b.ICMPType) &&
		sameInt(a.ICMPCode, b.ICMPCode) &&
		sameInt(a.ProtocolNumber, b.ProtocolNumber)
}

func samePort(a, b *v1alpha1.PortOrRange) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Start == b.Start && a.End == b.End
}

func sameInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// dhcpNetworkRules implements DM-26 (a DHCP gateway inside the dynamic range)
// and DM-29 (a reservation of one of the Interface's own addresses or of the
// pool's gateway). The other DHCP checks live in system.go.
func (c *checker) dhcpNetworkRules() {
	for _, s := range c.t.Systems {
		if s.Spec.SystemServices == nil {
			continue
		}
		pools := s.Spec.SystemServices.DHCP
		for _, ifname := range sortedKeys(pools) {
			pool := pools[ifname]
			base := "/spec/systemServices/dhcp/" + escape(ifname)
			itf, ok := c.ns[nsNetwork][ifname].(*v1alpha1.Interface)
			if !ok || itf.Spec.IPv4 == nil || itf.Spec.IPv4.Mode != v1alpha1.IPv4ModeStatic {
				continue
			}
			var own []netip.Addr
			for _, raw := range itf.Spec.IPv4.Addresses {
				p, err := netip.ParsePrefix(string(raw))
				if err != nil || !p.Addr().Is4() {
					continue
				}
				own = append(own, p.Addr())
			}
			gw, haveGW := netip.Addr{}, false
			if pool.Gateway != nil {
				if a, ok := parseIPv4(string(*pool.Gateway)); ok {
					gw, haveGW = a, true
				}
			}
			if haveGW && !slices.Contains(own, gw) {
				start, ok1 := parseIPv4(string(pool.Range.Start))
				end, ok2 := parseIPv4(string(pool.Range.End))
				if ok1 && ok2 && start.Compare(end) <= 0 && start.Compare(gw) <= 0 && gw.Compare(end) <= 0 {
					c.report(s, RuleDHCPGatewayInRange, base+"/gateway",
						"gateway %s lies inside the DHCP range %s-%s (DM-26)", gw, start, end)
				}
			}
			for k, r := range pool.Reservations {
				ip, ok := parseIPv4(string(r.Address))
				if !ok {
					continue
				}
				isOwn := slices.Contains(own, ip)
				if !isOwn && (!haveGW || ip != gw) {
					continue
				}
				reason := "the pool's gateway"
				if isOwn {
					reason = fmt.Sprintf("an address of Interface '%s'", ifname)
				}
				c.report(s, RuleDHCPReservationOwnAddr, fmt.Sprintf("%s/reservations/%d/address", base, k),
					"reservation %s is %s (DM-29)", ip, reason)
			}
		}
	}
}

func parseIPv4(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Is4()
}

// listenOnTwice implements DM-45: an Interface appears at most once in the
// expanded listenOn of DNS or NTP. A Zone stands for all its members.
func (c *checker) listenOnTwice() {
	for _, s := range c.t.Systems {
		if s.Spec.SystemServices == nil {
			continue
		}
		if dns := s.Spec.SystemServices.DNS; dns != nil {
			c.checkListenOn(s, "dns", dns.ListenOn)
		}
		if ntp := s.Spec.SystemServices.NTP; ntp != nil {
			c.checkListenOn(s, "ntp", ntp.ListenOn)
		}
	}
}

func (c *checker) checkListenOn(s *v1alpha1.System, service string, list []v1alpha1.ObjectName) {
	seen := map[string]int{}
	for i, entry := range list {
		names := c.expandListenOn(entry)
		reported := false
		for _, ifname := range names {
			if first, dup := seen[ifname]; dup && !reported {
				c.report(s, RuleListenOnTwice, fmt.Sprintf("/spec/systemServices/%s/listenOn/%d", service, i),
					"Interface '%s' is already covered by listenOn entry %d (DM-45)", ifname, first)
				reported = true
			}
		}
		for _, ifname := range names {
			if _, ok := seen[ifname]; !ok {
				seen[ifname] = i
			}
		}
	}
}

func (c *checker) expandListenOn(entry v1alpha1.ObjectName) []string {
	switch o := c.ns[nsNetwork][string(entry)].(type) {
	case *v1alpha1.Interface:
		return []string{name(o)}
	case *v1alpha1.Zone:
		var out []string
		for _, m := range o.Spec.Interfaces {
			if itf, ok := c.ns[nsNetwork][string(m)].(*v1alpha1.Interface); ok {
				out = append(out, name(itf))
			}
		}
		return out
	}
	return nil
}
