package validate

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
)

func (c *checker) ruleSets() {
	type pair struct{ from, to string }
	pairs := map[pair]*v1alpha1.RuleSet{}
	for _, rs := range c.t.RuleSets {
		from, to := string(rs.Spec.From), string(rs.Spec.To)
		c.ref(rs, nsNetwork, from, "/spec/from")
		c.ref(rs, nsNetwork, to, "/spec/to")
		// DM-06, R-014.5: from and to are different objects, whether Interfaces or
		// Zones. A member and its Zone are different objects (lan1 -> internal is
		// fine); traffic between two members of one Zone is the Zone's
		// intraZoneTraffic setting (DM-39, R-046.2), not a RuleSet.
		if from == to && c.ns[nsNetwork][from] != nil {
			c.report(rs, RuleSameEndpoint, "/spec/to", "from and to must be different: %s '%s' cannot be both sides (R-014.5)", strings.ToLower(c.ns[nsNetwork][from].GetKind()), from)
		}
		if first, dup := pairs[pair{from, to}]; dup {
			c.report(rs, RuleDuplicatePair, "/spec/to", "RuleSet for (%s -> %s) already defined by %s", from, to, name(first))
		}
		pairs[pair{from, to}] = rs

		names := map[string]bool{}
		for i := range rs.Spec.Rules {
			r := &rs.Spec.Rules[i]
			rp := fmt.Sprintf("/spec/rules/%d", i)
			if names[string(r.Name)] {
				c.report(rs, RuleDuplicateRule, rp+"/name", "rule name '%s' repeated in this RuleSet", r.Name)
			}
			names[string(r.Name)] = true
			c.ruleReferences(rs, r, rp)
			c.boundAddresses(rs, r, rp)
			c.unsupportedAddressKinds(rs, r, rp)
			if r.NAT != nil {
				c.nat(rs, r, rp)
			}
		}
	}
}

func (c *checker) ruleReferences(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	for _, side := range []struct {
		field string
		names []v1alpha1.ObjectName
	}{{"source", r.Source}, {"destination", r.Destination}} {
		for j, a := range side.names {
			tgt := c.ref(rs, nsAddress, string(a), fmt.Sprintf("%s/%s/%d", rp, side.field, j), v1alpha1.KindAddress, v1alpha1.KindAddressGroup)
			if ad, ok := tgt.(*v1alpha1.Address); ok && ad.Spec.MAC != nil && side.field == "destination" {
				c.report(rs, RuleMACAsDestination, rp, "MAC Address '%s' can only be used as source", a)
			}
		}
	}
	for j, s := range r.Service {
		c.ref(rs, nsService, string(s), fmt.Sprintf("%s/service/%d", rp, j), v1alpha1.KindService, v1alpha1.KindServiceGroup)
	}
}

// unsupportedAddressKinds: an enabled rule may not reference an FQDN or MAC
// Address, directly or through a group, until the Data Plane supports them
// (RA R-012.4).
func (c *checker) unsupportedAddressKinds(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	if r.Enabled != nil && !*r.Enabled {
		return
	}
	for _, side := range []struct {
		field string
		names []v1alpha1.ObjectName
	}{{"source", r.Source}, {"destination", r.Destination}} {
		for _, a := range side.names {
			var members []v1alpha1.Object
			switch t := c.ns[nsAddress][string(a)].(type) {
			case *v1alpha1.Address:
				members = []v1alpha1.Object{t}
			case *v1alpha1.AddressGroup:
				for _, m := range t.Spec.Members {
					if mo := c.ns[nsAddress][string(m)]; mo != nil {
						members = append(members, mo)
					}
				}
			}
			for _, m := range members {
				ad, ok := m.(*v1alpha1.Address)
				if !ok {
					continue
				}
				kind := ""
				switch {
				case ad.Spec.FQDN != nil:
					kind = "fqdn"
				case ad.Spec.MAC != nil:
					kind = "mac"
				}
				if kind != "" {
					c.report(rs, RuleUnsupportedAddressKind, rp+"/"+side.field,
						"Address '%s' (%s) is not supported by the Data Plane yet (R-012.4); disable the rule or remove the Address", name(ad), kind)
				}
			}
		}
	}
}

func (c *checker) nat(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	nat := r.NAT
	np := rp + "/nat"
	if nat.TranslateIPTo != nil {
		tip := string(*nat.TranslateIPTo)
		a := c.ref(rs, nsAddress, tip, np+"/translateIpTo", v1alpha1.KindAddress)
		if ad, ok := a.(*v1alpha1.Address); ok && (ad.Spec.FQDN != nil || ad.Spec.MAC != nil) {
			c.report(rs, RuleNATAddressKind, np+"/translateIpTo", "'%s' must be a subnet or range Address, not fqdn/mac", tip)
		} else if a != nil && nat.Type == v1alpha1.NATTypeDNAT && !singleHost(a) {
			c.report(rs, RuleDNATSingleHost, np+"/translateIpTo", "'%s' must be a single host (/32, /128) or a range", tip)
		}
	}
	if nat.Type != v1alpha1.NATTypeDNAT {
		return
	}
	if slices.ContainsFunc(r.Destination, func(d v1alpha1.ObjectName) bool {
		ad, ok := c.ns[nsAddress][string(d)].(*v1alpha1.Address)
		return ok && ad.Spec.Predefined != nil && *ad.Spec.Predefined
	}) {
		c.report(rs, RuleDNATAnyDestination, rp+"/destination", "a dnat rule needs an explicit destination (the public address), not 'any'")
	}
	if nat.TranslateServiceTo == nil {
		return
	}
	tst := string(*nat.TranslateServiceTo)
	if slices.ContainsFunc(r.Service, func(sn v1alpha1.ObjectName) bool {
		s, ok := c.ns[nsService][string(sn)].(*v1alpha1.Service)
		return ok && s.Spec.Predefined != nil && *s.Spec.Predefined
	}) {
		c.report(rs, RuleDNATAnyService, rp+"/service", "translateServiceTo requires an explicit service, not 'any'")
	}
	sv, ok := c.ref(rs, nsService, tst, np+"/translateServiceTo", v1alpha1.KindService).(*v1alpha1.Service)
	if !ok {
		return // dangling or not a Service: already reported
	}
	protos := sv.Spec.Protocols
	var p v1alpha1.ProtocolEntry
	if len(protos) > 0 {
		p = protos[0]
	}
	singlePort := len(protos) == 1 && p.Port != nil && !p.Port.IsRange
	if len(protos) != 1 || !slices.Contains([]v1alpha1.Protocol{v1alpha1.ProtocolTCP, v1alpha1.ProtocolUDP, v1alpha1.ProtocolSCTP}, p.Protocol) || !singlePort {
		c.report(rs, RuleDNATServiceShape, np+"/translateServiceTo", "'%s' must have exactly one tcp/udp/sctp entry with a single port", tst)
		return
	}
	// The protocol of the translated service must appear in the rule's services.
	ruleProtos := map[v1alpha1.Protocol]bool{}
	addProtocols := func(s *v1alpha1.Service) {
		for _, pe := range s.Spec.Protocols {
			ruleProtos[pe.Protocol] = true
		}
	}
	for _, sn := range r.Service {
		switch x := c.ns[nsService][string(sn)].(type) {
		case *v1alpha1.Service:
			addProtocols(x)
		case *v1alpha1.ServiceGroup:
			for _, m := range x.Spec.Members {
				if y, ok := c.ns[nsService][string(m)].(*v1alpha1.Service); ok {
					addProtocols(y)
				}
			}
		}
	}
	delete(ruleProtos, v1alpha1.ProtocolAny)
	if len(ruleProtos) > 0 && !ruleProtos[p.Protocol] {
		names := make([]string, 0, len(ruleProtos))
		for k := range ruleProtos {
			names = append(names, string(k))
		}
		sort.Strings(names)
		c.report(rs, RuleDNATProtocolMismatch, np+"/translateServiceTo",
			"translateServiceTo uses %s but the rule's service has %s", p.Protocol, strings.Join(names, ", "))
	}
}

// singleHost: a /32 or /128 subnet, or a range. Anything else, including a
// group, is not a single host.
func singleHost(o v1alpha1.Object) bool {
	a, ok := o.(*v1alpha1.Address)
	if !ok {
		return false
	}
	if a.Spec.Subnet != nil {
		p, err := netip.ParsePrefix(string(*a.Spec.Subnet))
		return err == nil && p.Bits() == p.Addr().BitLen()
	}
	return a.Spec.Range != nil
}

// boundAddresses implements R-012.5 (DM-12). An Address bound to an Interface
// is usable as Source only in RuleSets whose incoming side (from) is that
// Interface or its Zone, and as Destination only where the side it is matched
// on is that Interface or its Zone. For a dnat Policy the destination is matched
// before translation (DM-40, ADR-0010), so that side is from, not to: the
// published public address sits on the incoming Interface. The same applies to
// an Address Group bound to an Interface, checked as a whole (not its members).
func (c *checker) boundAddresses(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	dest := string(rs.Spec.To)
	if r.NAT != nil && r.NAT.Type == v1alpha1.NATTypeDNAT {
		dest = string(rs.Spec.From)
	}
	for _, side := range []struct {
		field, end, word string // word: the RuleSet side the object must match, for the message
		names            []v1alpha1.ObjectName
	}{
		{"source", string(rs.Spec.From), "from", r.Source},
		{"destination", dest, map[bool]string{true: "from", false: "to"}[dest == string(rs.Spec.From)], r.Destination},
	} {
		endpoint := c.ns[nsNetwork][side.end]
		if endpoint == nil || (endpoint.GetKind() != v1alpha1.KindInterface && endpoint.GetKind() != v1alpha1.KindZone) {
			continue // dangling or wrong kind: reported by ruleReferences
		}
		for j, n := range side.names {
			obj := c.ns[nsAddress][string(n)]
			bind := bindingOf(obj)
			if bind == nil {
				continue
			}
			bound := string(*bind)
			if c.ns[nsNetwork][bound] == nil || side.end == bound || c.zoneOf[bound] == side.end {
				continue // an unknown binding is a dangling-ref; a matching one is allowed
			}
			c.report(rs, RuleBoundAddress, fmt.Sprintf("%s/%s/%d", rp, side.field, j),
				"%s '%s' is bound to Interface '%s': as %s it may be used only in RuleSets whose %s is '%s' or its Zone (R-012.5)",
				obj.GetKind(), n, bound, side.field, side.word, bound)
		}
	}
}

// bindingOf is the Interface an Address or Address Group is bound to, or nil.
func bindingOf(o v1alpha1.Object) *v1alpha1.ObjectName {
	switch x := o.(type) {
	case *v1alpha1.Address:
		return x.Spec.Interface
	case *v1alpha1.AddressGroup:
		return x.Spec.Interface
	}
	return nil
}
