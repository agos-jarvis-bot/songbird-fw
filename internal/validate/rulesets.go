package validate

import (
	"fmt"
	"net/netip"
	"slices"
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
	sides := []struct {
		field string
		names []v1alpha1.ObjectName
	}{{"source", r.Source}, {"destination", r.Destination}}
	if r.NAT != nil {
		sides = append(sides, struct {
			field string
			names []v1alpha1.ObjectName
		}{"nat/translateDestinationFrom", r.NAT.TranslateDestinationFrom})
	}
	for _, side := range sides {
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

// nat checks the nat section of a Rule (DM-13, DM-40, ADR-0021). For dnat and
// both the Rule's destination and service are the translated ones, and
// translateDestinationFrom / translateServiceFrom are what the client uses.
func (c *checker) nat(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	nat := r.NAT
	np := rp + "/nat"
	if nat.TranslateSourceTo != nil {
		tst := string(*nat.TranslateSourceTo)
		a := c.ref(rs, nsAddress, tst, np+"/translateSourceTo", v1alpha1.KindAddress)
		if ad, ok := a.(*v1alpha1.Address); ok && (ad.Spec.FQDN != nil || ad.Spec.MAC != nil) {
			c.report(rs, RuleNATAddressKind, np+"/translateSourceTo", "'%s' must be a subnet or range Address, not fqdn/mac", tst)
		}
	}
	if !nat.Type.DNAT() {
		return
	}
	// The translated destination is one host or one range: a list, a group,
	// a subnet or 'any' would not say where to send the packet.
	if len(r.Destination) != 1 || !singleHost(c.ns[nsAddress][string(r.Destination[0])]) {
		c.report(rs, RuleDNATDestination, rp+"/destination",
			"a %s rule translates to its destination, which must be exactly one single-host (/32, /128) or range Address", nat.Type)
	}
	anyOriginal := false
	for j, a := range nat.TranslateDestinationFrom {
		pointer := fmt.Sprintf("%s/translateDestinationFrom/%d", np, j)
		tgt := c.ref(rs, nsAddress, string(a), pointer, v1alpha1.KindAddress, v1alpha1.KindAddressGroup)
		if ad, ok := tgt.(*v1alpha1.Address); ok {
			if ad.Spec.MAC != nil {
				c.report(rs, RuleMACAsDestination, pointer, "MAC Address '%s' can only be used as source", a)
			}
			if ad.Spec.Predefined != nil && *ad.Spec.Predefined {
				anyOriginal = true
			}
		}
	}
	if nat.TranslateServiceFrom == nil {
		// Port unchanged: the Rule's service is also the original one. With
		// 'any' as original destination it must not be 'any' as well, or the
		// Rule would redirect every Flow entering the RuleSet.
		if anyOriginal && slices.ContainsFunc(r.Service, c.predefinedService) {
			c.report(rs, RuleDNATAnyOriginal, np+"/translateDestinationFrom",
				"'any' as original destination needs an explicit service: set translateServiceFrom, or a service other than 'any'")
		}
		return
	}
	tsf := string(*nat.TranslateServiceFrom)
	from, ok := c.ref(rs, nsService, tsf, np+"/translateServiceFrom", v1alpha1.KindService).(*v1alpha1.Service)
	if !ok {
		return // dangling or not a Service: already reported
	}
	fp, ok := portEntry(from)
	if !ok {
		c.report(rs, RuleDNATServiceFromShape, np+"/translateServiceFrom", "'%s' must have exactly one tcp/udp/sctp entry with a single port or a port range", tsf)
		return
	}
	// The Rule's service is the translated port: one Service, same protocol,
	// same number of ports (a range is translated port by port).
	var to *v1alpha1.Service
	if len(r.Service) == 1 {
		to, _ = c.ns[nsService][string(r.Service[0])].(*v1alpha1.Service)
	}
	tp, ok := portEntry(to)
	switch {
	case !ok:
		c.report(rs, RuleDNATServiceMismatch, rp+"/service",
			"with translateServiceFrom, the service must be exactly one Service with one tcp/udp/sctp entry (the translated port)")
	case tp.Protocol != fp.Protocol:
		c.report(rs, RuleDNATServiceMismatch, rp+"/service",
			"translateServiceFrom '%s' uses %s but the service '%s' uses %s", tsf, fp.Protocol, name(to), tp.Protocol)
	case tp.Port.End-tp.Port.Start != fp.Port.End-fp.Port.Start:
		c.report(rs, RuleDNATServiceMismatch, rp+"/service",
			"translateServiceFrom '%s' has %d port(s) but the service '%s' has %d: they are translated one to one",
			tsf, fp.Port.End-fp.Port.Start+1, name(to), tp.Port.End-tp.Port.Start+1)
	}
}

// predefinedService: the shipped Service 'any'.
func (c *checker) predefinedService(sn v1alpha1.ObjectName) bool {
	s, ok := c.ns[nsService][string(sn)].(*v1alpha1.Service)
	return ok && s.Spec.Predefined != nil && *s.Spec.Predefined
}

// portEntry returns the only protocol entry of s when it is tcp, udp or sctp
// with a port (single or range).
func portEntry(s *v1alpha1.Service) (v1alpha1.ProtocolEntry, bool) {
	if s == nil || len(s.Spec.Protocols) != 1 {
		return v1alpha1.ProtocolEntry{}, false
	}
	p := s.Spec.Protocols[0]
	ok := p.Port != nil && slices.Contains([]v1alpha1.Protocol{v1alpha1.ProtocolTCP, v1alpha1.ProtocolUDP, v1alpha1.ProtocolSCTP}, p.Protocol)
	return p, ok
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
// Interface or its Zone, and as Destination only where the outgoing side (to)
// is. The destination of a dnat Rule is the translated one, so it follows the
// same rule (ADR-0021); the original destination (translateDestinationFrom) is
// received on the incoming side, so it is checked against from: the published
// public address sits on the incoming Interface. The same applies to an
// Address Group bound to an Interface, checked as a whole (not its members).
func (c *checker) boundAddresses(rs *v1alpha1.RuleSet, r *v1alpha1.Rule, rp string) {
	type side struct {
		field, end, word string // word: the RuleSet side the object must match, for the message
		names            []v1alpha1.ObjectName
	}
	sides := []side{
		{"source", string(rs.Spec.From), "from", r.Source},
		{"destination", string(rs.Spec.To), "to", r.Destination},
	}
	if r.NAT != nil {
		sides = append(sides, side{"nat/translateDestinationFrom", string(rs.Spec.From), "from", r.NAT.TranslateDestinationFrom})
	}
	for _, side := range sides {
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
				obj.GetKind(), n, bound, strings.TrimPrefix(side.field, "nat/"), side.word, bound)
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
