// Package compile turns a valid configuration tree into what it means for traffic. It
// is pure: no I/O, no clock, no global state (docs/detailed-design/control-plane.md
// §5.3).
//
// Model is the part that needs no runtime facts. The policy tool works on it
// (internal/policy), and Classifier reduces it to the input of the data plane.
package compile

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Model is what a configuration means for IPv4 traffic. IPv6 is not forwarded yet
// (R-057), so IPv6 addresses match nothing here.
type Model struct {
	Interfaces []*Interface   // in file order
	Addresses  []NamedAddress // Addresses and AddressGroups with IPv4 addresses, in file order

	tree  *config.Tree
	pairs map[[2]string]*Pair
}

// NamedAddress is an Address or an AddressGroup with its IPv4 addresses.
type NamedAddress struct {
	Name string
	Set  Set
}

// Interface is one Interface with everything that refers to it.
type Interface struct {
	Name    string
	Up      bool           // enabled, and so is its parent
	Zone    *v1alpha1.Zone // nil when it is in no Zone
	Subnets []netip.Prefix // static IPv4 addresses with their prefix length
	Dynamic bool           // gets its IPv4 address by DHCP, so Subnets is not complete
	Gateway bool           // has a default gateway
	Access  []Access       // what the firewall itself accepts here
}

// Access is a service of the firewall that hosts can reach on an Interface.
type Access struct {
	Name    string // "ping", "https", "ssh", "dns", "ntp", "dhcp"
	Service Set
	Source  Set // who may use it
	// Unresolved are the FQDN and MAC Addresses in trustedHosts, also those in a group:
	// their addresses are not known here.
	Unresolved []string
	Origin     diag.Origin
}

// Pair is an ordered pair of Interfaces and the Policies between them.
type Pair struct {
	From, To *Interface
	// RuleSets that apply, from the most to the least specific (DM-42).
	RuleSets []*v1alpha1.RuleSet
	// Rules is the effective Policy list: the enabled rules of RuleSets, in the order
	// in which they are asked. The first that matches decides.
	Rules []*Rule
	// IntraZone is the Zone that both Interfaces belong to, or nil. When no rule
	// matches, it decides (DM-39).
	IntraZone *v1alpha1.Zone
}

// DefaultAccept reports what happens to traffic that no rule matches.
func (p *Pair) DefaultAccept() bool {
	return p.IntraZone != nil && p.IntraZone.Spec.IntraZoneTraffic != nil &&
		*p.IntraZone.Spec.IntraZoneTraffic == v1alpha1.IntraZoneTrafficAllow
}

// Rule is one enabled Policy, with its names resolved.
type Rule struct {
	RuleSet *v1alpha1.RuleSet
	Index   int // position in RuleSet.Spec.Rules
	Spec    *v1alpha1.Rule

	Source, Destination, Service Set

	// SNAT is set for snat and both.
	SNAT *SourceTranslation

	// Translation is set for dnat and both. Such a rule matches only the packets
	// that it translated (ADR-0021).
	Translation *Translation
}

// Accept reports whether the action is accept.
func (r *Rule) Accept() bool { return r.Spec.Action == v1alpha1.RuleActionAccept }

// SourceTranslation is what replaces the source address: one from Pool, which is the
// Address object with that name, or the address of the outgoing Interface when Address
// is "". The Pool of an IPv6 object is empty.
type SourceTranslation struct {
	Address string
	Pool    Set
}

// Translation is the destination that the client connects to, and what replaces it.
type Translation struct {
	// Destination has the known addresses. Interfaces are those whose addresses count
	// too, when the rule names none; an address given by DHCP is known only by them.
	Destination Set
	Interfaces  []string
	Service     Set
	// To is where the packet goes. Shift is added to the Service number.
	To    Range
	Shift int64
}

// Matches reports whether a packet to dst is translated. owner is the Interface that
// has the address dst, or ""; dst may be unknown (not valid) if there is an owner.
func (t *Translation) Matches(dst netip.Addr, owner string, service uint32) bool {
	if !t.Service.Contains(service) {
		return false
	}
	if owner != "" && slices.Contains(t.Interfaces, owner) {
		return true
	}
	if !dst.IsValid() {
		return slices.Equal(t.Destination, EveryAddress)
	}
	return t.Destination.Contains(AddressNumber(dst))
}

// NewModel builds the Model of a tree that the Validator accepted. An error means
// that something got past the Validator.
func NewModel(t *config.Tree) (*Model, error) {
	b := &builder{
		m:         &Model{tree: t, pairs: map[[2]string]*Pair{}},
		addresses: map[v1alpha1.ObjectName]v1alpha1.Object{},
		services:  map[v1alpha1.ObjectName]v1alpha1.Object{},
	}
	for _, o := range t.Objects() {
		switch o.(type) {
		case *v1alpha1.Address, *v1alpha1.AddressGroup:
			b.addresses[o.GetMetadata().Name] = o
		case *v1alpha1.Service, *v1alpha1.ServiceGroup:
			b.services[o.GetMetadata().Name] = o
		}
	}
	for _, o := range t.Objects() {
		name := o.GetMetadata().Name
		if b.addresses[name] != o {
			continue
		}
		// An object with an FQDN or MAC Address in it stands for more than is known here.
		set, unresolved, err := b.knownAddresses([]v1alpha1.ObjectName{name})
		if err != nil {
			return nil, err
		}
		if len(set) > 0 && len(unresolved) == 0 {
			b.m.Addresses = append(b.m.Addresses, NamedAddress{string(name), set})
		}
	}
	if err := b.interfaces(); err != nil {
		return nil, err
	}
	if err := b.access(); err != nil {
		return nil, err
	}
	if err := b.effectiveLists(); err != nil {
		return nil, err
	}
	return b.m, nil
}

// Interface returns the Interface with that name, or nil.
func (m *Model) Interface(name string) *Interface {
	for _, i := range m.Interfaces {
		if i.Name == name {
			return i
		}
	}
	return nil
}

// Pair returns the Policies for traffic from one Interface to another. It is nil when
// the two are the same or one is down: such traffic is never forwarded (W-007).
func (m *Model) Pair(from, to *Interface) *Pair { return m.pairs[[2]string{from.Name, to.Name}] }

// Pairs returns every ordered pair of Interfaces that are up, in file order.
func (m *Model) Pairs() []*Pair {
	var out []*Pair
	for _, from := range m.Interfaces {
		for _, to := range m.Interfaces {
			if p := m.Pair(from, to); p != nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// Origin is where a rule is written.
func (m *Model) Origin(r *Rule) diag.Origin { return m.RuleOrigin(r.RuleSet, r.Index) }

// RuleOrigin is where rule number index of rs is written, also when it is disabled.
func (m *Model) RuleOrigin(rs *v1alpha1.RuleSet, index int) diag.Origin {
	return m.tree.Origin(rs, fmt.Sprintf("/spec/rules/%d/name", index))
}

// RuleSetOrigin is where rs is written.
func (m *Model) RuleSetOrigin(rs *v1alpha1.RuleSet) diag.Origin {
	return m.tree.Origin(rs, "/metadata/name")
}

type builder struct {
	m         *Model
	addresses map[v1alpha1.ObjectName]v1alpha1.Object
	services  map[v1alpha1.ObjectName]v1alpha1.Object
}

func on(b *bool) bool { return b == nil || *b }

func (b *builder) interfaces() error {
	spec := map[v1alpha1.ObjectName]*v1alpha1.Interface{}
	for _, i := range b.m.tree.Interfaces {
		spec[i.Metadata.Name] = i
	}
	for _, i := range b.m.tree.Interfaces {
		itf := &Interface{Name: string(i.Metadata.Name), Up: on(i.Spec.Enabled)}
		if i.Spec.Parent != nil {
			parent := spec[*i.Spec.Parent]
			itf.Up = itf.Up && parent != nil && on(parent.Spec.Enabled)
		}
		if v4 := i.Spec.IPv4; v4 != nil {
			itf.Dynamic = v4.Mode == v1alpha1.IPv4ModeDHCP
			itf.Gateway = v4.Gateway != nil
			for _, a := range v4.Addresses {
				p, err := a.Prefix()
				if err != nil {
					return fmt.Errorf("interface %s: %w", itf.Name, err)
				}
				itf.Subnets = append(itf.Subnets, p)
			}
		}
		b.m.Interfaces = append(b.m.Interfaces, itf)
	}
	for _, z := range b.m.tree.Zones {
		for _, member := range z.Spec.Interfaces {
			itf := b.m.Interface(string(member))
			if itf == nil {
				return fmt.Errorf("zone %s: no interface %s", z.Metadata.Name, member)
			}
			itf.Zone = z
		}
	}
	return nil
}

// members are the Interfaces that a name of the network namespace stands for.
func (b *builder) members(name v1alpha1.ObjectName) []*Interface {
	if i := b.m.Interface(string(name)); i != nil {
		return []*Interface{i}
	}
	var out []*Interface
	for _, i := range b.m.Interfaces {
		if i.Zone != nil && i.Zone.Metadata.Name == name {
			out = append(out, i)
		}
	}
	return out
}

// effectiveLists resolves every rule once and puts it into the list of each pair of
// Interfaces that its RuleSet covers, in the order of DM-42.
func (b *builder) effectiveLists() error {
	type side struct{ from, to v1alpha1.ObjectName }
	bySide := map[side]*v1alpha1.RuleSet{}
	rules := map[*v1alpha1.RuleSet][]*Rule{}
	for _, rs := range b.m.tree.RuleSets {
		bySide[side{rs.Spec.From, rs.Spec.To}] = rs
		for i := range rs.Spec.Rules {
			if !on(rs.Spec.Rules[i].Enabled) {
				continue
			}
			r, err := b.rule(rs, i)
			if err != nil {
				return fmt.Errorf("rule %s of %s: %w", rs.Spec.Rules[i].Name, rs.Metadata.Name, err)
			}
			rules[rs] = append(rules[rs], r)
		}
	}
	// names of an Interface in from and to, the most specific first.
	names := func(i *Interface) []v1alpha1.ObjectName {
		out := []v1alpha1.ObjectName{v1alpha1.ObjectName(i.Name)}
		if i.Zone != nil {
			out = append(out, i.Zone.Metadata.Name)
		}
		return out
	}
	for _, from := range b.m.Interfaces {
		for _, to := range b.m.Interfaces {
			if from == to || !from.Up || !to.Up {
				continue
			}
			p := &Pair{From: from, To: to}
			if from.Zone != nil && from.Zone == to.Zone {
				p.IntraZone = from.Zone
			}
			for _, f := range names(from) {
				for _, t := range names(to) {
					if rs := bySide[side{f, t}]; rs != nil {
						p.RuleSets = append(p.RuleSets, rs)
						p.Rules = append(p.Rules, rules[rs]...)
					}
				}
			}
			if limit := classify.MaxRulesPerRuleset; len(p.Rules) > limit || (p.DefaultAccept() && len(p.Rules) == limit) {
				return fmt.Errorf("%s -> %s has %d rules, more than the data plane can hold (%d, with the built-in one of a Zone; DM-36)",
					from.Name, to.Name, len(p.Rules), limit)
			}
			b.m.pairs[[2]string{from.Name, to.Name}] = p
		}
	}
	return nil
}

func (b *builder) rule(rs *v1alpha1.RuleSet, index int) (*Rule, error) {
	spec := &rs.Spec.Rules[index]
	r := &Rule{RuleSet: rs, Index: index, Spec: spec}
	var err error
	if r.Source, err = b.addressSet(spec.Source); err != nil {
		return nil, err
	}
	if r.Destination, err = b.addressSet(spec.Destination); err != nil {
		return nil, err
	}
	if r.Service, err = b.serviceSet(spec.Service); err != nil {
		return nil, err
	}
	if spec.NAT != nil && spec.NAT.Type.SNAT() {
		r.SNAT = &SourceTranslation{}
		if pool := spec.NAT.TranslateSourceTo; pool != nil {
			r.SNAT.Address = string(*pool)
			if r.SNAT.Pool, err = b.addressSet([]v1alpha1.ObjectName{*pool}); err != nil {
				return nil, err
			}
		}
	}
	if spec.NAT != nil && spec.NAT.Type.DNAT() {
		if r.Translation, err = b.translation(r); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (b *builder) translation(r *Rule) (*Translation, error) {
	nat := r.Spec.NAT
	if len(r.Destination) > 1 {
		return nil, fmt.Errorf("the translated destination is more than one range")
	}
	t := &Translation{Service: r.Service}
	if len(r.Destination) == 1 {
		t.To = r.Destination[0]
	} else {
		t.Service = nil // an IPv6 destination: no IPv4 packet is translated to it
	}
	var err error
	if len(nat.TranslateDestinationFrom) > 0 {
		if t.Destination, err = b.addressSet(nat.TranslateDestinationFrom); err != nil {
			return nil, err
		}
	} else {
		for _, i := range b.members(r.RuleSet.Spec.From) {
			t.Interfaces = append(t.Interfaces, i.Name)
			for _, p := range i.Subnets {
				n := AddressNumber(p.Addr())
				t.Destination = t.Destination.Union(Set{{n, n}})
			}
		}
	}
	if nat.TranslateServiceFrom != nil && len(t.Service) > 0 {
		from, err := b.serviceSet([]v1alpha1.ObjectName{*nat.TranslateServiceFrom})
		if err != nil {
			return nil, err
		}
		if len(from) != 1 || len(r.Service) != 1 || from[0].Hi-from[0].Lo != r.Service[0].Hi-r.Service[0].Lo {
			return nil, fmt.Errorf("translateServiceFrom and service do not have the same number of ports")
		}
		t.Service, t.Shift = from, int64(r.Service[0].Lo)-int64(from[0].Lo)
	}
	return t, nil
}

// addressSet is the union of the named Addresses and AddressGroups. IPv6 is left out:
// a rule with IPv6 addresses only has an empty set and matches no IPv4 packet. It fails
// on FQDN and MAC Addresses, which the Data Plane does not support yet (R-012.4).
func (b *builder) addressSet(names []v1alpha1.ObjectName) (Set, error) {
	s, unresolved, err := b.knownAddresses(names)
	if err == nil && len(unresolved) > 0 {
		err = fmt.Errorf("address %s is neither a subnet nor a range (R-012.4)", unresolved[0])
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// knownAddresses is like addressSet, but returns the names of FQDN and MAC Addresses
// next to the addresses that are known.
func (b *builder) knownAddresses(names []v1alpha1.ObjectName) (known Set, unresolved []string, err error) {
	var ranges []Range
	var add func(name v1alpha1.ObjectName) error
	add = func(name v1alpha1.ObjectName) error {
		switch o := b.addresses[name].(type) {
		case *v1alpha1.AddressGroup:
			for _, member := range o.Spec.Members {
				if err := add(member); err != nil {
					return err
				}
			}
			return nil
		case *v1alpha1.Address:
			switch {
			case o.Spec.Subnet != nil:
				p, err := o.Spec.Subnet.Prefix()
				if err != nil {
					return fmt.Errorf("address %s: %w", name, err)
				}
				if p.Addr().Is4() {
					ranges = append(ranges, prefixRange(p))
				}
				return nil
			case o.Spec.Range != nil:
				lo, err1 := o.Spec.Range.Start.Addr()
				hi, err2 := o.Spec.Range.End.Addr()
				if err1 != nil || err2 != nil {
					return fmt.Errorf("address %s: not a range of addresses", name)
				}
				if lo.Is4() && hi.Is4() {
					ranges = append(ranges, Range{AddressNumber(lo), AddressNumber(hi)})
				}
				return nil
			}
			unresolved = append(unresolved, string(name))
			return nil
		}
		return fmt.Errorf("no address %s", name)
	}
	for _, n := range names {
		if err := add(n); err != nil {
			return nil, nil, err
		}
	}
	return NewSet(ranges...), unresolved, nil
}

// serviceSet is the union of the named Services and ServiceGroups. An icmpv6 entry is
// left out, like IPv6 addresses.
func (b *builder) serviceSet(names []v1alpha1.ObjectName) (Set, error) {
	var ranges []Range
	var add func(name v1alpha1.ObjectName) error
	add = func(name v1alpha1.ObjectName) error {
		switch o := b.services[name].(type) {
		case *v1alpha1.ServiceGroup:
			for _, member := range o.Spec.Members {
				if err := add(member); err != nil {
					return err
				}
			}
			return nil
		case *v1alpha1.Service:
			for _, e := range o.Spec.Protocols {
				r, ok, err := serviceRange(e)
				if err != nil {
					return fmt.Errorf("service %s: %w", name, err)
				}
				if ok {
					ranges = append(ranges, r)
				}
			}
			return nil
		}
		return fmt.Errorf("no service %s", name)
	}
	for _, n := range names {
		if err := add(n); err != nil {
			return nil, err
		}
	}
	return NewSet(ranges...), nil
}

// serviceRange is the range of one protocol entry; ok is false for icmpv6.
func serviceRange(e v1alpha1.ProtocolEntry) (r Range, ok bool, err error) {
	number := func(proto uint8, lo, hi int) (Range, bool, error) {
		if lo < 0 || hi > everyPort || lo > hi {
			return Range{}, false, fmt.Errorf("%d-%d is not a range", lo, hi)
		}
		return Range{ServiceNumber(proto, uint16(lo)), ServiceNumber(proto, uint16(hi))}, true, nil // #nosec G115 -- checked above
	}
	ports := func(proto uint8) (Range, bool, error) {
		if e.Port == nil {
			return Range{}, false, fmt.Errorf("%s without a port", e.Protocol)
		}
		return number(proto, e.Port.Start, e.Port.End)
	}
	switch e.Protocol {
	case v1alpha1.ProtocolTCP:
		return ports(protoTCP)
	case v1alpha1.ProtocolUDP:
		return ports(protoUDP)
	case v1alpha1.ProtocolSCTP:
		return ports(protoSCTP)
	case v1alpha1.ProtocolICMP:
		switch {
		case e.ICMPType == nil:
			return number(protoICMP, 0, everyPort)
		case e.ICMPCode == nil:
			return number(protoICMP, *e.ICMPType<<8, *e.ICMPType<<8|icmpAnyCode)
		}
		return number(protoICMP, *e.ICMPType<<8|*e.ICMPCode, *e.ICMPType<<8|*e.ICMPCode)
	case v1alpha1.ProtocolICMPv6:
		return Range{}, false, nil
	case v1alpha1.ProtocolIP:
		if e.ProtocolNumber == nil || *e.ProtocolNumber < 0 || *e.ProtocolNumber > 255 {
			return Range{}, false, fmt.Errorf("ip without a protocol number")
		}
		return number(uint8(*e.ProtocolNumber), 0, everyPort) // #nosec G115 -- checked above
	case v1alpha1.ProtocolAny:
		return EveryService[0], true, nil
	}
	return Range{}, false, fmt.Errorf("unknown protocol %s", e.Protocol)
}

// access collects the services of the firewall itself: allowAccess of the Interfaces
// (DM-05) and the System Services where they listen (DM-34).
func (b *builder) access() error {
	sys := b.m.tree.System()
	httpsPort, trusted := uint16(443), EveryAddress
	var unresolved []string
	if sys != nil && sys.Spec.Admin != nil {
		if p := sys.Spec.Admin.HTTPSPort; p != nil {
			httpsPort = uint16(*p) // #nosec G115 -- 1-65535 by schema
		}
		if len(sys.Spec.Admin.TrustedHosts) > 0 {
			var err error
			if trusted, unresolved, err = b.knownAddresses(sys.Spec.Admin.TrustedHosts); err != nil {
				return err
			}
		}
	}
	one := func(proto uint8, port uint16) Range {
		n := ServiceNumber(proto, port)
		return Range{n, n}
	}
	for n, i := range b.m.tree.Interfaces {
		itf := b.m.Interfaces[n]
		for k, method := range i.Spec.AllowAccess {
			a := Access{Name: string(method), Source: EveryAddress, Origin: b.m.tree.Origin(i, fmt.Sprintf("/spec/allowAccess/%d", k))}
			switch method {
			case v1alpha1.AccessMethodPing:
				a.Service = NewSet(Range{ServiceNumber(protoICMP, 8<<8), ServiceNumber(protoICMP, 8<<8|icmpAnyCode)})
			case v1alpha1.AccessMethodHTTPS:
				a.Service, a.Source, a.Unresolved = NewSet(one(protoTCP, httpsPort)), trusted, unresolved
			case v1alpha1.AccessMethodSSH:
				a.Service = NewSet(one(protoTCP, 22))
			default:
				return fmt.Errorf("interface %s: unknown access method %s", itf.Name, method)
			}
			itf.Access = append(itf.Access, a)
		}
		if itf.Dynamic {
			// Answers of the DHCP server to the firewall (dataplane.md §5).
			itf.Access = append(itf.Access, Access{
				Name: "dhcp-client", Service: Set{{DHCPClient, DHCPClient}}, Source: EveryAddress,
				Origin: b.m.tree.Origin(i, "/spec/ipv4/mode"),
			})
		}
	}
	if sys == nil || sys.Spec.SystemServices == nil {
		return nil
	}
	listen := func(names []v1alpha1.ObjectName, pointer string, a Access) {
		for k, name := range names {
			a.Origin = b.m.tree.Origin(sys, fmt.Sprintf("%s/%d", pointer, k))
			for _, i := range b.members(name) {
				i.Access = append(i.Access, a)
			}
		}
	}
	ss := sys.Spec.SystemServices
	if ss.DNS != nil {
		listen(ss.DNS.ListenOn, "/spec/systemServices/dns/listenOn",
			Access{Name: "dns", Service: NewSet(one(protoUDP, 53), one(protoTCP, 53)), Source: EveryAddress})
	}
	if ss.NTP != nil && ss.NTP.Enabled {
		listen(ss.NTP.ListenOn, "/spec/systemServices/ntp/listenOn",
			Access{Name: "ntp", Service: NewSet(one(protoUDP, 123)), Source: EveryAddress})
	}
	for _, i := range b.m.Interfaces {
		if pool, ok := ss.DHCP[i.Name]; ok && on(pool.Enabled) {
			i.Access = append(i.Access, Access{
				Name: "dhcp", Service: Set{{DHCPServer, DHCPServer}}, Source: EveryAddress,
				Origin: b.m.tree.Origin(sys, "/spec/systemServices/dhcp/"+i.Name),
			})
		}
	}
	return nil
}
