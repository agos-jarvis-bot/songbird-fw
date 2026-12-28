package validate

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Rule IDs of the semantic layer. They are the ones of the table in
// schema/README.md ("Semantic rules"), and every finding carries its ID.
const (
	RuleUniqueName               = "unique-name"
	RuleDerivedNameReserved      = "derived-name-reserved"
	RuleDuplicateHex             = "duplicate-hex"
	RulePredefinedHex            = "predefined-hex"
	RulePredefinedUnknown        = "predefined-unknown"
	RulePredefinedShadow         = "predefined-shadow"
	RulePredefinedImmutable      = "predefined-immutable"
	RuleAnyProtocol              = "any-protocol"
	RuleDanglingRef              = "dangling-ref"
	RuleWrongKind                = "wrong-kind"
	RuleVLANParent               = "vlan-parent"
	RuleDuplicateVLAN            = "duplicate-vlan"
	RuleDuplicateDevice          = "duplicate-device"
	RulePDSource                 = "pd-source"
	RuleZoneOverlap              = "zone-overlap"
	RuleRangeOrder               = "range-order"
	RuleRangeFamily              = "range-family"
	RuleCIDR                     = "cidr"
	RuleIPAddress                = "ip-address"
	RuleSameEndpoint             = "same-endpoint"
	RuleDuplicatePair            = "duplicate-pair"
	RuleDuplicateRule            = "duplicate-rule"
	RuleMACAsDestination         = "mac-as-destination"
	RuleBoundAddress             = "bound-address"
	RuleUnsupportedAddressKind   = "unsupported-address-kind"
	RuleNATAddressKind           = "nat-address-kind"
	RuleDNATDestination          = "dnat-destination"
	RuleDNATAnyOriginal          = "dnat-any-original"
	RuleDNATServiceFromShape     = "dnat-service-from-shape"
	RuleDNATServiceMismatch      = "dnat-service-mismatch"
	RuleDNATOverlap              = "dnat-overlap"
	RuleDNATManagementPort       = "dnat-management-port"
	RuleDNATForeignAddress       = "dnat-foreign-address"
	RuleSystemSingleton          = "system-singleton"
	RuleDNS64WithoutNAT64        = "dns64-without-nat64"
	RuleRecursiveUpstreams       = "recursive-upstreams"
	RuleDHCPNeedsStatic          = "dhcp-needs-static"
	RuleDHCPRangeOrder           = "dhcp-range-order"
	RuleDHCPRangeSubnet          = "dhcp-range-subnet"
	RuleDHCPRangeOwnAddress      = "dhcp-range-own-address"
	RuleDHCPGatewaySubnet        = "dhcp-gateway-subnet"
	RuleDHCPReservationSubnet    = "dhcp-reservation-subnet"
	RuleDHCPReservationDup       = "dhcp-reservation-dup"
	RuleDHCPAdvertisesSilentServ = "dhcp-advertises-silent-service"
	RuleSubnetOverlap            = "subnet-overlap"
	RuleGatewaySubnet            = "gateway-subnet"
	RuleGroupInterface           = "group-interface"
	RuleDuplicateProtocol        = "duplicate-protocol"
	RuleDHCPGatewayInRange       = "dhcp-gateway-in-range"
	RuleDHCPReservationOwnAddr   = "dhcp-reservation-own-address"
	RuleListenOnTwice            = "listen-on-twice"
	RuleCapacity                 = "capacity"
)

// Rules lists every rule ID of the semantic layer. A test keeps it equal to
// the table in schema/README.md.
var Rules = []string{
	RuleUniqueName, RuleDerivedNameReserved, RuleDuplicateHex, RulePredefinedHex, RulePredefinedUnknown,
	RulePredefinedShadow, RulePredefinedImmutable, RuleAnyProtocol, RuleDanglingRef, RuleWrongKind,
	RuleVLANParent, RuleDuplicateVLAN, RuleDuplicateDevice, RulePDSource, RuleZoneOverlap, RuleRangeOrder,
	RuleRangeFamily, RuleCIDR, RuleIPAddress, RuleSameEndpoint, RuleDuplicatePair, RuleDuplicateRule,
	RuleMACAsDestination, RuleBoundAddress, RuleUnsupportedAddressKind, RuleNATAddressKind, RuleDNATDestination,
	RuleDNATAnyOriginal, RuleDNATServiceFromShape, RuleDNATServiceMismatch,
	RuleDNATOverlap, RuleDNATManagementPort, RuleDNATForeignAddress,
	RuleSystemSingleton, RuleDNS64WithoutNAT64, RuleRecursiveUpstreams, RuleDHCPNeedsStatic,
	RuleDHCPRangeOrder, RuleDHCPRangeSubnet, RuleDHCPRangeOwnAddress, RuleDHCPGatewaySubnet,
	RuleDHCPReservationSubnet, RuleDHCPReservationDup, RuleDHCPAdvertisesSilentServ,
	RuleSubnetOverlap, RuleGatewaySubnet, RuleGroupInterface, RuleDuplicateProtocol,
	RuleDHCPGatewayInRange, RuleDHCPReservationOwnAddr, RuleListenOnTwice,
	RuleCapacity,
}

// Namespaces: objects of the kinds in one namespace share their names.
const (
	nsAddress = "address" // Address, AddressGroup
	nsService = "service" // Service, ServiceGroup
	nsNetwork = "network" // Interface, Zone
	nsRuleSet = "ruleset"
	nsColor   = "color"
	nsSystem  = "system"
)

var namespaceOf = map[string]string{
	v1alpha1.KindAddress: nsAddress, v1alpha1.KindAddressGroup: nsAddress,
	v1alpha1.KindService: nsService, v1alpha1.KindServiceGroup: nsService,
	v1alpha1.KindInterface: nsNetwork, v1alpha1.KindZone: nsNetwork,
	v1alpha1.KindRuleSet: nsRuleSet, v1alpha1.KindColor: nsColor, v1alpha1.KindSystem: nsSystem,
}

// derivedSuffix ends the reserved name of an Interface's own addresses
// (`<interface>-addresses`, issue #14).
const derivedSuffix = "-addresses"

// Semantic checks the rules that JSON Schema cannot express: references,
// uniqueness, consistency between objects. It is pure (no I/O, no clock, no
// global state) and expects a tree whose objects passed the schema layer.
func Semantic(t *config.Tree) []diag.Issue {
	c := &checker{t: t, ns: map[string]map[string]v1alpha1.Object{}, zoneOf: map[string]string{}}
	c.indexNames()
	c.derivedNames()
	c.colors()
	c.colorReferences()
	c.interfaces()
	c.subnetOverlaps()
	c.gateways()
	c.duplicateVLANsAndDevices()
	c.zones()
	c.addresses()
	c.groups()
	c.groupInterfaces()
	c.predefined()
	c.duplicateProtocols()
	c.systems()
	c.dhcpNetworkRules()
	c.listenOnTwice()
	c.ruleSets()
	c.dnatConflicts()
	c.capacity()
	diag.Sort(c.out)
	return c.out
}

type checker struct {
	t      *config.Tree
	out    []diag.Issue
	ns     map[string]map[string]v1alpha1.Object // namespace -> name -> first object
	zoneOf map[string]string                     // Interface name -> Zone name
}

func name(o v1alpha1.Object) string { return string(o.GetMetadata().Name) }

// report adds an error at a JSON pointer of obj.
func (c *checker) report(obj v1alpha1.Object, rule, pointer, format string, args ...any) {
	c.add(diag.Error, obj, rule, pointer, fmt.Sprintf(format, args...))
}

// warn adds a warning at a JSON pointer of obj. A warning is reported but does
// not block the configuration.
func (c *checker) warn(obj v1alpha1.Object, rule, pointer, format string, args ...any) {
	c.add(diag.Warning, obj, rule, pointer, fmt.Sprintf(format, args...))
}

func (c *checker) add(severity diag.Severity, obj v1alpha1.Object, rule, pointer, message string) {
	c.out = append(c.out, diag.Issue{
		Severity: severity, Rule: rule, Kind: obj.GetKind(), Name: name(obj),
		Path: pointer, Origin: c.t.Origin(obj, pointer), Message: message,
	})
}

// ref resolves a reference. A missing target is a dangling-ref; a target of a
// kind that the field does not accept is a wrong-kind, and is still returned,
// so that checks on it can follow.
func (c *checker) ref(obj v1alpha1.Object, namespace, target, pointer string, allowed ...string) v1alpha1.Object {
	t := c.ns[namespace][target]
	if t == nil {
		c.report(obj, RuleDanglingRef, pointer, "references unknown object '%s'", target)
		return nil
	}
	if len(allowed) > 0 && !slices.Contains(allowed, t.GetKind()) {
		c.report(obj, RuleWrongKind, pointer, "references %s/%s, expected one of %v", t.GetKind(), target, allowed)
	}
	return t
}

func (c *checker) indexNames() {
	for _, o := range c.t.Objects() {
		ns := namespaceOf[o.GetKind()]
		if c.ns[ns] == nil {
			c.ns[ns] = map[string]v1alpha1.Object{}
		}
		first, dup := c.ns[ns][name(o)]
		if dup {
			c.report(o, RuleUniqueName, "/metadata/name", "name already used by %s (shared %s namespace)", c.where(first), ns)
			continue
		}
		c.ns[ns][name(o)] = o
	}
}

// where names an object by file and line, for "already defined by" messages.
func (c *checker) where(o v1alpha1.Object) string {
	origin := c.t.Origin(o, "")
	if origin.Line > 0 {
		return fmt.Sprintf("%s:%d", origin.File, origin.Line)
	}
	return origin.File
}

func (c *checker) derivedNames() {
	for _, o := range c.t.Objects() {
		if o.GetKind() != v1alpha1.KindAddress && o.GetKind() != v1alpha1.KindAddressGroup {
			continue
		}
		n := name(o)
		base, ok := strings.CutSuffix(n, derivedSuffix)
		if !ok {
			continue
		}
		if i, found := c.ns[nsNetwork][base]; found && i.GetKind() == v1alpha1.KindInterface {
			c.report(o, RuleDerivedNameReserved, "/metadata/name",
				"'%s' is the derived name of the addresses of Interface '%s'; choose another name", n, base)
		}
	}
}

func (c *checker) colors() {
	seen := map[string]string{} // lower-case hex -> Color name
	for _, col := range c.t.Colors {
		hex := strings.ToLower(string(col.Spec.Hex))
		if other, dup := seen[hex]; dup {
			c.report(col, RuleDuplicateHex, "/spec/hex",
				"hex %s already used by Color '%s' (two names for one colour defeats the classification)", col.Spec.Hex, other)
		}
		seen[hex] = name(col)
		expected, inPalette := config.PredefinedPalette[name(col)]
		switch {
		case col.Spec.Predefined != nil && *col.Spec.Predefined:
			if !inPalette {
				c.report(col, RulePredefinedUnknown, "/spec/predefined",
					"'%s' is marked predefined but is not in the shipped palette %v", name(col), sortedKeys(config.PredefinedPalette))
			} else if strings.ToLower(expected) != hex {
				c.report(col, RulePredefinedHex, "/spec/hex",
					"predefined colour '%s' must keep hex %s; annotate metadata.comment instead, or define a new Color", name(col), expected)
			}
		case inPalette:
			c.report(col, RulePredefinedShadow, "/metadata/name",
				"'%s' is a predefined colour name; set predefined: true or choose another name", name(col))
		}
	}
}

func (c *checker) colorReferences() {
	for _, o := range c.t.Objects() {
		if col := o.GetMetadata().Color; col != nil {
			c.ref(o, nsColor, string(*col), "/metadata/color", v1alpha1.KindColor)
		}
	}
}

func (c *checker) interfaces() {
	for _, itf := range c.t.Interfaces {
		if itf.Spec.Type == v1alpha1.InterfaceTypeVLAN && itf.Spec.Parent != nil {
			if p := c.ref(itf, nsNetwork, string(*itf.Spec.Parent), "/spec/parent", v1alpha1.KindInterface); p != nil {
				if pi, ok := p.(*v1alpha1.Interface); !ok || pi.Spec.Type != v1alpha1.InterfaceTypePhysical {
					c.report(itf, RuleVLANParent, "/spec/parent", "parent of a VLAN Interface must be a physical Interface")
				}
			}
		}
		if itf.Spec.IPv6 == nil || itf.Spec.IPv6.RouterAdvertisement == nil || itf.Spec.IPv6.RouterAdvertisement.DelegatedPrefixFrom == nil {
			continue
		}
		pointer := "/spec/ipv6/routerAdvertisement/delegatedPrefixFrom"
		from := string(*itf.Spec.IPv6.RouterAdvertisement.DelegatedPrefixFrom)
		if src := c.ref(itf, nsNetwork, from, pointer, v1alpha1.KindInterface); src != nil {
			if si, ok := src.(*v1alpha1.Interface); !ok || si.Spec.IPv6 == nil || si.Spec.IPv6.Mode != v1alpha1.IPv6ModeDHCPv6PD {
				c.report(itf, RulePDSource, pointer, "delegatedPrefixFrom '%s' is not in dhcpv6-pd mode", name(src))
			}
		}
	}
}

func (c *checker) duplicateVLANsAndDevices() {
	type vlanKey struct {
		parent string
		id     v1alpha1.VLANID
	}
	seenVLAN := map[vlanKey]*v1alpha1.Interface{}
	seenDevice := map[string]*v1alpha1.Interface{}
	for _, itf := range c.t.Interfaces {
		if itf.Spec.Type == v1alpha1.InterfaceTypeVLAN {
			if itf.Spec.Parent == nil || itf.Spec.VLANID == nil {
				continue
			}
			k := vlanKey{string(*itf.Spec.Parent), *itf.Spec.VLANID}
			if first, dup := seenVLAN[k]; dup {
				c.report(itf, RuleDuplicateVLAN, "/spec/vlanId", "VLAN %d on '%s' already defined by %s", k.id, k.parent, name(first))
			}
			seenVLAN[k] = itf
			continue
		}
		if itf.Spec.Device == nil {
			continue
		}
		dev := string(*itf.Spec.Device)
		if first, dup := seenDevice[dev]; dup {
			c.report(itf, RuleDuplicateDevice, "/spec/device", "device '%s' already used by %s", dev, name(first))
		}
		seenDevice[dev] = itf
	}
}

func (c *checker) zones() {
	for _, z := range c.t.Zones {
		for i, member := range z.Spec.Interfaces {
			target := c.ref(z, nsNetwork, string(member), fmt.Sprintf("/spec/interfaces/%d", i), v1alpha1.KindInterface)
			if target == nil {
				continue
			}
			if other, taken := c.zoneOf[string(member)]; taken {
				c.report(z, RuleZoneOverlap, fmt.Sprintf("/spec/interfaces/%d", i), "Interface '%s' already belongs to Zone '%s'", member, other)
			}
			c.zoneOf[string(member)] = name(z)
		}
	}
}

func (c *checker) addresses() {
	for _, a := range c.t.Addresses {
		if a.Spec.Interface != nil {
			c.ref(a, nsNetwork, string(*a.Spec.Interface), "/spec/interface", v1alpha1.KindInterface)
		}
		if r := a.Spec.Range; r != nil {
			start, ok1 := c.addr(a, "/spec/range/start", string(r.Start))
			end, ok2 := c.addr(a, "/spec/range/end", string(r.End))
			if ok1 && ok2 {
				switch {
				case start.Is4() != end.Is4():
					c.report(a, RuleRangeFamily, "/spec/range", "range start and end must be the same IP family")
				case start.Compare(end) > 0:
					c.report(a, RuleRangeOrder, "/spec/range", "range start must be <= end")
				}
			}
		}
		if a.Spec.Subnet != nil {
			if _, err := netip.ParsePrefix(string(*a.Spec.Subnet)); err != nil {
				c.report(a, RuleCIDR, "/spec/subnet", "%q is not a valid CIDR prefix", string(*a.Spec.Subnet))
			}
		}
	}
}

// addr parses an IP address; a value the schema let through but that is not an
// address (its IPv6 pattern is loose) is reported.
func (c *checker) addr(obj v1alpha1.Object, pointer, s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		c.report(obj, RuleIPAddress, pointer, "%q is not an IP address", s)
		return netip.Addr{}, false
	}
	return a, true
}

// groups: groups are flat (team decision 2026-10-19); members must be leaf
// objects of the right kind.
func (c *checker) groups() {
	for _, g := range c.t.AddressGroups {
		if g.Spec.Interface != nil {
			c.ref(g, nsNetwork, string(*g.Spec.Interface), "/spec/interface", v1alpha1.KindInterface)
		}
		for i, m := range g.Spec.Members {
			c.ref(g, nsAddress, string(m), fmt.Sprintf("/spec/members/%d", i), v1alpha1.KindAddress)
		}
	}
	for _, g := range c.t.ServiceGroups {
		for i, m := range g.Spec.Members {
			c.ref(g, nsService, string(m), fmt.Sprintf("/spec/members/%d", i), v1alpha1.KindService)
		}
	}
}

// predefined: the shipped objects are immutable, and only they may use
// predefined: true and protocol: any. Missing ones were added by BuildTree.
func (c *checker) predefined() {
	check := func(namespace, n string, matches func(v1alpha1.Object) bool, expected string) {
		o := c.ns[namespace][n]
		if o != nil && !matches(o) {
			c.report(o, RulePredefinedImmutable, "/spec", "predefined %s '%s' must be exactly %s", namespace, n, expected)
		}
	}
	check(nsAddress, config.AnyAddress, isShippedAddress("0.0.0.0/0"), `{"subnet": "0.0.0.0/0", "predefined": true}`)
	check(nsAddress, config.Any6Address, isShippedAddress("::/0"), `{"subnet": "::/0", "predefined": true}`)
	check(nsService, config.AnyService, isShippedAnyService, `{"protocols": [{"protocol": "any"}], "predefined": true}`)

	for _, a := range c.t.Addresses {
		if a.Spec.Predefined != nil && *a.Spec.Predefined && name(a) != config.AnyAddress && name(a) != config.Any6Address {
			c.report(a, RulePredefinedUnknown, "/spec/predefined", "'%s' is marked predefined but is not a shipped object", name(a))
		}
	}
	for _, s := range c.t.Services {
		predefined := s.Spec.Predefined != nil && *s.Spec.Predefined
		if predefined && name(s) != config.AnyService {
			c.report(s, RulePredefinedUnknown, "/spec/predefined", "'%s' is marked predefined but is not a shipped object", name(s))
		}
		if predefined {
			continue
		}
		for i, p := range s.Spec.Protocols {
			if p.Protocol == v1alpha1.ProtocolAny {
				c.report(s, RuleAnyProtocol, fmt.Sprintf("/spec/protocols/%d/protocol", i),
					"protocol 'any' is allowed only in the predefined Service 'any'")
			}
		}
	}
}

func isShippedAddress(subnet string) func(v1alpha1.Object) bool {
	return func(o v1alpha1.Object) bool {
		a, ok := o.(*v1alpha1.Address)
		if !ok {
			return false
		}
		s := a.Spec
		return s.Subnet != nil && string(*s.Subnet) == subnet && s.Predefined != nil && *s.Predefined &&
			s.Interface == nil && s.Range == nil && s.FQDN == nil && s.MAC == nil
	}
}

func isShippedAnyService(o v1alpha1.Object) bool {
	s, ok := o.(*v1alpha1.Service)
	if !ok || s.Spec.Predefined == nil || !*s.Spec.Predefined || len(s.Spec.Protocols) != 1 {
		return false
	}
	p := s.Spec.Protocols[0]
	return p.Protocol == v1alpha1.ProtocolAny && p.Port == nil && p.ICMPType == nil && p.ICMPCode == nil && p.ProtocolNumber == nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
