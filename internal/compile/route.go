package compile

import (
	"math"
	"net/netip"
	"slices"
)

// Route is where the configuration sends an address.
type Route struct {
	// Interfaces that can lead to the address. More than one means that the
	// configuration alone does not decide.
	Interfaces []*Interface
	// Connected is true when the address is in a subnet of those Interfaces, so
	// nothing else can lead to it.
	Connected bool
}

// Leads reports whether i is one of the Interfaces of the route.
func (r Route) Leads(i *Interface) bool {
	for _, x := range r.Interfaces {
		if x == i {
			return true
		}
	}
	return false
}

// Route finds the Interfaces that lead to a, as the kernel will with the routes of
// this configuration: the longest subnet that contains it, otherwise the default
// gateways. An Interface with DHCP can get a default gateway too. Static routes are
// not part of the configuration yet.
func (m *Model) Route(a netip.Addr) Route {
	best := -1
	var r Route
	for _, i := range m.Interfaces {
		if !i.Up {
			continue
		}
		for _, p := range i.Subnets {
			if !p.Contains(a) || p.Bits() < best {
				continue
			}
			if p.Bits() > best {
				best, r.Interfaces = p.Bits(), nil
			}
			if !r.Leads(i) {
				r.Interfaces = append(r.Interfaces, i)
			}
		}
	}
	if best >= 0 {
		r.Connected = true
		return r
	}
	for _, i := range m.Interfaces {
		if i.Up && (i.Gateway || i.Dynamic) {
			r.Interfaces = append(r.Interfaces, i)
		}
	}
	return r
}

// Owner returns the Interface that has the address a, or nil. An address given by
// DHCP is not known here.
func (m *Model) Owner(a netip.Addr) *Interface {
	for _, i := range m.Interfaces {
		for _, p := range i.Subnets {
			if i.Up && p.Addr() == a {
				return i
			}
		}
	}
	return nil
}

// Forwardable reports whether the firewall can forward packets to a at all: not
// loopback, multicast, reserved or broadcast addresses.
func (m *Model) Forwardable(a netip.Addr) bool {
	first := a.As4()[0]
	if first == 0 || first == 127 || first >= 224 {
		return false
	}
	for _, i := range m.Interfaces {
		for _, p := range i.Subnets {
			if i.Up && p.Bits() < 31 && AddressNumber(a) == prefixRange(p).Hi {
				return false
			}
		}
	}
	return true
}

// Behind returns the addresses that are behind i: a route through i leads there.
func (m *Model) Behind(i *Interface) Set {
	// Between two neighbouring cuts every address has the same answer.
	cuts := []uint64{0, 1 << 24, 127 << 24, 128 << 24, 224 << 24}
	for _, x := range m.Interfaces {
		for _, p := range x.Subnets {
			r, own := prefixRange(p), uint64(AddressNumber(p.Addr()))
			cuts = append(cuts, uint64(r.Lo), uint64(r.Hi), uint64(r.Hi)+1, own, own+1)
		}
	}
	slices.Sort(cuts)
	cuts = append(slices.Compact(cuts), math.MaxUint32+1)
	var out []Range
	for n, lo := range cuts[:len(cuts)-1] {
		if lo == cuts[n+1] {
			continue
		}
		a := Address(uint32(lo)) // #nosec G115 -- below 2^32
		if m.Route(a).Leads(i) && m.Forwardable(a) && m.Owner(a) == nil {
			out = append(out, Range{uint32(lo), uint32(cuts[n+1] - 1)}) // #nosec G115 -- below 2^32
		}
	}
	return NewSet(out...)
}
