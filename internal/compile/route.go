package compile

import "net/netip"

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
