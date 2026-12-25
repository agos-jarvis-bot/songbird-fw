package compile

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
)

// Range is an inclusive range of numbers: IPv4 addresses or Service numbers.
type Range struct{ Lo, Hi uint32 }

// Set is a set of numbers, kept as sorted ranges with a gap between them. The zero
// value is the empty set and matches nothing.
type Set []Range

// NewSet builds a Set from ranges in any order, overlapping or not.
func NewSet(ranges ...Range) Set {
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b Range) int { return cmp.Compare(a.Lo, b.Lo) })
	var s Set
	for _, r := range sorted {
		if n := len(s); n > 0 && uint64(r.Lo) <= uint64(s[n-1].Hi)+1 {
			s[n-1].Hi = max(s[n-1].Hi, r.Hi)
			continue
		}
		s = append(s, r)
	}
	return s
}

// Contains reports whether v is in s.
func (s Set) Contains(v uint32) bool {
	_, found := slices.BinarySearchFunc(s, v, func(r Range, v uint32) int {
		switch {
		case r.Hi < v:
			return -1
		case r.Lo > v:
			return 1
		}
		return 0
	})
	return found
}

// Union returns the numbers that are in s, in t or in both.
func (s Set) Union(t Set) Set { return NewSet(slices.Concat(s, t)...) }

// Minus returns the numbers that are in s but not in t.
func (s Set) Minus(t Set) Set {
	var out Set
	for _, r := range s {
		lo := uint64(r.Lo)
		for _, x := range t {
			if uint64(x.Hi) < lo || x.Lo > r.Hi {
				continue
			}
			if uint64(x.Lo) > lo {
				out = append(out, Range{uint32(lo), x.Lo - 1}) // #nosec G115 -- lo < x.Lo
			}
			lo = uint64(x.Hi) + 1
		}
		if lo <= uint64(r.Hi) {
			out = append(out, Range{uint32(lo), r.Hi}) // #nosec G115 -- lo <= r.Hi
		}
	}
	return out
}

// Intersect returns the numbers that are in both sets.
func (s Set) Intersect(t Set) Set { return s.Minus(s.Minus(t)) }

// EveryAddress is the set of all IPv4 addresses.
var EveryAddress = Set{{0, math.MaxUint32}}

// AddressNumber is the number of an IPv4 address.
func AddressNumber(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// Address is the inverse of AddressNumber.
func Address(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

func prefixRange(p netip.Prefix) Range {
	lo := AddressNumber(p.Masked().Addr())
	return Range{lo, lo | uint32(uint64(1)<<(32-p.Bits())-1)} // #nosec G115 -- at most 2^32-1
}

// Prefixes splits an address range into the smallest list of CIDR subnets.
func (r Range) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	for lo, hi := uint64(r.Lo), uint64(r.Hi); lo <= hi; {
		// The largest block that starts at lo and does not pass hi.
		size := min(bits.TrailingZeros64(lo|1<<32), bits.Len64(hi-lo+1)-1)
		out = append(out, netip.PrefixFrom(Address(uint32(lo)), 32-size)) // #nosec G115 -- lo <= hi < 2^32
		lo += 1 << size
	}
	return out
}

// A Service number is protocol << 16 | port. ICMP has type << 8 | code in place of
// the port; protocols without ports have 0. So one Set can hold any mix of services.

// IP protocol numbers.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoSCTP   = 132
	anyService  = 1<<24 - 1 // highest Service number
	everyPort   = 1<<16 - 1
	icmpAnyCode = 1<<8 - 1
)

// EveryService is the set of all Service numbers.
var EveryService = Set{{0, anyService}}

// Service numbers of DHCP: requests go to the server, answers to the client.
const (
	DHCPServer = protoUDP<<16 | 67
	DHCPClient = protoUDP<<16 | 68
)

// ServiceNumber is the number of a protocol and a port, or of an ICMP type and code
// (type << 8 | code).
func ServiceNumber(proto uint8, port uint16) uint32 { return uint32(proto)<<16 | uint32(port) }

// SplitService is the inverse of ServiceNumber.
func SplitService(n uint32) (proto uint8, port uint16) {
	return uint8(n >> 16), uint16(n & everyPort) // #nosec G115 -- 8 and 16 bits
}

// ServiceString writes a Service number as tcp/443, icmp/8/0 or ip/47.
func ServiceString(n uint32) string {
	proto, port := SplitService(n)
	switch proto {
	case protoTCP:
		return fmt.Sprintf("tcp/%d", port)
	case protoUDP:
		return fmt.Sprintf("udp/%d", port)
	case protoSCTP:
		return fmt.Sprintf("sctp/%d", port)
	case protoICMP:
		return fmt.Sprintf("icmp/%d/%d", port>>8, port&icmpAnyCode)
	}
	return fmt.Sprintf("ip/%d", proto)
}
