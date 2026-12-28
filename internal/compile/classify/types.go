// Package classify implements Songbird's bit-vector policy compiler and the
// reference Go classifier used for fuzz equivalence testing against the eBPF
// data plane (M2-03, Test Plan §6 suite S3, R-014.4, R-046.1).
package classify

import (
	"net/netip"

	"github.com/songbird-fw/songbird-fw/internal/limits"
)

// Capacity constants mirroring bpf/c/types.h and ADR-0006.
const (
	BitmapWords        = 16
	MaxRulesets        = limits.Rulesets
	MaxRulesPerRuleset = limits.RulesPerRuleset
	MaxPortClasses     = limits.PortClasses
)

// Drop reason wire values mirroring enum drop_reason in bpf/c/types.h.
const (
	DropNone        uint16 = 0
	DropNoRuleset   uint16 = 4
	DropDefaultDeny uint16 = 5
	DropPolicyDrop  uint16 = 6
)

// Action is the verdict of a Policy.
type Action uint8

const (
	// ActionDrop rejects matching packets.
	ActionDrop Action = 0
	// ActionAccept permits matching packets.
	ActionAccept Action = 1
)

// IP protocol numbers. TCP, UDP and SCTP have ports; ICMP has a type and a code,
// which take their place (ICMPPort).
const (
	ProtoICMP = 1
	ProtoTCP  = 6
	ProtoUDP  = 17
	ProtoSCTP = 132

	// ProtoAny in a ServiceEntry matches every protocol. It is not 0, because 0 is
	// a protocol number too (IPv6 hop-by-hop options).
	ProtoAny = 256
)

// HasPorts reports whether packets of proto carry a number that a ServiceEntry can
// match: a destination port, or the type and code of ICMP.
func HasPorts(proto uint16) bool {
	return proto == ProtoTCP || proto == ProtoUDP || proto == ProtoSCTP || proto == ProtoICMP
}

// PortRange is an inclusive range [Min, Max] of ports, or of ICMP types and codes.
type PortRange struct {
	Min uint16
	Max uint16
}

// ICMPPort is the number that stands for an ICMP type and code.
func ICMPPort(typ, code uint8) uint16 { return uint16(typ)<<8 | uint16(code) }

// ICMPType is the range of an ICMP type with every code.
func ICMPType(typ uint8) PortRange { return PortRange{Min: ICMPPort(typ, 0), Max: ICMPPort(typ, 255)} }

// ServiceEntry matches a protocol and (optionally) one or more port ranges.
// ProtoAny matches every protocol and port. An empty Ports slice matches every
// port of that protocol; protocols without ports must leave it empty.
type ServiceEntry struct {
	Proto uint16
	Ports []PortRange
}

// Rule is one enabled Policy inside an effective RuleSet list.
type Rule struct {
	Name     string
	Src      []netip.Prefix // empty = any (::/0)
	Dst      []netip.Prefix // empty = any (::/0)
	Services []ServiceEntry // empty = any
	Action   Action
	IsDNAT   bool // true for dnat/both policies (ADR-0021)
}

// RuleSet is the effective Policy list for one directed (InIf, OutIf) pair.
type RuleSet struct {
	ID    uint16
	InIf  uint16
	OutIf uint16
	Rules []Rule
}

// Bitmap is a 1024-bit policy match mask (16 × uint64, little-endian bit order).
type Bitmap [BitmapWords]uint64

// Set marks bit idx (0 <= idx < MaxRulesPerRuleset).
func (b *Bitmap) Set(idx int) {
	b[idx>>6] |= 1 << (uint(idx) & 63)
}

// Has reports whether bit idx is set.
func (b *Bitmap) Has(idx int) bool {
	return (b[idx>>6] & (1 << (uint(idx) & 63))) != 0
}

// Or merges other into b in place.
func (b *Bitmap) Or(other Bitmap) {
	for i := range BitmapWords {
		b[i] |= other[i]
	}
}

// Packet is the normalised L3/L4 tuple passed to the classifier.
type Packet struct {
	InIf        uint16
	OutIf       uint16
	Src         [16]byte // 128-bit normalised (IPv4-mapped ::ffff:a.b.c.d)
	Dst         [16]byte
	Proto       uint8
	Dport       uint16 // destination port, or ICMPPort; ignored for other protocols
	IsDNAT      bool
	DNATRuleIdx uint16
}

// Verdict is the classifier result for one Packet.
type Verdict struct {
	Action     Action
	Matched    bool
	RulesetID  uint16
	RuleIdx    uint16
	DropReason uint16
}

// IPv4Mapped converts an IPv4 4-byte address to its 128-bit IPv4-mapped form.
func IPv4Mapped(a, b, c, d byte) [16]byte {
	return [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d}
}

// IPv4Prefix converts a standard IPv4 prefix (e.g. 10.0.0.0/8) into its
// 128-bit IPv4-mapped prefix (::ffff:10.0.0.0/104).
func IPv4Prefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4() {
		a4 := p.Addr().As4()
		mapped := netip.AddrFrom16(IPv4Mapped(a4[0], a4[1], a4[2], a4[3]))
		return netip.PrefixFrom(mapped, 96+p.Bits()).Masked()
	}
	return p
}

// AnyPrefix is the 128-bit ::/0 catch-all prefix.
var AnyPrefix = netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 0)

// ScopedRuleSet represents a configured RuleSet before Zone expansion (R-046.1).
// InZone/OutZone == 0 means the side targets a specific Interface rather than a Zone.
type ScopedRuleSet struct {
	Name        string
	InSpecific  bool // true = Interface, false = Zone
	OutSpecific bool // true = Interface, false = Zone
	Rules       []Rule
}

// ExpandEffectiveRules orders applicable RuleSets for a single (InIf, OutIf)
// pair by Zone specificity per R-046.1:
//  1. (Interface, Interface)
//  2. (Interface, Zone)
//  3. (Zone, Interface)
//  4. (Zone, Zone)
//
// Within the same specificity tier, input order is preserved.
func ExpandEffectiveRules(applicable []ScopedRuleSet) []Rule {
	rank := func(s ScopedRuleSet) int {
		switch {
		case s.InSpecific && s.OutSpecific:
			return 0
		case s.InSpecific && !s.OutSpecific:
			return 1
		case !s.InSpecific && s.OutSpecific:
			return 2
		default:
			return 3
		}
	}
	var out []Rule
	for tier := range 4 {
		for _, s := range applicable {
			if rank(s) == tier {
				out = append(out, s.Rules...)
			}
		}
	}
	return out
}
