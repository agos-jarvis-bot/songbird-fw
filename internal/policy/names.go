package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/compile"
)

// Names writes the traffic of a Difference with the names of the configuration.
type Names struct {
	comparison
	named []compile.NamedAddress
}

// NewNames uses the names of both configurations. An object that has other addresses
// now stands for the new ones.
func NewNames(old, next *compile.Model) *Names {
	n := &Names{comparison: comparison{old, next}}
	known := map[string]bool{}
	for _, m := range []*compile.Model{next, old} {
		for _, a := range m.Addresses {
			if !known[a.Name] && !slices.Equal(a.Set, compile.EveryAddress) {
				n.named = append(n.named, a)
			}
		}
		for _, a := range m.Addresses {
			known[a.Name] = true
		}
	}
	return n
}

func size(s compile.Set) uint64 {
	var n uint64
	for _, r := range s {
		n += uint64(r.Hi-r.Lo) + 1
	}
	return n
}

// possible is the set of addresses that can be behind an Interface, in the
// configuration that accepts the traffic.
func (n *Names) possible(name string, kind Kind) compile.Set {
	old, next := n.impossible(name)
	if kind == Closes {
		return compile.EveryAddress.Minus(old)
	}
	return compile.EveryAddress.Minus(next)
}

// Source says where the traffic comes from. "any" is every address that can be behind
// the Interface.
func (n *Names) Source(d Difference) string { return n.text(d.Src, n.possible(d.Way.From, d.Kind)) }

// Destination says where the client connects to.
func (n *Names) Destination(d Difference) string {
	switch {
	case d.Way.Address != "":
		return "the address of " + d.Way.Address
	case d.Way.Local && slices.Equal(d.Dst, compile.EveryAddress):
		return "the address of " + d.Way.From
	case d.Way.To != "":
		return n.text(d.Dst, n.possible(d.Way.To, d.Kind))
	}
	return n.text(d.Dst, compile.EveryAddress)
}

// fit is a named object and the part of it that can occur.
type fit struct {
	compile.NamedAddress
	here compile.Set
}

func (f fit) String() string {
	if len(f.Set) > 3 {
		return f.Name
	}
	return fmt.Sprintf("%s (%s)", f.Name, rangesText(f.Set))
}

// fits returns the objects with addresses in all: those that cover most first, and of
// two that cover the same the smaller object.
func (n *Names) fits(all compile.Set) []fit {
	var out []fit
	for _, a := range n.named {
		if here := a.Set.Intersect(all); len(here) > 0 {
			out = append(out, fit{a, here})
		}
	}
	slices.SortStableFunc(out, func(a, b fit) int {
		return cmp.Or(cmp.Compare(size(b.here), size(a.here)), cmp.Compare(size(a.Set), size(b.Set)))
	})
	return out
}

// text writes s, a subset of all, in the shortest way: as names and ranges, or as "any"
// or one name with exceptions.
func (n *Names) text(s, all compile.Set) string {
	missing := all.Minus(s)
	if len(missing) == 0 {
		return "any"
	}
	fits := n.fits(all)
	parts, onlyNames := cover(s, fits)
	best, length := strings.Join(parts, ", "), len(parts)
	if !onlyNames && len(s) < length {
		best, length = rangesText(s), len(s)
	}
	try := func(base string, missing compile.Set) {
		if except, _ := cover(missing, fits); 1+len(except) < length {
			best, length = base+" except "+strings.Join(except, ", "), 1+len(except)
		}
	}
	try("any", missing)
	for _, f := range fits {
		if len(s.Minus(f.here)) == 0 {
			try(f.String(), f.here.Minus(s))
		}
	}
	return best
}

// cover writes s with the largest objects that fit, and what remains as ranges.
func cover(s compile.Set, fits []fit) (out []string, onlyNames bool) {
	rest := s
	for _, f := range fits {
		if len(rest) == 0 {
			break
		}
		if len(f.here.Minus(s)) > 0 || len(f.here.Intersect(rest)) == 0 {
			continue
		}
		rest = rest.Minus(f.here)
		out = append(out, f.String())
	}
	for _, r := range rest {
		out = append(out, rangesText(compile.Set{r}))
	}
	return out, len(rest) == 0
}

// Service writes the services of the traffic.
func (n *Names) Service(d Difference) string {
	parts, except := serviceParts(d.Service), serviceParts(compile.EveryService.Minus(d.Service))
	if len(except) > 0 && len(except) < len(parts) {
		return "any except " + strings.Join(except, ", ")
	}
	return strings.Join(parts, ", ")
}

// rangesText writes addresses as subnets where possible: 10.0.0.0/8, 10.0.1.5-10.0.1.9.
func rangesText(s compile.Set) string {
	var out []string
	for _, r := range s {
		if p := r.Prefixes(); len(p) == 1 {
			out = append(out, strings.TrimSuffix(p[0].String(), "/32"))
			continue
		}
		out = append(out, fmt.Sprintf("%s-%s", compile.Address(r.Lo), compile.Address(r.Hi)))
	}
	return strings.Join(out, ", ")
}

// serviceParts writes services as tcp/443, udp/5000-5010, icmp/8, tcp (every port) and
// ip/47.
func serviceParts(s compile.Set) []string {
	if slices.Equal(s, compile.EveryService) {
		return []string{"any"}
	}
	var out []string
	for _, r := range s {
		last := r.Hi >> 16
		for proto := r.Lo >> 16; proto <= last; proto++ {
			// A run of protocols without ports is one part: ip/18-131.
			end := proto
			for end < last && protocolName(proto) == "" && protocolName(end+1) == "" {
				end++
			}
			if end > proto {
				out = append(out, fmt.Sprintf("ip/%d-%d", proto, end))
				proto = end
				continue
			}
			out = append(out, serviceRangeText(proto, max(r.Lo, proto<<16)&0xffff, min(r.Hi, proto<<16|0xffff)&0xffff))
		}
	}
	return out
}

func protocolName(proto uint32) string {
	return map[uint32]string{1: "icmp", 6: "tcp", 17: "udp", 132: "sctp"}[proto]
}

func serviceRangeText(proto, lo, hi uint32) string {
	name := protocolName(proto)
	switch {
	case name == "":
		return fmt.Sprintf("ip/%d", proto)
	case lo == 0 && hi == 0xffff:
		return name
	case proto == 1 && lo&0xff == 0 && hi&0xff == 0xff && lo>>8 == hi>>8:
		return fmt.Sprintf("icmp/%d", lo>>8)
	case proto == 1 && lo == hi:
		return fmt.Sprintf("icmp/%d/%d", lo>>8, lo&0xff)
	case proto == 1:
		return fmt.Sprintf("icmp/%d/%d-%d/%d", lo>>8, lo&0xff, hi>>8, hi&0xff)
	case lo == hi:
		return fmt.Sprintf("%s/%d", name, lo)
	}
	return fmt.Sprintf("%s/%d-%d", name, lo, hi)
}
