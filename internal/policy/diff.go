package policy

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/compile"
)

// Kind says what a change does to a piece of traffic.
type Kind int

// Kinds, the most important first.
const (
	Opens   Kind = iota // was dropped, is accepted
	Closes              // was accepted, is dropped
	Changes             // accepted before and after, but translated differently
)

// Way is a way through or into the firewall.
type Way struct {
	From string // Interface
	// To is the Interface where the traffic leaves. It is "" for a connection to a
	// published address, or to the firewall itself when Local is true.
	To    string
	Local bool
	// Address is the Interface whose address the client connects to, when the
	// configuration does not know that address (DHCP).
	Address string
}

// Difference is traffic that the two configurations treat differently.
type Difference struct {
	Kind Kind
	Way  Way
	Traffic
	Old, New Result
}

// Traffic is every combination of the three sets.
type Traffic struct{ Src, Dst, Service compile.Set }

// Result is what a configuration does with a piece of traffic.
type Result struct {
	Accept bool
	// Rule decides; nil when none does. Access is the service of the firewall that
	// accepts instead.
	Rule   *compile.Rule
	Access *compile.Access
	// Target is where a published connection goes; Source is what replaces the source
	// address, "" when it stays.
	Target, Source string
}

type result struct {
	Result
	// key holds everything that makes a difference to the traffic.
	key string
}

// Diff finds all traffic that two configurations treat differently. It looks at every
// address and every service, not at a sample.
// Routes count too: moving a subnet to another Interface changes which rules its hosts
// meet.
func Diff(old, next *compile.Model) []Difference {
	var out []Difference
	c := &comparison{old, next}
	names := interfaceNames(old, next)
	// When one configuration does not know an address, both are compared by the name of
	// the Interface: "the address of wan".
	var byName []string
	var unknown compile.Set
	for _, name := range names {
		if isDynamic(old, name) || isDynamic(next, name) {
			byName = append(byName, name)
			unknown = unknown.Union(ownAddresses(old, name)).Union(ownAddresses(next, name))
		}
	}
	for _, from := range names {
		for _, to := range names {
			if from != to {
				out = append(out, c.way(Way{From: from, To: to}, forwarded(old, from, to), forwarded(next, from, to))...)
			}
		}
		out = append(out, c.way(Way{From: from}, published(old, from, "", unknown), published(next, from, "", unknown))...)
		known := !slices.Contains(byName, from)
		out = append(out, c.way(Way{From: from, Local: true}, local(old, from, known), local(next, from, known))...)
		for _, name := range byName {
			out = append(out, c.way(Way{From: from, Address: name}, published(old, from, name, nil), published(next, from, name, nil))...)
		}
	}
	slices.SortStableFunc(out, func(a, b Difference) int { return int(a.Kind) - int(b.Kind) })
	return out
}

func interfaceNames(models ...*compile.Model) []string {
	var out []string
	for _, m := range models {
		for _, i := range m.Interfaces {
			if !slices.Contains(out, i.Name) {
				out = append(out, i.Name)
			}
		}
	}
	return out
}

func upInterface(m *compile.Model, name string) *compile.Interface {
	if i := m.Interface(name); i != nil && i.Up {
		return i
	}
	return nil
}

func isDynamic(m *compile.Model, name string) bool {
	i := upInterface(m, name)
	return i != nil && i.Dynamic
}

// ownAddresses has the known addresses of an Interface that is up.
func ownAddresses(m *compile.Model, name string) compile.Set {
	var out compile.Set
	if i := upInterface(m, name); i != nil {
		for _, p := range i.Subnets {
			n := compile.AddressNumber(p.Addr())
			out = out.Union(compile.Set{{Lo: n, Hi: n}})
		}
	}
	return out
}

// translatesAddressOf reports whether t matches connections to the address of an
// Interface, known or not.
func translatesAddressOf(m *compile.Model, t *compile.Translation, name string) bool {
	return slices.Contains(t.Interfaces, name) || slices.Equal(t.Destination, compile.EveryAddress) ||
		len(t.Destination.Intersect(ownAddresses(m, name))) > 0
}

type comparison struct{ old, next *compile.Model }

// elsewhere returns the addresses that are not behind an Interface: no route leads
// there.
func elsewhere(m *compile.Model, name string) compile.Set {
	if i := upInterface(m, name); i != nil {
		return compile.EveryAddress.Minus(m.Behind(i))
	}
	return compile.EveryAddress
}

// dhcp has the services of DHCP. Sent to the firewall itself, they are decided before
// everything else and without a source check (dataplane.md §5).
var dhcp = compile.NewSet(compile.Range{Lo: compile.DHCPServer, Hi: compile.DHCPServer}, compile.Range{Lo: compile.DHCPClient, Hi: compile.DHCPClient})

var broadcast = compile.Set{{Lo: 1<<32 - 1, Hi: 1<<32 - 1}}

// way compares two lists of boxes. In each list the first box that contains the
// traffic decides; without one it is dropped.
func (c *comparison) way(way Way, old, next []box) []Difference {
	if len(old) == 0 && len(next) == 0 {
		return nil
	}
	// The source check drops what cannot come from there (R-060), and what is not
	// behind the other Interface does not leave through it.
	before, after := []box{every()}, []box{every()}
	before[0].src, after[0].src = elsewhere(c.old, way.From), elsewhere(c.next, way.From)
	if way.Local {
		before[0].service = compile.EveryService.Minus(dhcp)
		after[0].service = before[0].service
	}
	if way.To != "" {
		before, after = append(before, every()), append(after, every())
		before[1].dst, after[1].dst = elsewhere(c.old, way.To), elsewhere(c.next, way.To)
	}
	old, next = append(before, old...), append(after, next...)
	s := newSpace(slices.Concat(old, next))
	type pair struct{ old, next int } // numbers of the deciding boxes, -1 for none
	changed := map[pair]cells{}
	s.each(func(src, dst, service int, boxes []int) {
		p := pair{-1, -1}
		for _, n := range boxes {
			if n < len(old) && p.old < 0 {
				p.old = n
			}
			if n >= len(old) {
				p.next = n - len(old)
				break
			}
		}
		// Not possible is the same as not accepted by any rule.
		if p.old < len(before) {
			p.old = -1
		}
		if p.next < len(after) {
			p.next = -1
		}
		if resultOf(old, p.old).key == resultOf(next, p.next).key {
			return
		}
		if changed[p] == nil {
			changed[p] = cells{}
		}
		changed[p].add(src, dst, service)
	})
	var out []Difference
	for _, p := range slices.SortedFunc(maps.Keys(changed), func(a, b pair) int {
		if a.next != b.next {
			return a.next - b.next
		}
		return a.old - b.old
	}) {
		before, after := resultOf(old, p.old), resultOf(next, p.next)
		kind := Changes
		switch {
		case !before.Accept:
			kind = Opens
		case !after.Accept:
			kind = Closes
		}
		for _, b := range changed[p].boxes(s) {
			out = append(out, Difference{Kind: kind, Way: way, Traffic: Traffic{b.src, b.dst, b.service}, Old: before.Result, New: after.Result})
		}
	}
	return out
}

func resultOf(boxes []box, n int) result {
	if n < 0 {
		return result{}
	}
	return boxes[n].result
}

// every is a box for everything, to be narrowed.
func every() box {
	return box{src: compile.EveryAddress, dst: compile.EveryAddress, service: compile.EveryService}
}

func sourceKey(r *compile.Rule, to *compile.Interface) (text, key string) {
	switch {
	case r.SNAT == nil:
		return "", ""
	case r.SNAT.Address == "":
		return "the address of " + to.Name, "address of " + to.Name
	}
	return r.SNAT.Address, "pool " + rangesText(r.SNAT.Pool)
}

// forwarded has the boxes for traffic from one Interface to another whose destination
// is not translated.
func forwarded(m *compile.Model, fromName, toName string) []box {
	from, to := upInterface(m, fromName), upInterface(m, toName)
	if from == nil || to == nil {
		return nil
	}
	p := m.Pair(from, to)
	if len(p.Rules) == 0 && !p.DefaultAccept() {
		return nil
	}
	out := translatedAway(m, from)
	for _, r := range p.Rules {
		if r.Translation != nil {
			continue // only for packets that it translated
		}
		b := box{src: r.Source, dst: r.Destination, service: r.Service}
		b.result.Rule = r
		if r.Accept() {
			b.result.Accept, b.result.key = true, "accept"
			text, key := sourceKey(r, to)
			b.result.Source = text
			b.result.key += key
		}
		out = append(out, b)
	}
	if p.DefaultAccept() {
		b := every()
		b.result.Accept, b.result.key = true, "accept"
		out = append(out, b)
	}
	return out
}

// translations returns the dnat rules for packets that arrive on from.
func translations(m *compile.Model, from *compile.Interface) []*compile.Rule {
	var out []*compile.Rule
	for _, p := range m.Pairs() {
		if p.From != from {
			continue
		}
		for _, r := range p.Rules {
			if r.Translation != nil && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// translatedAway has boxes for the packets whose destination a dnat rule changes: they
// do not reach the destination that they are addressed to.
func translatedAway(m *compile.Model, from *compile.Interface) []box {
	var out []box
	for _, r := range translations(m, from) {
		b := box{src: compile.EveryAddress, dst: r.Translation.Destination, service: r.Translation.Service}
		b.result.Rule = r
		out = append(out, b)
	}
	return out
}

// published has the boxes for connections to an address that a dnat rule translates.
// With address they are those to the address of that Interface, and the destination in
// the boxes means nothing. Addresses in except are left out.
func published(m *compile.Model, fromName, address string, except compile.Set) []box {
	from := upInterface(m, fromName)
	if from == nil || (address != "" && upInterface(m, address) == nil) {
		return nil
	}
	var out []box
	// DHCP to the address where it arrives is for the firewall itself.
	toFirewall := every()
	toFirewall.service = dhcp
	switch address {
	case "":
		toFirewall.dst = ownAddresses(m, fromName)
		out = append(out, toFirewall)
	case fromName:
		out = append(out, toFirewall)
	}
	for _, r := range translations(m, from) {
		t := r.Translation
		dst := t.Destination.Minus(except)
		if address != "" {
			if !translatesAddressOf(m, t, address) {
				continue
			}
			dst = compile.EveryAddress
		}
		server := compile.Address(t.To.Lo)
		for _, to := range m.Route(server).Interfaces {
			if to == from {
				continue
			}
			p := m.Pair(from, to)
			if p == nil || !contains(p.Rules, r) {
				continue
			}
			out = append(out, accepted(p, r, server, dst)...)
		}
	}
	return out
}

// accepted has the part of the traffic of the dnat rule r that no earlier rule of the
// pair takes. The rules see the translated destination and service.
func accepted(p *compile.Pair, r *compile.Rule, server netip.Addr, dst compile.Set) []box {
	var rules []box
	for _, x := range p.Rules {
		if x == r {
			break
		}
		if x.Translation == nil && x.Destination.Contains(compile.AddressNumber(server)) {
			rules = append(rules, box{src: x.Source, dst: compile.EveryAddress, service: x.Service})
		}
	}
	rules = append(rules, box{src: r.Source, dst: compile.EveryAddress, service: r.Service})
	s, reached := newSpace(rules), cells{}
	s.each(func(src, dst, service int, boxes []int) {
		if boxes[0] == len(rules)-1 {
			reached.add(src, dst, service)
		}
	})
	t := r.Translation
	source, sourceKey := sourceKey(r, p.To)
	out := reached.boxes(s)
	for i := range out {
		out[i].dst = dst
		out[i].service = shift(out[i].service, -t.Shift)
		target := server.String()
		if t.Shift != 0 {
			first := out[i].service[0].Lo
			target += " " + compile.ServiceString(uint32(int64(first)+t.Shift)) // #nosec G115 -- both ranges have the same length
			if len(out[i].service) > 1 || out[i].service[0].Hi != first {
				target += " and up"
			}
		}
		out[i].result = result{
			Result: Result{Accept: true, Rule: r, Target: target, Source: source},
			key:    fmt.Sprintf("accept to %s shift %d %s", server, t.Shift, sourceKey),
		}
	}
	return out
}

func shift(s compile.Set, by int64) compile.Set {
	out := make(compile.Set, len(s))
	for i, r := range s {
		out[i] = compile.Range{Lo: uint32(int64(r.Lo) + by), Hi: uint32(int64(r.Hi) + by)} // #nosec G115 -- stays inside one protocol
	}
	return out
}

// local has the boxes for connections to the firewall itself, on the addresses of the
// Interface where they arrive. When these are not known in both configurations (DHCP),
// the destination in the boxes means nothing.
func local(m *compile.Model, name string, known bool) []box {
	i := upInterface(m, name)
	if i == nil || len(i.Access) == 0 || (len(i.Subnets) == 0 && !i.Dynamic) {
		return nil
	}
	own, ownOrBroadcast := compile.EveryAddress, compile.EveryAddress
	if known {
		own = ownAddresses(m, name)
		ownOrBroadcast = own.Union(broadcast)
	}
	var out, rest []box
	for n := range i.Access {
		b := box{src: i.Access[n].Source, dst: own, service: i.Access[n].Service}
		b.result = result{Result: Result{Accept: true, Access: &i.Access[n]}, key: "accept"}
		if len(b.service.Minus(dhcp)) == 0 {
			b.dst = ownOrBroadcast
			out = append(out, b)
			continue
		}
		rest = append(rest, b)
	}
	for _, r := range translations(m, i) {
		t := r.Translation
		b := box{src: compile.EveryAddress, dst: t.Destination, service: t.Service}
		b.result.Rule = r
		if !known {
			if !translatesAddressOf(m, t, name) {
				continue
			}
			b.dst = compile.EveryAddress
		}
		out = append(out, b)
	}
	return append(out, rest...)
}

// Networks lists changes of the Interfaces themselves. They change which way traffic
// takes, or which addresses the source check accepts, so they belong next to a Diff.
func Networks(old, next *compile.Model) []string {
	describe := func(m *compile.Model, name string) string {
		i := m.Interface(name)
		switch {
		case i == nil:
			return "missing"
		case !i.Up:
			return "disabled"
		}
		var parts []string
		for _, p := range i.Subnets {
			parts = append(parts, p.String())
		}
		if i.Dynamic {
			parts = append(parts, "DHCP")
		}
		if i.Gateway {
			parts = append(parts, "default gateway")
		}
		if len(parts) == 0 {
			return "no IPv4 address"
		}
		return strings.Join(parts, ", ")
	}
	var out []string
	for _, name := range interfaceNames(old, next) {
		if before, after := describe(old, name), describe(next, name); before != after {
			out = append(out, fmt.Sprintf("%s: %s -> %s", name, before, after))
		}
	}
	return out
}
