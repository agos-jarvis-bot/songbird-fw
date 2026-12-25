// Package policy answers questions about the policy of a configuration: which rule
// decides about a packet, and why. It needs no firewall, no kernel and no privileges.
//
// It follows docs/architecture/dataplane.md §5 to §7: the order of the checks and the
// drop reasons are those of the data plane.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/config/v1alpha1"
	"github.com/songbird-fw/songbird-fw/internal/diag"
)

// Query is the first packet of a connection. Replies need no rule.
type Query struct {
	From, To string     // Interface names; "" lets the addresses decide
	Src, Dst netip.Addr // IPv4
	// DstInterface asks about the address of that Interface instead of Dst, for
	// addresses that the configuration does not know (DHCP).
	DstInterface string
	Service      uint32 // compile.ServiceNumber
}

// Reason says what decided. The names are the drop reasons of the data plane, where it
// has one.
type Reason string

// Reasons.
const (
	ByRule         Reason = "rule"
	ByIntraZone    Reason = compile.IntraZoneRule
	ByAccess       Reason = "local-in"
	DefaultDeny    Reason = "default-deny"
	NoRuleSet      Reason = "no-ruleset"
	SpoofedSource  Reason = "spoofed-source"
	NotRoutable    Reason = "not-routable"
	LocalInDenied  Reason = "local-in-denied"
	RouteMismatch  Reason = "dnat-route-mismatch"
	ShadowedByRule Reason = "dnat-shadowed"
)

// Answer is the result of Explain.
type Answer struct {
	Query  Query
	Accept bool
	Reason Reason
	// Rule is set with ByRule and ShadowedByRule. With ShadowedByRule it is nil when the
	// built-in rule of the Zone comes in place of the one that translates.
	Rule *compile.Rule

	From, To *compile.Interface // To is nil when the packet is not forwarded
	Pair     *compile.Pair      // nil when no rule was asked

	// Translated is the dnat rule that changed the destination, or nil. Dst and
	// Service are what the rules see: the values after the translation.
	Translated *compile.Rule
	Dst        netip.Addr
	Service    uint32

	Access *compile.Access // with ByAccess
	Steps  []Step          // the rules in the order in which they are asked
	Notes  []string        // what the answer depends on
}

// Step is one rule that was looked at, up to the one that decides.
type Step struct {
	RuleSet *v1alpha1.RuleSet
	Rule    *v1alpha1.Rule
	Origin  diag.Origin
	Match   bool
	Why     string // why it does not match
}

// ErrQuery is wrapped by errors about the question, not about the configuration.
var ErrQuery = errors.New("cannot answer")

func queryError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrQuery, fmt.Sprintf(format, args...))
}

// Explain finds out what happens to a packet, and why.
func Explain(m *compile.Model, q Query) (*Answer, error) {
	a := &Answer{Query: q, Dst: q.Dst, Service: q.Service}
	var err error
	if a.From, err = arrival(m, q); err != nil {
		return nil, err
	}
	var to *compile.Interface
	if q.To != "" {
		if to, err = interfaceNamed(m, q.To); err != nil {
			return nil, err
		}
	}
	owner := m.Owner(q.Dst)
	if q.DstInterface != "" {
		if owner, err = interfaceNamed(m, q.DstInterface); err != nil {
			return nil, err
		}
		if len(owner.Subnets) > 0 {
			a.Dst = owner.Subnets[0].Addr()
		} else if !owner.Dynamic {
			return nil, queryError("interface %s has no IPv4 address", owner.Name)
		}
	}

	// 1. The source must be behind the Interface where the packet arrives (R-060).
	if dhcpToFirewall(a, owner) {
		a.local(a.From)
		return a, nil
	}
	if dropped := a.checkSource(m); dropped {
		return a, nil
	}

	// 2. DNAT, before the route is looked up (dataplane.md §7.4).
	ownerName := ""
	if owner != nil {
		ownerName = owner.Name
	}
	if a.Translated, err = candidate(m, a.From, a.Dst, ownerName, q.Service); err != nil {
		return nil, err
	}
	switch {
	case a.Translated != nil:
		t := a.Translated.Translation
		a.Dst = compile.Address(t.To.Lo)
		a.Service = uint32(int64(q.Service) + t.Shift) // #nosec G115 -- both ranges have the same length
		if t.To.Lo != t.To.Hi {
			a.note("%s translates to the range %s-%s. The design does not say yet which address a connection gets; this is the answer for the first one.",
				a.Translated.Spec.Name, a.Dst, compile.Address(t.To.Hi))
		}
	case owner != nil:
		a.local(owner)
		return a, nil
	}

	// 3. Where the packet leaves.
	if !m.Forwardable(a.Dst) {
		a.Reason = NotRoutable
		return a, nil
	}
	if a.To, err = departure(m, a, to); err != nil || a.To == nil {
		return a, err
	}

	// 4. The rules between the two Interfaces.
	a.decide(m)
	return a, nil
}

func (a *Answer) note(format string, args ...any) {
	a.Notes = append(a.Notes, fmt.Sprintf(format, args...))
}

func interfaceNamed(m *compile.Model, name string) (*compile.Interface, error) {
	if i := m.Interface(name); i != nil {
		if !i.Up {
			return nil, queryError("interface %s is disabled: no traffic passes", name)
		}
		return i, nil
	}
	var members, all []string
	for _, i := range m.Interfaces {
		all = append(all, i.Name)
		if i.Zone != nil && string(i.Zone.Metadata.Name) == name {
			members = append(members, i.Name)
		}
	}
	if len(members) > 0 {
		return nil, queryError("%s is a Zone; name one of its Interfaces: %s", name, strings.Join(members, ", "))
	}
	return nil, queryError("no interface %s; there are %s", name, strings.Join(all, ", "))
}

func names(is []*compile.Interface) string {
	var out []string
	for _, i := range is {
		out = append(out, i.Name)
	}
	return strings.Join(out, " or ")
}

// arrival is the Interface where the packet comes in: the given one, or the only one
// that leads to the source.
func arrival(m *compile.Model, q Query) (*compile.Interface, error) {
	if q.From != "" {
		return interfaceNamed(m, q.From)
	}
	r := m.Route(q.Src)
	switch len(r.Interfaces) {
	case 1:
		return r.Interfaces[0], nil
	case 0:
		return nil, queryError("no interface leads to %s; say where the packet arrives with --from", q.Src)
	}
	return nil, queryError("%s can arrive on %s; choose with --from", q.Src, names(r.Interfaces))
}

// checkSource applies R-060. It reports whether the packet is dropped.
func (a *Answer) checkSource(m *compile.Model) bool {
	if m.Owner(a.Query.Src) != nil || !m.Forwardable(a.Query.Src) {
		a.Reason = SpoofedSource
		return true
	}
	r := m.Route(a.Query.Src)
	if r.Leads(a.From) {
		if !r.Connected && len(r.Interfaces) > 1 {
			a.note("%s can be behind %s. The firewall drops this packet if its route to that address does not lead through %s.",
				a.Query.Src, names(r.Interfaces), a.From.Name)
		}
		return false
	}
	a.Reason = SpoofedSource
	switch {
	case r.Connected:
	case len(r.Interfaces) == 0:
		a.note("The configuration has no route to %s. %s", a.Query.Src, noStaticRoutes)
	default:
		a.note("The route to %s leads through %s. %s", a.Query.Src, names(r.Interfaces), noStaticRoutes)
	}
	return true
}

const noStaticRoutes = "Static routes are not part of the configuration yet."

// dhcpToFirewall reports whether the packet is a DHCP message to the firewall. Those
// are exempt from the source check, because the client has no address yet, and come
// before everything else (dataplane.md §5, §6.3).
func dhcpToFirewall(a *Answer, owner *compile.Interface) bool {
	if a.Service != compile.DHCPServer && a.Service != compile.DHCPClient {
		return false
	}
	return owner == a.From || a.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// candidate finds the dnat rule that translates a packet arriving on from.
func candidate(m *compile.Model, from *compile.Interface, dst netip.Addr, owner string, service uint32) (*compile.Rule, error) {
	var found *compile.Rule
	for _, p := range m.Pairs() {
		if p.From != from {
			continue
		}
		for _, r := range p.Rules {
			if r.Translation == nil || r == found || !r.Translation.Matches(dst, owner, service) {
				continue
			}
			if found != nil {
				return nil, fmt.Errorf("the rules %s and %s both translate this packet, which is not allowed (DM-41)",
					found.Spec.Name, r.Spec.Name)
			}
			found = r
		}
	}
	return found, nil
}

// local decides about a packet to the firewall itself (dataplane.md §6.1).
func (a *Answer) local(owner *compile.Interface) {
	a.Reason = LocalInDenied
	if owner != a.From {
		a.note("The address belongs to %s. The firewall answers only on the Interface where the packet arrives.", owner.Name)
		return
	}
	for n := range a.From.Access {
		access := &a.From.Access[n]
		if !access.Service.Contains(a.Service) {
			continue
		}
		if access.Source.Contains(compile.AddressNumber(a.Query.Src)) {
			a.Accept, a.Reason, a.Access = true, ByAccess, access
			return
		}
		a.note("%s is allowed on %s, but %s is not in trustedHosts.", access.Name, a.From.Name, a.Query.Src)
		if len(access.Unresolved) > 0 {
			a.note("trustedHosts also has %s, whose addresses are not known here.", strings.Join(access.Unresolved, ", "))
		}
	}
}

// departure is the Interface where the packet leaves. It returns nil after setting the
// reason when the packet is dropped before any rule.
func departure(m *compile.Model, a *Answer, asked *compile.Interface) (*compile.Interface, error) {
	r := m.Route(a.Dst)
	to := asked
	switch {
	case len(r.Interfaces) == 0:
		a.Reason = NotRoutable
		a.note("The configuration has no route to %s. %s", a.Dst, noStaticRoutes)
		return nil, nil
	case asked != nil && !r.Leads(asked):
		return nil, queryError("%s leaves through %s, not through %s", a.Dst, names(r.Interfaces), asked.Name)
	case asked == nil && len(r.Interfaces) > 1:
		return nil, queryError("%s can leave through %s; choose with --to", a.Dst, names(r.Interfaces))
	case asked == nil:
		to = r.Interfaces[0]
	}
	if to == a.From {
		a.Reason = NoRuleSet
		a.note("It would leave through %s, where it arrived. Songbird does not forward such traffic (W-007).", to.Name)
		return nil, nil
	}
	return to, nil
}

// decide asks the rules of the pair, the first match wins.
func (a *Answer) decide(m *compile.Model) {
	a.Pair = m.Pair(a.From, a.To)
	effective := a.Pair.Rules
	if a.Translated != nil && !contains(effective, a.Translated) {
		a.Reason, a.Pair = RouteMismatch, nil
		return
	}
	for _, rs := range a.Pair.RuleSets {
		for i := range rs.Spec.Rules {
			step := Step{RuleSet: rs, Rule: &rs.Spec.Rules[i], Origin: m.RuleOrigin(rs, i)}
			if len(effective) == 0 || effective[0].RuleSet != rs || effective[0].Index != i {
				step.Why = "disabled"
				a.Steps = append(a.Steps, step)
				continue
			}
			r := effective[0]
			effective = effective[1:]
			step.Why = a.mismatch(r)
			step.Match = step.Why == ""
			a.Steps = append(a.Steps, step)
			if !step.Match {
				continue
			}
			a.Rule, a.Reason, a.Accept = r, ByRule, r.Accept()
			if r.Accept() && a.Translated != nil && r != a.Translated {
				a.Accept, a.Reason = false, ShadowedByRule
			}
			return
		}
	}
	switch {
	case a.Pair.DefaultAccept() && a.Translated != nil:
		// The built-in rule of the Zone is another accept rule (dataplane.md §7.4).
		a.Reason = ShadowedByRule
	case a.Pair.DefaultAccept():
		a.Accept, a.Reason = true, ByIntraZone
	case len(a.Pair.Rules) == 0:
		a.Reason = NoRuleSet
	default:
		a.Reason = DefaultDeny
	}
}

func contains(rules []*compile.Rule, r *compile.Rule) bool {
	for _, x := range rules {
		if x == r {
			return true
		}
	}
	return false
}

// mismatch says why r does not match, or "" when it does.
func (a *Answer) mismatch(r *compile.Rule) string {
	if r.Translation != nil && r != a.Translated {
		return "only for connections that it translates"
	}
	var why []string
	for _, side := range []struct {
		what  string
		set   compile.Set
		value uint32
		names []v1alpha1.ObjectName
	}{
		{"source", r.Source, compile.AddressNumber(a.Query.Src), r.Spec.Source},
		{"destination", r.Destination, compile.AddressNumber(a.Dst), r.Spec.Destination},
		{"service", r.Service, a.Service, r.Spec.Service},
	} {
		if side.set.Contains(side.value) {
			continue
		}
		var list []string
		for _, n := range side.names {
			list = append(list, string(n))
		}
		why = append(why, fmt.Sprintf("%s is not %s", side.what, strings.Join(list, ", ")))
	}
	return strings.Join(why, "; ")
}
