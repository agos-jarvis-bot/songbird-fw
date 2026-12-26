package compile

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

// IntraZoneRule is the name of the built-in rule that accepts traffic inside a Zone
// with intraZoneTraffic: allow (dataplane.md §7.1).
const IntraZoneRule = "intra-zone"

// Classifier reduces the Model to the input of the data plane's classifier. ids gives
// every Interface its logical number. A pair without rules gets no RuleSet: the data
// plane then drops with the reason no-ruleset. Pairs with the same rules share an ID.
func (m *Model) Classifier(ids map[string]uint16) ([]classify.RuleSet, error) {
	var out []classify.RuleSet
	type list struct {
		rules  []*Rule
		accept bool
		id     uint16
	}
	var lists []list
	for _, p := range m.Pairs() {
		if len(p.Rules) == 0 && !p.DefaultAccept() {
			continue
		}
		in, ok1 := ids[p.From.Name]
		to, ok2 := ids[p.To.Name]
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("no number for interface %s or %s", p.From.Name, p.To.Name)
		}
		rs := classify.RuleSet{InIf: in, OutIf: to}
		for _, r := range p.Rules {
			cr, err := classifierRule(r)
			if err != nil {
				return nil, err
			}
			rs.Rules = append(rs.Rules, cr)
		}
		if p.DefaultAccept() {
			rs.Rules = append(rs.Rules, classify.Rule{Name: IntraZoneRule, Action: classify.ActionAccept})
		}
		known := slices.IndexFunc(lists, func(l list) bool {
			return l.accept == p.DefaultAccept() && slices.Equal(l.rules, p.Rules)
		})
		if known < 0 {
			if len(lists) >= classify.MaxRulesets {
				return nil, fmt.Errorf("more than %d different lists of rules (ADR-0006)", classify.MaxRulesets)
			}
			known = len(lists)
			lists = append(lists, list{p.Rules, p.DefaultAccept(), uint16(known)}) // #nosec G115 -- below 256
		}
		rs.ID = lists[known].id
		out = append(out, rs)
	}
	return out, nil
}

// noAddress matches no IPv4 packet: in the classifier an empty list means "any", and
// ::/0 contains the IPv4 addresses too.
var noAddress = netip.MustParsePrefix("100::/64") // discard prefix, RFC 6666

func classifierRule(r *Rule) (classify.Rule, error) {
	action := classify.ActionDrop
	if r.Accept() {
		action = classify.ActionAccept
	}
	services, err := classifierServices(r.Service)
	if err != nil {
		return classify.Rule{}, fmt.Errorf("rule %s of %s: %w", r.Spec.Name, r.RuleSet.Metadata.Name, err)
	}
	out := classify.Rule{
		Name: string(r.Spec.Name), Action: action, IsDNAT: r.Translation != nil,
		Src: classifierPrefixes(r.Source), Dst: classifierPrefixes(r.Destination), Services: services,
	}
	if len(r.Service) == 0 {
		// The same problem with services: this rule matches nothing, so its source
		// must not match.
		out.Src = []netip.Prefix{noAddress}
	}
	return out, nil
}

func classifierPrefixes(s Set) []netip.Prefix {
	if len(s) == 0 {
		return []netip.Prefix{noAddress}
	}
	var out []netip.Prefix
	for _, r := range s {
		out = append(out, r.Prefixes()...)
	}
	return out
}

func classifierServices(s Set) ([]classify.ServiceEntry, error) {
	var out []classify.ServiceEntry
	for _, r := range s {
		if r == EveryService[0] {
			return []classify.ServiceEntry{{Proto: classify.ProtoAny}}, nil
		}
		for proto := r.Lo >> 16; proto <= r.Hi>>16; proto++ {
			lo, hi := max(r.Lo, proto<<16), min(r.Hi, proto<<16|everyPort)
			e := classify.ServiceEntry{Proto: uint16(proto)} // #nosec G115 -- below 256
			whole := lo&everyPort == 0 && hi&everyPort == everyPort
			switch {
			case whole:
			case !classify.HasPorts(e.Proto):
				return nil, fmt.Errorf("ports %d-%d of protocol %d", lo&everyPort, hi&everyPort, proto)
			default:
				e.Ports = []classify.PortRange{{Min: uint16(lo & everyPort), Max: uint16(hi & everyPort)}} // #nosec G115 -- 16 bits
			}
			out = append(out, e)
		}
	}
	return out, nil
}
