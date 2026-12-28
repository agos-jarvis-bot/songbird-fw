package policy_test

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/config/configtest"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/policy"
	"github.com/songbird-fw/songbird-fw/internal/policy/policytest"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

func office(t *testing.T) *compile.Model {
	t.Helper()
	o := configtest.Object
	m, err := compile.NewModel(configtest.Tree(t,
		o("Interface", "lan1", `{type: physical, device: eth1, allowAccess: [https, ping], ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`),
		o("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`),
		o("Interface", "dmz", `{type: physical, device: eth3, ipv4: {mode: static, addresses: ["10.0.3.1/24"]}}`),
		o("Interface", "wan", `{type: physical, device: eth4, ipv4: {mode: dhcp}}`),
		o("Interface", "off", `{type: physical, device: eth5, enabled: false}`),
		o("Zone", "internal", `{interfaces: [lan1, lan2], intraZoneTraffic: allow}`),
		o("Address", "host-a", `{subnet: 10.0.1.10/32}`),
		o("Address", "server", `{subnet: 10.0.3.20/32}`),
		o("Address", "lost-server", `{subnet: 10.0.2.20/32}`),
		o("Service", "web", `{protocols: [{protocol: tcp, port: 80}]}`),
		o("Service", "alt", `{protocols: [{protocol: tcp, port: 8080}]}`),
		o("Service", "ssh", `{protocols: [{protocol: tcp, port: 22}]}`),
		o("Service", "ssh-alt", `{protocols: [{protocol: tcp, port: 2222}]}`),
		o("Service", "mail", `{protocols: [{protocol: tcp, port: 25}]}`),
		o("Service", "db", `{protocols: [{protocol: tcp, port: 5432}]}`),
		o("Address", "admin-name", `{fqdn: admin.example.com}`),
		o("AddressGroup", "admins", `{members: [host-a, admin-name]}`),
		o("System", "system", `{hostname: fw, admin: {trustedHosts: [admins]}, systemServices: {
			dhcp: {lan1: {range: {start: 10.0.1.100, end: 10.0.1.200}, dnsServers: [9.9.9.9]}}}}`),
		o("RuleSet", "lan1-lan2", `{from: lan1, to: lan2, rules: [
			{name: pub-in, source: [host-a], destination: [lost-server], service: [db], action: accept, nat: {type: dnat}}]}`),
		o("RuleSet", "lan1-wan", `{from: lan1, to: wan, rules: [
			{name: no-host-a, source: [host-a], destination: [any], service: [any], action: drop},
			{name: old, enabled: false, source: [any], destination: [any], service: [any], action: accept}]}`),
		o("RuleSet", "internal-wan", `{from: internal, to: wan, rules: [
			{name: web, source: [any], destination: [any], service: [web], action: accept, nat: {type: snat}}]}`),
		o("RuleSet", "wan-dmz", `{from: wan, to: dmz, rules: [
			{name: first-off, enabled: false, source: [any], destination: [any], service: [any], action: drop},
			{name: no-mail, source: [any], destination: [any], service: [mail], action: drop},
			{name: open-ssh, source: [any], destination: [server], service: [ssh], action: accept},
			{name: pub-web, source: [any], destination: [server], service: [alt], action: accept, nat: {type: dnat, translateServiceFrom: web}},
			{name: pub-ssh, source: [any], destination: [server], service: [ssh], action: accept, nat: {type: dnat, translateServiceFrom: ssh-alt}},
			{name: pub-mail, source: [any], destination: [server], service: [mail], action: accept, nat: {type: dnat}},
			{name: pub-lost, source: [any], destination: [lost-server], service: [db], action: accept, nat: {type: dnat}}]}`),
	))
	if err != nil {
		t.Fatalf("NewModel: %v", err)
	}
	return m
}

// TestExplain has one question for every reason.
// Verifies: R-061
// Verifies-part: R-014.4, R-033, R-046.1, R-046.2, R-056, R-060
func TestExplain(t *testing.T) {
	m := office(t)
	tcp := func(p uint16) uint32 { return compile.ServiceNumber(6, p) }
	addr := netip.MustParseAddr
	for _, c := range []struct {
		name   string
		q      policy.Query
		accept bool
		reason policy.Reason
		rule   string // the one that decides
		steps  int
		note   string // part of the notes
	}{
		{"second RuleSet decides", policy.Query{Src: addr("10.0.1.11"), Dst: addr("8.8.8.8"), Service: tcp(80)}, true, policy.ByRule, "web", 3, ""},
		{"specific drop wins", policy.Query{Src: addr("10.0.1.10"), Dst: addr("8.8.8.8"), Service: tcp(80)}, false, policy.ByRule, "no-host-a", 1, ""},
		{"other member of the zone", policy.Query{Src: addr("10.0.2.10"), Dst: addr("8.8.8.8"), Service: tcp(80)}, true, policy.ByRule, "web", 1, ""},
		{"nothing matches", policy.Query{Src: addr("10.0.1.11"), Dst: addr("8.8.8.8"), Service: tcp(443)}, false, policy.DefaultDeny, "", 3, ""},
		{"no RuleSet", policy.Query{Src: addr("10.0.3.20"), Dst: addr("10.0.1.10"), Service: tcp(80)}, false, policy.NoRuleSet, "", 0, ""},
		{"inside the zone", policy.Query{Src: addr("10.0.1.10"), Dst: addr("10.0.2.10"), Service: tcp(80)}, true, policy.ByIntraZone, "", 1, ""},
		{"same interface", policy.Query{Src: addr("10.0.1.10"), Dst: addr("10.0.1.11"), Service: tcp(80)}, false, policy.NoRuleSet, "", 0, "W-007"},
		{"source of another interface", policy.Query{From: "lan2", Src: addr("10.0.1.10"), Dst: addr("8.8.8.8"), Service: tcp(80)}, false, policy.SpoofedSource, "", 0, ""},
		{"source from outside", policy.Query{From: "wan", Src: addr("10.0.1.10"), Dst: addr("10.0.3.20"), Service: tcp(22)}, false, policy.SpoofedSource, "", 0, ""},
		{"source is the firewall", policy.Query{From: "lan1", Src: addr("10.0.1.1"), Dst: addr("8.8.8.8"), Service: tcp(80)}, false, policy.SpoofedSource, "", 0, ""},
		{"source without a route", policy.Query{From: "lan1", Src: addr("172.16.0.1"), Dst: addr("8.8.8.8"), Service: tcp(80)}, false, policy.SpoofedSource, "", 0, "leads through wan"},
		{"multicast", policy.Query{From: "lan1", Src: addr("10.0.1.10"), Dst: addr("224.0.0.251"), Service: tcp(80)}, false, policy.NotRoutable, "", 0, ""},
		{"broadcast", policy.Query{Src: addr("10.0.1.10"), Dst: addr("10.0.2.255"), Service: tcp(80)}, false, policy.NotRoutable, "", 0, ""},
		{"DHCP request", policy.Query{From: "lan1", Src: addr("0.0.0.0"), Dst: addr("255.255.255.255"), Service: compile.DHCPServer}, true, policy.ByAccess, "", 0, ""},
		{"DHCP request to the address", policy.Query{From: "lan1", Src: addr("0.0.0.0"), Dst: addr("10.0.1.1"), Service: compile.DHCPServer}, true, policy.ByAccess, "", 0, ""},
		{"DHCP renewal", policy.Query{From: "lan1", Src: addr("10.0.1.50"), Dst: addr("10.0.1.1"), Service: compile.DHCPServer}, true, policy.ByAccess, "", 0, ""},
		{"DHCP request without a server", policy.Query{From: "lan2", Src: addr("0.0.0.0"), Dst: addr("255.255.255.255"), Service: compile.DHCPServer}, false, policy.LocalInDenied, "", 0, ""},
		{"DHCP answer to the firewall", policy.Query{From: "wan", Src: addr("192.168.1.1"), Dst: addr("255.255.255.255"), Service: compile.DHCPClient}, true, policy.ByAccess, "", 0, ""},
		{"DHCP to another address", policy.Query{From: "lan1", Src: addr("0.0.0.0"), Dst: addr("8.8.8.8"), Service: compile.DHCPServer}, false, policy.SpoofedSource, "", 0, ""},
		{"translated inside the zone, but not for this source", policy.Query{Src: addr("10.0.1.11"), Dst: addr("10.0.1.1"), Service: tcp(5432)}, false, policy.ShadowedByRule, "", 1, ""},
		{"translated inside the zone", policy.Query{Src: addr("10.0.1.10"), Dst: addr("10.0.1.1"), Service: tcp(5432)}, true, policy.ByRule, "pub-in", 1, ""},

		{"web interface", policy.Query{Src: addr("10.0.1.10"), Dst: addr("10.0.1.1"), Service: tcp(443)}, true, policy.ByAccess, "", 0, ""},
		{"web interface, not a trusted host", policy.Query{Src: addr("10.0.1.11"), Dst: addr("10.0.1.1"), Service: tcp(443)}, false, policy.LocalInDenied, "", 0, "trustedHosts"},
		{"ping is not limited", policy.Query{Src: addr("10.0.1.11"), Dst: addr("10.0.1.1"), Service: compile.ServiceNumber(1, 8<<8)}, true, policy.ByAccess, "", 0, ""},
		{"address of another interface", policy.Query{Src: addr("10.0.2.10"), Dst: addr("10.0.1.1"), Service: compile.ServiceNumber(1, 8<<8)}, false, policy.LocalInDenied, "", 0, "belongs to lan1"},
		{"nothing offered", policy.Query{Src: addr("10.0.2.10"), Dst: addr("10.0.2.1"), Service: tcp(22)}, false, policy.LocalInDenied, "", 0, ""},
		{"unknown address of wan", policy.Query{From: "wan", Src: addr("8.8.8.8"), DstInterface: "wan", Service: tcp(443)}, false, policy.LocalInDenied, "", 0, ""},

		{"published port", policy.Query{From: "wan", Src: addr("8.8.8.8"), DstInterface: "wan", Service: tcp(80)}, true, policy.ByRule, "pub-web", 4, ""},
		{"directly to the server", policy.Query{From: "wan", Src: addr("8.8.8.8"), Dst: addr("10.0.3.20"), Service: tcp(8080)}, false, policy.DefaultDeny, "", 7, ""},
		{"earlier accept hides the translation", policy.Query{From: "wan", Src: addr("8.8.8.8"), DstInterface: "wan", Service: tcp(2222)}, false, policy.ShadowedByRule, "open-ssh", 3, ""},
		{"earlier drop", policy.Query{From: "wan", Src: addr("8.8.8.8"), DstInterface: "wan", Service: tcp(25)}, false, policy.ByRule, "no-mail", 2, ""},
		{"server behind another interface", policy.Query{From: "wan", Src: addr("8.8.8.8"), DstInterface: "wan", Service: tcp(5432)}, false, policy.RouteMismatch, "", 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := policy.Explain(m, c.q)
			if err != nil {
				t.Fatal(err)
			}
			rule := ""
			if a.Rule != nil {
				rule = string(a.Rule.Spec.Name)
			}
			if a.Accept != c.accept || a.Reason != c.reason || rule != c.rule || len(a.Steps) != c.steps {
				t.Errorf("accept %v, %s, rule %q, %d steps; want %v, %s, %q, %d", a.Accept, a.Reason, rule, len(a.Steps), c.accept, c.reason, c.rule, c.steps)
			}
			if notes := strings.Join(a.Notes, "\n"); !strings.Contains(notes, c.note) || (c.note == "" && notes != "") {
				t.Errorf("notes %q, want %q", notes, c.note)
			}
			for i, s := range a.Steps {
				if s.Match != (i == len(a.Steps)-1 && rule != "") || s.Match != (s.Why == "") || s.Origin.Line == 0 {
					t.Errorf("step %d: %+v", i, s)
				}
			}
		})
	}
}

func TestExplainSaysWhy(t *testing.T) {
	m := office(t)
	a, err := policy.Explain(m, policy.Query{Src: netip.MustParseAddr("10.0.1.11"), Dst: netip.MustParseAddr("8.8.8.8"), Service: compile.ServiceNumber(17, 80)})
	if err != nil {
		t.Fatal(err)
	}
	var why []string
	for _, s := range a.Steps {
		why = append(why, s.Why)
	}
	if got, want := strings.Join(why, " | "), "source is not host-a | disabled | service is not web"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestExplainQuestionsWithoutAnAnswer(t *testing.T) {
	m := office(t)
	addr := netip.MustParseAddr
	for name, c := range map[string]struct {
		q    policy.Query
		want string
	}{
		"no such interface":    {policy.Query{From: "lan9", Src: addr("10.0.1.10"), Dst: addr("8.8.8.8")}, "no interface lan9"},
		"a zone":               {policy.Query{From: "internal", Src: addr("10.0.1.10"), Dst: addr("8.8.8.8")}, "lan1, lan2"},
		"disabled interface":   {policy.Query{From: "off", Src: addr("10.0.1.10"), Dst: addr("8.8.8.8")}, "disabled"},
		"exit contradicts":     {policy.Query{To: "wan", Src: addr("10.0.1.10"), Dst: addr("10.0.3.20")}, "leaves through dmz, not through wan"},
		"exit without a route": {policy.Query{To: "dmz", Src: addr("10.0.1.10"), Dst: addr("172.16.0.1")}, "leaves through wan, not through dmz"},
		"unknown destination":  {policy.Query{Src: addr("10.0.1.10"), DstInterface: "lan9"}, "no interface lan9"},
	} {
		_, err := policy.Explain(m, c.q)
		if !errors.Is(err, policy.ErrQuery) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an ErrQuery with %q", name, err, c.want)
		}
	}
}

// TestExplainWithoutGateway: --to chooses between routes, it does not replace one.
func TestExplainWithoutGateway(t *testing.T) {
	o := configtest.Object
	m, err := compile.NewModel(configtest.Tree(t,
		o("Interface", "lan1", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`),
		o("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`),
		o("RuleSet", "rs", `{from: lan1, to: lan2, rules: [{name: all, source: [any], destination: [any], service: [any], action: accept}]}`),
	))
	if err != nil {
		t.Fatal(err)
	}
	far, near := netip.MustParseAddr("172.16.0.1"), netip.MustParseAddr("10.0.1.10")
	for _, c := range []struct {
		q      policy.Query
		reason policy.Reason
	}{
		{policy.Query{Src: near, Dst: far}, policy.NotRoutable},
		{policy.Query{Src: near, Dst: far, To: "lan2"}, policy.NotRoutable},
		{policy.Query{Src: far, From: "lan1", Dst: netip.MustParseAddr("10.0.2.10")}, policy.SpoofedSource},
	} {
		c.q.Service = compile.ServiceNumber(6, 80)
		a, err := policy.Explain(m, c.q)
		if err != nil {
			t.Fatal(err)
		}
		if a.Accept || a.Reason != c.reason || !strings.Contains(strings.Join(a.Notes, " "), "no route to 172.16.0.1") {
			t.Errorf("%+v: accept %v, %s, %q; want %s", c.q, a.Accept, a.Reason, a.Notes, c.reason)
		}
	}
}

// TestExplainTwoTranslations: if two such rules got past the Validator (DM-41), Explain
// must not pick one of them.
func TestExplainTwoTranslations(t *testing.T) {
	o := configtest.Object
	m, err := compile.NewModel(configtest.Unchecked(t,
		o("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24"], gateway: 203.0.113.1}}`),
		o("Interface", "dmz", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.3.1/24"]}}`),
		o("Address", "s1", `{subnet: 10.0.3.20/32}`),
		o("Address", "s2", `{subnet: 10.0.3.21/32}`),
		o("Service", "web", `{protocols: [{protocol: tcp, port: 80}]}`),
		o("RuleSet", "rs", `{from: wan, to: dmz, rules: [
			{name: one, source: [any], destination: [s1], service: [web], action: accept, nat: {type: dnat}},
			{name: two, source: [any], destination: [s2], service: [web], action: accept, nat: {type: dnat}}]}`),
	))
	if err != nil {
		t.Fatal(err)
	}
	_, err = policy.Explain(m, policy.Query{Src: netip.MustParseAddr("8.8.8.8"), DstInterface: "wan", Service: compile.ServiceNumber(6, 80)})
	if err == nil || errors.Is(err, policy.ErrQuery) || !strings.Contains(err.Error(), "one and two both translate") {
		t.Errorf("got %v, want both rules named", err)
	}
}

// TestExplainAgreesWithValidatorAboutDNAT: for every configuration that passes the
// Validator, Explain never answers that two dnat Policies translate the same packet
// (DM-41). The random generator makes such overlaps, and the Validator must reject
// them: the test fails when too few configurations are rejected with dnat-overlap.
// Verifies-part: R-003
func TestExplainAgreesWithValidatorAboutDNAT(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261228, 158)) // #nosec G404 -- deterministic test data
	rejected, accepted := 0, 0
	for range 200 {
		tree, published := policytest.RandomUnvalidated(t, rng)
		issues := validate.Semantic(tree)
		if diag.HasErrors(issues) {
			if slices.ContainsFunc(issues, func(is diag.Issue) bool { return is.Rule == validate.RuleDNATOverlap }) {
				rejected++
			}
			continue
		}
		accepted++
		m, err := compile.NewModel(tree)
		if err != nil {
			t.Fatalf("the Validator accepted a tree that the Model rejects: %v", err)
		}
		for range 100 {
			q := policytest.RandomQuery(rng, published)
			_, err := policy.Explain(m, q)
			switch {
			case err == nil, errors.Is(err, policy.ErrQuery):
			case strings.Contains(err.Error(), "both translate this packet"):
				t.Errorf("configuration passed the Validator, but Explain says two dnat rules translate a packet: %+v: %v", q, err)
			default:
				t.Fatalf("%+v: %v", q, err)
			}
		}
	}
	t.Logf("%d configurations passed the Validator, %d rejected with dnat-overlap", accepted, rejected)
	if rejected < 20 {
		t.Errorf("only %d configurations were rejected with dnat-overlap, want at least 20", rejected)
	}
	if accepted < 20 {
		t.Errorf("only %d configurations passed the Validator, want at least 20", accepted)
	}
}

// TestExplainAgreesWithTheClassifier compares Explain with the reference classifier
// and with the compiled tables. The kernel is compared in bpf/explain_bpf_test.go.
// Verifies-part: R-014.4, R-046.1, R-061
func TestExplainAgreesWithTheClassifier(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261225, 61)) // #nosec G404 -- deterministic test data
	packets, byZone, reasons := 0, 0, map[policy.Reason]int{}
	for range 120 {
		c := policytest.Random(t, rng, 600)
		tables, err := classify.Compile(c.RuleSets)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		for _, p := range c.Packets {
			packets++
			reasons[p.Answer.Reason]++
			if p.Answer.Reason == policy.ShadowedByRule && p.Answer.Rule == nil {
				byZone++
			}
			if ref, got := classify.ReferenceClassify(c.RuleSets, p.Packet), tables.Classify(p.Packet); ref != p.Want || got != p.Want {
				t.Fatalf("%+v\nExplain: %v %s\nreference %+v\ntables    %+v\nwant      %+v", p.Packet, p.Answer.Accept, p.Answer.Reason, ref, got, p.Want)
			}
		}
	}
	t.Logf("%d packets: %v, %d translated ones stopped by the rule of a Zone", packets, reasons, byZone)
	if byZone < 10 {
		t.Errorf("only %d translated packets were stopped by the rule of a Zone", byZone)
	}
	for _, r := range []policy.Reason{policy.ByRule, policy.ByIntraZone, policy.DefaultDeny, policy.NoRuleSet, policy.ShadowedByRule} {
		if reasons[r] < 50 {
			t.Errorf("only %d packets ended with %s", reasons[r], r)
		}
	}
}
