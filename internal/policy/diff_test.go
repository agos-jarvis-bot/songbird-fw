package policy_test

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
	"github.com/songbird-fw/songbird-fw/internal/config/configtest"
	"github.com/songbird-fw/songbird-fw/internal/policy"
	"github.com/songbird-fw/songbird-fw/internal/policy/policytest"
)

// fate is what Explain says about a packet, in the terms of a Difference.
type fate struct {
	way            policy.Way
	accept         bool
	target, source string
}

// ask returns false when the question has no answer in this configuration.
func ask(t *testing.T, m *compile.Model, q policy.Query) (fate, bool) {
	t.Helper()
	a, err := policy.Explain(m, q)
	if q.To != "" && (errors.Is(err, policy.ErrQuery) || (err == nil && a.Translated != nil)) {
		// It cannot leave there in this configuration, or goes to a server. Where?
		q.To = ""
		a, err = policy.Explain(m, q)
	}
	if errors.Is(err, policy.ErrQuery) {
		return fate{}, false
	} else if err != nil {
		t.Fatalf("%+v: %v", q, err)
	}
	f := fate{way: policy.Way{From: a.From.Name}, accept: a.Accept}
	switch {
	case a.Translated != nil:
		f.target = a.Dst.String() + " " + compile.ServiceString(a.Service)
	case m.Owner(q.Dst) != nil:
		f.way.Local = true
	case a.To != nil:
		f.way.To = a.To.Name
	}
	if a.Accept && a.Rule != nil && a.Rule.SNAT != nil {
		f.source = a.To.Name
		if a.Rule.SNAT.Address != "" {
			f.source = a.Rule.SNAT.Address
		}
	}
	return f, true
}

// on returns the fate on one way: a packet that takes another way is not accepted here.
func (f fate) on(w policy.Way) fate {
	if f.way != w || !f.accept {
		return fate{way: w}
	}
	return f
}

func find(diffs []policy.Difference, w policy.Way, q policy.Query) []policy.Difference {
	var out []policy.Difference
	for _, d := range diffs {
		if d.Way == w && d.Src.Contains(compile.AddressNumber(q.Src)) && d.Dst.Contains(compile.AddressNumber(q.Dst)) && d.Service.Contains(q.Service) {
			out = append(out, d)
		}
	}
	return out
}

// theoretical: no route leads to a through the Interface, but only in this
// configuration. Explain answers with a note; Diff counts the packet as dropped.
func theoretical(this, other *compile.Model, name string, a netip.Addr) bool {
	noRoute := func(m *compile.Model) bool {
		r, i := m.Route(a), m.Interface(name)
		return !r.Leads(i) && !r.Connected && m.Forwardable(a) && m.Owner(a) == nil
	}
	return noRoute(this) && !noRoute(other)
}

// check compares the Diff with Explain for one packet, on every way that the packet
// takes in one of the configurations. It returns how many differences it found.
func check(t *testing.T, old, next *compile.Model, diffs []policy.Difference, q policy.Query) int {
	t.Helper()
	before, ok1 := ask(t, old, q)
	after, ok2 := ask(t, next, q)
	if !ok1 || !ok2 {
		return 0
	}
	ways := []policy.Way{before.way}
	if after.way != before.way {
		ways = append(ways, after.way)
	}
	n := 0
	for _, w := range ways {
		b, a := before.on(w), after.on(w)
		got := find(diffs, w, q)
		if theoretical(old, next, w.From, q.Src) || (w.To != "" && theoretical(old, next, w.To, q.Dst)) {
			b = fate{way: w}
		}
		if theoretical(next, old, w.From, q.Src) || (w.To != "" && theoretical(next, old, w.To, q.Dst)) {
			a = fate{way: w}
		}
		if b == a {
			if len(got) != 0 {
				t.Fatalf("%+v on %+v: Diff says %+v, Explain sees no difference", q, w, got[0])
			}
			continue
		}
		n++
		want := policy.Changes
		if !b.accept {
			want = policy.Opens
		} else if !a.accept {
			want = policy.Closes
		}
		if len(got) != 1 || got[0].Kind != want {
			t.Fatalf("%+v on %+v: want one difference of kind %v, Diff has %+v\nbefore %+v\nafter  %+v", q, w, want, got, b, a)
		}
	}
	return n
}

// TestDiffAgreesWithExplain: a packet is in the Diff if and only if Explain gives two
// different answers.
// Verifies-part: R-062
func TestDiffAgreesWithExplain(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261225, 62)) // #nosec G404 -- deterministic test data
	packets, different, inside := 0, 0, 0
	kinds := map[policy.Kind]int{}
	for range 60 {
		old, p1 := policytest.RandomModel(t, rng)
		next, p2 := policytest.RandomModel(t, rng)
		diffs := policy.Diff(old, next)
		for range 1000 {
			q := policytest.RandomQuery(rng, max(p1, p2))
			q.To = []string{"", "", "lan1", "lan2", "dmz", "wan"}[rng.IntN(6)]
			packets++
			different += check(t, old, next, diffs, q)
		}
		// Points from inside every difference, above all its corners.
		point := func(s compile.Set) uint32 {
			r := s[rng.IntN(len(s))]
			return []uint32{r.Lo, r.Hi, r.Lo + uint32(rng.Uint64N(uint64(r.Hi-r.Lo)+1))}[rng.IntN(3)] // #nosec G115 -- inside r
		}
		for _, d := range diffs {
			kinds[d.Kind]++
			for range 5 {
				q := policy.Query{From: d.Way.From, To: d.Way.To, Src: compile.Address(point(d.Src)), Dst: compile.Address(point(d.Dst)), Service: point(d.Service)}
				n := check(t, old, next, diffs, q)
				if n == 0 {
					t.Fatalf("%+v is in %+v, but Explain sees no difference", q, d)
				}
				inside += n
			}
		}
		if same := policy.Diff(old, old); len(same) != 0 {
			t.Fatalf("a configuration differs from itself: %+v", same[0])
		}
		// The other way round, what opened closes.
		back := policy.Diff(next, old)
		count := func(ds []policy.Difference, k policy.Kind) int {
			return len(slices.DeleteFunc(slices.Clone(ds), func(d policy.Difference) bool { return d.Kind != k }))
		}
		if (count(diffs, policy.Opens) == 0) != (count(back, policy.Closes) == 0) {
			t.Fatal("something opens, but nothing closes the other way round")
		}
	}
	t.Logf("%d random packets, %d different; %d points inside differences; kinds %v", packets, different, inside, kinds)
	if different < 4000 || kinds[policy.Opens] < 100 || kinds[policy.Closes] < 100 || kinds[policy.Changes] < 20 {
		t.Error("too few differences to prove anything")
	}
}

// TestDiffDHCP: the address of an Interface with DHCP is not known, so connections to it
// are a way of their own. Explain is asked with DstInterface.
// Verifies-part: R-062
func TestDiffDHCP(t *testing.T) {
	o := configtest.Object
	build := func(wan, access, rules string) *compile.Model {
		m, err := compile.NewModel(configtest.Tree(t,
			o("Interface", "wan", `{type: physical, device: eth0, allowAccess: `+access+`, ipv4: `+wan+`}`),
			o("Interface", "dmz", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.3.1/24"]}}`),
			o("Address", "server", `{subnet: 10.0.3.20/32}`),
			o("Address", "vip", `{subnet: 198.51.100.9/32}`),
			o("Address", "partner", `{subnet: 192.0.2.0/24}`),
			o("Service", "web", `{protocols: [{protocol: tcp, port: 80}]}`),
			o("Service", "https", `{protocols: [{protocol: tcp, port: 443}]}`),
			o("Service", "alt", `{protocols: [{protocol: tcp, port: 8080}]}`),
			o("RuleSet", "in", `{from: wan, to: dmz, rules: [`+rules+`]}`)))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	const (
		dhcp    = `{mode: dhcp}`
		static  = `{mode: static, addresses: ["203.0.113.2/24"], gateway: 203.0.113.1}`
		publish = `{name: pub, source: [any], destination: [server], service: [alt], action: accept, nat: {type: dnat, translateServiceFrom: web}}`
		vip     = `{name: pub, source: [any], destination: [server], service: [alt], action: accept, nat: {type: dnat, translateServiceFrom: web, translateDestinationFrom: [vip]}}`
		every   = `{name: pub, source: [any], destination: [server], service: [alt], action: accept, nat: {type: dnat, translateServiceFrom: https, translateDestinationFrom: [any]}}`
		partner = `{name: no-partner, source: [partner], destination: [server], service: [alt], action: drop}, `
	)
	models := []*compile.Model{
		build(dhcp, `[]`, ``), build(dhcp, `[https]`, publish), build(dhcp, `[ping]`, vip), build(dhcp, `[https]`, every),
		build(dhcp, `[]`, partner+publish), build(static, `[]`, publish), build(static, `[https]`, partner+publish),
	}
	different := 0
	for i, old := range models {
		for j, next := range models {
			diffs := policy.Diff(old, next)
			bothStatic := i >= 5 && j >= 5
			for _, d := range diffs {
				known := compile.AddressNumber(netip.MustParseAddr("203.0.113.2"))
				if (i >= 5) != (j >= 5) && d.Way == (policy.Way{From: "wan"}) && d.Dst.Contains(known) {
					t.Errorf("%d -> %d: the address of wan is reported twice: %+v", i, j, d)
				}
			}
			for _, src := range []string{"8.8.8.8", "192.0.2.7"} {
				for _, service := range []uint32{compile.ServiceNumber(6, 80), compile.ServiceNumber(6, 443), compile.ServiceNumber(6, 8080), compile.ServiceNumber(1, 8<<8)} {
					q := policy.Query{From: "wan", Src: netip.MustParseAddr(src), DstInterface: "wan", Service: service}
					before, err1 := policy.Explain(old, q)
					after, err2 := policy.Explain(next, q)
					if err1 != nil || err2 != nil {
						t.Fatal(err1, err2)
					}
					var kinds []policy.Kind
					for _, d := range diffs {
						toWan := d.Way.Local || d.Way.Address == "wan" ||
							(bothStatic && d.Way.To == "" && d.Dst.Contains(compile.AddressNumber(netip.MustParseAddr("203.0.113.2"))))
						if toWan && d.Src.Contains(compile.AddressNumber(q.Src)) && d.Service.Contains(q.Service) {
							kinds = append(kinds, d.Kind)
						}
					}
					var want []policy.Kind
					switch {
					case before.Accept && after.Accept && before.Reason != after.Reason:
						// The firewall itself answered, now a server does, or the other way round.
						want = []policy.Kind{policy.Opens, policy.Closes}
					case !before.Accept && after.Accept:
						want = []policy.Kind{policy.Opens}
					case before.Accept && !after.Accept:
						want = []policy.Kind{policy.Closes}
					}
					different += len(want)
					if !slices.Equal(kinds, want) {
						t.Errorf("%d -> %d, %s %s: %v, want %v", i, j, src, compile.ServiceString(service), kinds, want)
					}
				}
			}
		}
	}
	if different < 50 {
		t.Errorf("only %d differences", different)
	}
}
