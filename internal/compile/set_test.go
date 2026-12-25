package compile_test

import (
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile"
)

func TestNewSet(t *testing.T) {
	type rs = []compile.Range
	for name, c := range map[string]struct{ in, want rs }{
		"empty":            {nil, nil},
		"sorted":           {rs{{5, 6}, {1, 2}}, rs{{1, 2}, {5, 6}}},
		"overlap":          {rs{{1, 5}, {3, 9}}, rs{{1, 9}}},
		"inside":           {rs{{1, 9}, {3, 4}}, rs{{1, 9}}},
		"adjacent":         {rs{{1, 2}, {3, 4}}, rs{{1, 4}}},
		"end of the space": {rs{{0, math.MaxUint32}, {7, 7}}, rs{{0, math.MaxUint32}}},
	} {
		if got := compile.NewSet(c.in...); !slices.Equal(got, compile.Set(c.want)) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestSetContains(t *testing.T) {
	s := compile.NewSet(compile.Range{Lo: 10, Hi: 20}, compile.Range{Lo: 30, Hi: 30})
	for v, want := range map[uint32]bool{9: false, 10: true, 15: true, 20: true, 21: false, 30: true, 31: false} {
		if s.Contains(v) != want {
			t.Errorf("Contains(%d) = %v", v, !want)
		}
	}
	if (compile.Set{}).Contains(0) {
		t.Error("the empty set contains 0")
	}
}

func TestPrefixes(t *testing.T) {
	addr := func(s string) uint32 { return compile.AddressNumber(netip.MustParseAddr(s)) }
	for _, c := range []struct {
		lo, hi string
		want   []string
	}{
		{"0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"10.0.0.1", "10.0.0.1", []string{"10.0.0.1/32"}},
		{"192.168.2.1", "192.168.2.10", []string{"192.168.2.1/32", "192.168.2.2/31", "192.168.2.4/30", "192.168.2.8/31", "192.168.2.10/32"}},
		{"255.255.255.254", "255.255.255.255", []string{"255.255.255.254/31"}},
	} {
		var got []string
		for _, p := range (compile.Range{Lo: addr(c.lo), Hi: addr(c.hi)}).Prefixes() {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s-%s: %v, want %v", c.lo, c.hi, got, c.want)
		}
	}

	// The subnets cover the range without a gap or an overlap.
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- deterministic test data
	for range 2000 {
		r := compile.Range{Lo: rng.Uint32() >> rng.IntN(32), Hi: rng.Uint32() >> rng.IntN(32)}
		if r.Lo > r.Hi {
			r.Lo, r.Hi = r.Hi, r.Lo
		}
		next := uint64(r.Lo)
		for _, p := range r.Prefixes() {
			if uint64(compile.AddressNumber(p.Addr())) != next || p != p.Masked() {
				t.Fatalf("%v: %v does not start at %d", r, p, next)
			}
			next += 1 << (32 - p.Bits())
		}
		if next != uint64(r.Hi)+1 {
			t.Fatalf("%v: the subnets end at %d", r, next)
		}
	}
}

// Minus and Intersect against Contains, on small numbers and at both ends of the space.
func TestSetOperations(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- deterministic test data
	for _, base := range []uint32{0, math.MaxUint32 - 31} {
		random := func() compile.Set {
			var rs []compile.Range
			for range rng.IntN(5) {
				lo := rng.Uint32N(32)
				rs = append(rs, compile.Range{Lo: base + lo, Hi: base + lo + rng.Uint32N(32-lo)})
			}
			return compile.NewSet(rs...)
		}
		for range 3000 {
			a, b := random(), random()
			minus, both, union := a.Minus(b), a.Intersect(b), a.Union(b)
			for i := range uint32(32) {
				v := base + i
				inA, inB := a.Contains(v), b.Contains(v)
				if minus.Contains(v) != (inA && !inB) || both.Contains(v) != (inA && inB) || union.Contains(v) != (inA || inB) {
					t.Fatalf("a %v, b %v, number %d: minus %v, intersect %v, union %v", a, b, v, minus, both, union)
				}
			}
			for _, s := range []compile.Set{minus, both, union} {
				if !slices.Equal(s, compile.NewSet(s...)) {
					t.Fatalf("a %v, b %v: %v is not sorted or has ranges without a gap", a, b, s)
				}
			}
		}
	}
}
