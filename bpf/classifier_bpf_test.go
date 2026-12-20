//go:build bpf

package bpf

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

const classBatchMax = 1024

// loadGeneration populates every GEN inner map for `slot` (0 or 1) from a
// compiled policy table and installs them into the outer ARRAY_OF_MAPS.
func loadGeneration(t *testing.T, spec *ebpf.CollectionSpec, objs *classharnessObjects, slot uint32, comp *classify.Compiled) {
	t.Helper()

	install := func(name string, outer *ebpf.Map, fill func(m *ebpf.Map)) {
		inner, err := ebpf.NewMap(spec.Maps[name].InnerMap)
		if err != nil {
			t.Fatalf("create inner map %s: %v", name, err)
		}
		defer func() { _ = inner.Close() }()
		fill(inner)
		if err := outer.Put(slot, inner); err != nil {
			t.Fatalf("install %s[%d]: %v", name, slot, err)
		}
	}

	install("gen_rulesets", objs.GenRulesets, func(m *ebpf.Map) {
		for pair, id := range comp.RulesetByPair {
			k := classharnessRulesetKey{InIf: pair[0], OutIf: pair[1]}
			if err := m.Put(k, id); err != nil {
				t.Fatalf("put rulesets %v: %v", pair, err)
			}
		}
	})

	install("gen_lpm_policy", objs.GenLpmPolicy, func(m *ebpf.Map) {
		for _, e := range comp.LPM {
			a16 := e.Prefix.Addr().As16()
			k := classharnessLpmPolicyKey{
				Prefixlen: uint32(32 + e.Prefix.Bits()), // #nosec G115 -- 32..160
				RulesetId: e.RulesetID,
				Dir:       e.Dir,
				Addr:      a16,
			}
			v := classharnessBitmap{W: e.Bitmap}
			if err := m.Put(k, v); err != nil {
				t.Fatalf("put lpm_policy %+v: %v", e.Prefix, err)
			}
		}
	})

	putPortTable := func(m *ebpf.Map, tbl []uint16) {
		keys := make([]uint32, len(tbl))
		for i := range keys {
			keys[i] = uint32(i) // #nosec G115 -- <= 65535
		}
		if _, err := m.BatchUpdate(keys, tbl, nil); err != nil {
			for i, v := range tbl {
				if err := m.Put(uint32(i), v); err != nil { // #nosec G115 -- <= 65535
					t.Fatalf("put port class %d: %v", i, err)
				}
			}
		}
	}

	install("gen_port_class_tcp", objs.GenPortClassTcp, func(m *ebpf.Map) {
		putPortTable(m, comp.PortClassTCP[:])
	})
	install("gen_port_class_udp", objs.GenPortClassUdp, func(m *ebpf.Map) {
		putPortTable(m, comp.PortClassUDP[:])
	})
	install("gen_port_class_icmp", objs.GenPortClassIcmp, func(m *ebpf.Map) {
		putPortTable(m, comp.PortClassICMP[:])
	})

	install("gen_svc_bitmap", objs.GenSvcBitmap, func(m *ebpf.Map) {
		for k, bm := range comp.SvcBitmap {
			if err := m.Put(k, classharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put svc_bitmap[%d]: %v", k, err)
			}
		}
	})

	install("gen_dnat_mask", objs.GenDnatMask, func(m *ebpf.Map) {
		for rsID, bm := range comp.DNATMask {
			if err := m.Put(uint32(rsID), classharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put dnat_mask[%d]: %v", rsID, err)
			}
		}
	})

	install("gen_rule_action", objs.GenRuleAction, func(m *ebpf.Map) {
		for rsID, bm := range comp.RuleAction {
			if err := m.Put(uint32(rsID), classharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put rule_action[%d]: %v", rsID, err)
			}
		}
	})
}

func setActiveGen(t *testing.T, objs *classharnessObjects, activeGen, genSeq uint32) {
	t.Helper()
	ctl := classharnessGenCtlVal{ActiveGen: activeGen, GenSeq: genSeq}
	if err := objs.GenCtl.Put(uint32(0), ctl); err != nil {
		t.Fatalf("put gen_ctl: %v", err)
	}
}

func runClassifyBatch(t *testing.T, objs *classharnessObjects, pkts []classify.Packet, dummyFrame []byte, keys []uint32, inBuf []classharnessSbClassInput, outBuf []classharnessSbClassResult) {
	t.Helper()
	n := len(pkts)
	for i, p := range pkts {
		var isDNAT uint8
		if p.IsDNAT {
			isDNAT = 1
		}
		inBuf[i] = classharnessSbClassInput{
			Saddr:       p.Src,
			Daddr:       p.Dst,
			InIf:        p.InIf,
			OutIf:       p.OutIf,
			Dport:       p.Dport,
			DnatRuleIdx: p.DNATRuleIdx,
			Proto:       p.Proto,
			IsDnat:      isDNAT,
		}
	}
	if _, err := objs.BatchIn.BatchUpdate(keys[:n], inBuf[:n], nil); err != nil {
		t.Fatalf("BatchUpdate batch_in: %v", err)
	}
	n32 := uint32(n) // #nosec G115 -- <= 1024
	if err := objs.BatchLen.Put(uint32(0), n32); err != nil {
		t.Fatalf("put batch_len: %v", err)
	}
	if ret, err := objs.SbClassifyBatch.Run(&ebpf.RunOptions{Data: dummyFrame}); err != nil || ret != xdpPass {
		t.Fatalf("SbClassifyBatch.Run: ret=%d err=%v", ret, err)
	}
	var cursor ebpf.MapBatchCursor
	got := 0
	for got < n {
		cnt, err := objs.BatchOut.BatchLookup(&cursor, keys[:n], outBuf[:n], nil)
		got += cnt
		if err != nil {
			break
		}
	}
	if got < n {
		// Fallback to per-element lookup if BatchLookup returned partial.
		for i := range n {
			if err := objs.BatchOut.Lookup(uint32(i), &outBuf[i]); err != nil { // #nosec G115 -- <= 1024
				t.Fatalf("lookup batch_out[%d]: %v", i, err)
			}
		}
	}
}

func bpfResultToVerdict(r classharnessSbClassResult) classify.Verdict {
	return classify.Verdict{
		Action:     classify.Action(r.Action),
		Matched:    r.Matched != 0,
		RulesetID:  r.RulesetId,
		RuleIdx:    r.RuleIdx,
		DropReason: r.DropReason,
	}
}

// TestSuiteS3Classifier runs Test Plan §6 suite S3 (L1-CLASS) including
// >= 1,000,000 real kernel eBPF classifications compared against the Go
// reference classifier (R-014.4, R-046.1, R-020.6, ADR-0021).
// Verifies-part: R-014.4, R-046.1, R-020.6
func TestSuiteS3Classifier(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	spec, err := loadClassharness()
	if err != nil {
		t.Fatalf("loadClassharness spec: %v", err)
	}

	var objs classharnessObjects
	if err := loadClassharnessObjects(&objs, nil); err != nil {
		t.Fatalf("loadClassharnessObjects: %v", err)
	}
	defer func() { _ = objs.Close() }()

	dummyFrame := make([]byte, 64)
	keys := make([]uint32, classBatchMax)
	for i := range keys {
		keys[i] = uint32(i) // #nosec G115 -- < 1024
	}
	inBuf := make([]classharnessSbClassInput, classBatchMax)
	outBuf := make([]classharnessSbClassResult, classBatchMax)

	classifyOne := func(p classify.Packet) classify.Verdict {
		runClassifyBatch(t, &objs, []classify.Packet{p}, dummyFrame, keys, inBuf, outBuf)
		return bpfResultToVerdict(outBuf[0])
	}

	t.Run("L1-CLASS-001/first-match-semantics", func(t *testing.T) {
		p10 := netip.MustParsePrefix("10.0.0.0/8")
		p101 := netip.MustParsePrefix("10.1.0.0/16")
		pkt := classify.Packet{
			InIf: 1, OutIf: 2,
			Src: classify.IPv4Mapped(10, 1, 2, 3), Dst: classify.IPv4Mapped(192, 0, 2, 10),
			Proto: classify.ProtoTCP, Dport: 443,
		}

		rsDropFirst := []classify.RuleSet{{
			ID: 0, InIf: 1, OutIf: 2,
			Rules: []classify.Rule{
				{Name: "drop-10.1", Src: []netip.Prefix{p101}, Action: classify.ActionDrop},
				{Name: "allow-10", Src: []netip.Prefix{p10}, Action: classify.ActionAccept},
			},
		}}
		comp, err := classify.Compile(rsDropFirst)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		loadGeneration(t, spec, &objs, 0, comp)
		setActiveGen(t, &objs, 0, 1)

		got := classifyOne(pkt)
		want := classify.ReferenceClassify(rsDropFirst, pkt)
		if got != want || got.Action != classify.ActionDrop || got.RuleIdx != 0 {
			t.Fatalf("drop-then-accept: bpf=%+v ref=%+v", got, want)
		}
	})

	t.Run("L1-CLASS-002/zone-specificity-and-empty-ruleset", func(t *testing.T) {
		eff := classify.ExpandEffectiveRules([]classify.ScopedRuleSet{
			{Name: "zz", InSpecific: false, OutSpecific: false, Rules: []classify.Rule{{Name: "zz-drop", Action: classify.ActionDrop}}},
			{Name: "ii", InSpecific: true, OutSpecific: true, Rules: []classify.Rule{{Name: "ii-allow", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 443, Max: 443}}}}, Action: classify.ActionAccept}}},
		})
		rs := []classify.RuleSet{
			{ID: 0, InIf: 1, OutIf: 2, Rules: eff},
			{ID: 1, InIf: 3, OutIf: 4, Rules: nil}, // empty RuleSet = explicit deny
		}
		comp, err := classify.Compile(rs)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		loadGeneration(t, spec, &objs, 0, comp)
		setActiveGen(t, &objs, 0, 2)

		p443 := classify.Packet{InIf: 1, OutIf: 2, Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2), Proto: classify.ProtoTCP, Dport: 443}
		if got := classifyOne(p443); got.Action != classify.ActionAccept || got.RuleIdx != 0 {
			t.Fatalf("ii-allow: got %+v", got)
		}
		pEmpty := classify.Packet{InIf: 3, OutIf: 4, Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2), Proto: classify.ProtoTCP, Dport: 443}
		if got := classifyOne(pEmpty); got.Action != classify.ActionDrop || got.DropReason != classify.DropDefaultDeny {
			t.Fatalf("empty ruleset: got %+v", got)
		}
		pNone := classify.Packet{InIf: 9, OutIf: 8, Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2), Proto: classify.ProtoTCP, Dport: 443}
		if got := classifyOne(pNone); got.Action != classify.ActionDrop || got.DropReason != classify.DropNoRuleset {
			t.Fatalf("missing ruleset: got %+v", got)
		}
	})

	t.Run("L1-CLASS-003/dnat-mask-post-translation", func(t *testing.T) {
		rs := []classify.RuleSet{{
			ID: 0, InIf: 1, OutIf: 2,
			Rules: []classify.Rule{
				{Name: "dnat-web", Dst: []netip.Prefix{netip.MustParsePrefix("10.0.1.50/32")}, Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 80, Max: 80}}}}, Action: classify.ActionAccept, IsDNAT: true},
				{Name: "deny-direct", Dst: []netip.Prefix{netip.MustParsePrefix("10.0.1.50/32")}, Action: classify.ActionDrop},
			},
		}}
		comp, err := classify.Compile(rs)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		loadGeneration(t, spec, &objs, 0, comp)
		setActiveGen(t, &objs, 0, 3)

		direct := classify.Packet{InIf: 1, OutIf: 2, Src: classify.IPv4Mapped(198, 51, 100, 1), Dst: classify.IPv4Mapped(10, 0, 1, 50), Proto: classify.ProtoTCP, Dport: 80}
		if got := classifyOne(direct); got != classify.ReferenceClassify(rs, direct) || got.Action != classify.ActionDrop || got.RuleIdx != 1 {
			t.Fatalf("direct to internal addr: got %+v", got)
		}
		dnat := direct
		dnat.IsDNAT = true
		dnat.DNATRuleIdx = 0
		if got := classifyOne(dnat); got != classify.ReferenceClassify(rs, dnat) || got.Action != classify.ActionAccept || got.RuleIdx != 0 {
			t.Fatalf("dnat packet: got %+v", got)
		}
	})

	t.Run("L1-CLASS-004/atomic-generation-swap", func(t *testing.T) {
		pkt := classify.Packet{InIf: 1, OutIf: 2, Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2), Proto: classify.ProtoTCP, Dport: 443}
		rsA := []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: []classify.Rule{{Action: classify.ActionAccept}}}}
		rsB := []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: []classify.Rule{{Action: classify.ActionDrop}}}}
		compA, _ := classify.Compile(rsA)
		compB, _ := classify.Compile(rsB)

		loadGeneration(t, spec, &objs, 0, compA)
		setActiveGen(t, &objs, 0, 10)
		if got := classifyOne(pkt); got.Action != classify.ActionAccept {
			t.Fatalf("before swap: got %+v, want accept", got)
		}

		// Populate inactive slot 1 while slot 0 remains active.
		loadGeneration(t, spec, &objs, 1, compB)
		if got := classifyOne(pkt); got.Action != classify.ActionAccept {
			t.Fatalf("while slot 1 staged: got %+v, want still accept", got)
		}

		// Atomic flip to slot 1.
		setActiveGen(t, &objs, 1, 11)
		if got := classifyOne(pkt); got.Action != classify.ActionDrop || got.DropReason != classify.DropPolicyDrop {
			t.Fatalf("after swap: got %+v, want drop", got)
		}
	})

	t.Run("L1-CLASS-005/fuzz-equivalence-1M-packets", func(t *testing.T) {
		// 1,000 batches × 1,024 packets = 1,024,000 (>= 10^6) real kernel eBPF
		// classifications across 4 distinct random rule sets (R-014.4, S3).
		rng := rand.New(rand.NewPCG(20261220, 108)) // #nosec G404 -- deterministic PRNG for fuzz equivalence test
		const (
			numRuleSetConfigs = 4
			batchesPerConfig  = 250 // 4 * 250 * 1024 = 1,024,000 packets
		)
		batch := make([]classify.Packet, classBatchMax)
		var total int

		for cfg := range numRuleSetConfigs {
			rs := fuzzRandomRuleSets(rng, 4, 64)
			comp, err := classify.Compile(rs)
			if err != nil {
				t.Fatalf("Compile cfg %d: %v", cfg, err)
			}
			slot := uint32(cfg & 1) // #nosec G115 -- 0 or 1
			loadGeneration(t, spec, &objs, slot, comp)
			setActiveGen(t, &objs, slot, uint32(100+cfg)) // #nosec G115 -- small loop index

			for b := range batchesPerConfig {
				for i := range classBatchMax {
					batch[i] = fuzzRandomPacket(rng, rs)
				}
				runClassifyBatch(t, &objs, batch, dummyFrame, keys, inBuf, outBuf)
				for i := range classBatchMax {
					got := bpfResultToVerdict(outBuf[i])
					want := classify.ReferenceClassify(rs, batch[i])
					if got != want {
						t.Fatalf("mismatch cfg=%d batch=%d idx=%d pkt=%+v: bpf=%+v ref=%+v",
							cfg, b, i, batch[i], got, want)
					}
				}
				total += classBatchMax
			}
		}
		t.Logf("verified %d eBPF classifications against Go reference classifier with 0 mismatches", total)
	})
}

func fuzzRandomRuleSets(rng *rand.Rand, nRulesets, maxRules int) []classify.RuleSet {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("10.1.2.0/24"),
		netip.MustParsePrefix("10.1.2.3/32"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	portSets := []classify.PortRange{
		{Min: 22, Max: 22}, {Min: 53, Max: 53}, {Min: 80, Max: 80},
		{Min: 443, Max: 443}, {Min: 8000, Max: 8080}, {Min: 1024, Max: 65535},
	}
	protos := []uint8{classify.ProtoTCP, classify.ProtoUDP, classify.ProtoICMP}

	out := make([]classify.RuleSet, nRulesets)
	for i := range nRulesets {
		nRules := rng.IntN(maxRules + 1)
		rules := make([]classify.Rule, nRules)
		for j := range nRules {
			var src, dst []netip.Prefix
			if rng.IntN(3) != 0 {
				src = []netip.Prefix{prefixes[rng.IntN(len(prefixes))]}
			}
			if rng.IntN(3) != 0 {
				dst = []netip.Prefix{prefixes[rng.IntN(len(prefixes))]}
			}
			var svcs []classify.ServiceEntry
			if rng.IntN(3) != 0 {
				p := protos[rng.IntN(len(protos))]
				var pr []classify.PortRange
				if rng.IntN(3) != 0 {
					if p == classify.ProtoICMP {
						typ := uint16(rng.IntN(16)) // #nosec G115 -- 0..15
						pr = []classify.PortRange{{Min: typ, Max: typ}}
					} else {
						pr = []classify.PortRange{portSets[rng.IntN(len(portSets))]}
					}
				}
				svcs = []classify.ServiceEntry{{Proto: p, Ports: pr}}
			}
			act := classify.ActionDrop
			if rng.IntN(2) == 0 {
				act = classify.ActionAccept
			}
			rules[j] = classify.Rule{
				Src:      src,
				Dst:      dst,
				Services: svcs,
				Action:   act,
				IsDNAT:   rng.IntN(8) == 0,
			}
		}
		out[i] = classify.RuleSet{
			ID:    uint16(i),      // #nosec G115 -- small test count
			InIf:  uint16(i + 1),  // #nosec G115 -- small test count
			OutIf: uint16(i + 10), // #nosec G115 -- small test count
			Rules: rules,
		}
	}
	return out
}

func fuzzRandomPacket(rng *rand.Rand, rulesets []classify.RuleSet) classify.Packet {
	addrs := [][4]byte{
		{10, 1, 2, 3}, {10, 1, 2, 99}, {10, 1, 9, 1}, {10, 99, 0, 1},
		{192, 168, 1, 10}, {192, 168, 9, 1}, {172, 20, 1, 1}, {198, 51, 100, 42}, {203, 0, 113, 7},
	}
	ports := []uint16{0, 8, 22, 53, 80, 443, 8050, 50000}
	protos := []uint8{classify.ProtoTCP, classify.ProtoUDP, classify.ProtoICMP, 47}

	var inIf, outIf uint16
	var maxRules int
	if len(rulesets) > 0 && rng.IntN(10) != 0 {
		rs := rulesets[rng.IntN(len(rulesets))]
		inIf, outIf = rs.InIf, rs.OutIf
		maxRules = len(rs.Rules)
	} else {
		inIf, outIf = 99, 98
	}

	s := addrs[rng.IntN(len(addrs))]
	d := addrs[rng.IntN(len(addrs))]
	proto := protos[rng.IntN(len(protos))]
	dport := ports[rng.IntN(len(ports))]
	if proto == classify.ProtoICMP {
		dport = uint16(rng.IntN(16)) // #nosec G115 -- 0..15
	}

	isDNAT := false
	var dnatIdx uint16
	if maxRules > 0 && rng.IntN(6) == 0 {
		isDNAT = true
		dnatIdx = uint16(rng.IntN(maxRules)) // #nosec G115 -- maxRules <= 1024
	}

	return classify.Packet{
		InIf: inIf, OutIf: outIf,
		Src: classify.IPv4Mapped(s[0], s[1], s[2], s[3]), Dst: classify.IPv4Mapped(d[0], d[1], d[2], d[3]),
		Proto: proto, Dport: dport,
		IsDNAT: isDNAT, DNATRuleIdx: dnatIdx,
	}
}
