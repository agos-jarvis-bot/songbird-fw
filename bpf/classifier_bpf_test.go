//go:build bpf

package bpf

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify/classifytest"
)

const classBatchMax = 1024

// loadGeneration populates every GEN inner map for generation seq from a
// compiled policy table and installs them into the outer ARRAY_OF_MAPS.
func loadGeneration(t *testing.T, spec *ebpf.CollectionSpec, objs *classharnessObjects, seq uint32, comp *classify.Compiled) {
	t.Helper()
	slot := genSlot(seq)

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
	install("gen_port_class_sctp", objs.GenPortClassSctp, func(m *ebpf.Map) {
		putPortTable(m, comp.PortClassSCTP[:])
	})
	install("gen_port_class_icmp", objs.GenPortClassIcmp, func(m *ebpf.Map) {
		putPortTable(m, comp.PortClassICMP[:])
	})
	install("gen_proto_class", objs.GenProtoClass, func(m *ebpf.Map) {
		putPortTable(m, comp.ProtoClass[:])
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

func setActiveGen(t *testing.T, objs *classharnessObjects, seq uint32) {
	t.Helper()
	ctl := classharnessGenCtlVal{GenSeq: seq}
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
		loadGeneration(t, spec, &objs, 1, comp)
		setActiveGen(t, &objs, 1)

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
		loadGeneration(t, spec, &objs, 2, comp)
		setActiveGen(t, &objs, 2)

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
		loadGeneration(t, spec, &objs, 3, comp)
		setActiveGen(t, &objs, 3)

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

	t.Run("L1-CLASS-007/every-protocol", func(t *testing.T) {
		seq := uint32(100)
		for _, c := range classifytest.ProtocolCases() {
			// A drop rule that the tables lose lets the packet through to "accept any";
			// an accept rule that matches too much lets it through as well.
			for _, first := range []classify.Action{classify.ActionDrop, classify.ActionAccept} {
				rs := c.RuleSets(first)
				comp, err := classify.Compile(rs)
				if err != nil {
					t.Fatalf("%s: Compile: %v", c.Name, err)
				}
				seq++
				loadGeneration(t, spec, &objs, seq, comp)
				setActiveGen(t, &objs, seq)
				got, want := classifyOne(c.Packet), c.Want(first)
				if got.Action != want || got != classify.ReferenceClassify(rs, c.Packet) {
					t.Errorf("%s, first rule %d: got %+v, want action %d", c.Name, first, got, want)
				}
			}
		}
	})

	t.Run("L1-CLASS-004/atomic-generation-swap", func(t *testing.T) {
		pkt := classify.Packet{InIf: 1, OutIf: 2, Src: classify.IPv4Mapped(10, 0, 0, 1), Dst: classify.IPv4Mapped(10, 0, 0, 2), Proto: classify.ProtoTCP, Dport: 443}
		rsA := []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: []classify.Rule{{Action: classify.ActionAccept}}}}
		rsB := []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: []classify.Rule{{Action: classify.ActionDrop}}}}
		compA, _ := classify.Compile(rsA)
		compB, _ := classify.Compile(rsB)

		loadGeneration(t, spec, &objs, 10, compA)
		setActiveGen(t, &objs, 10)
		if got := classifyOne(pkt); got.Action != classify.ActionAccept {
			t.Fatalf("before swap: got %+v, want accept", got)
		}

		// Populate inactive slot 1 while slot 0 remains active.
		loadGeneration(t, spec, &objs, 11, compB)
		if got := classifyOne(pkt); got.Action != classify.ActionAccept {
			t.Fatalf("while slot 1 staged: got %+v, want still accept", got)
		}

		// Atomic flip to slot 1.
		setActiveGen(t, &objs, 11)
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
			seq := uint32(100 + cfg) // #nosec G115 -- small loop index
			loadGeneration(t, spec, &objs, seq, comp)
			setActiveGen(t, &objs, seq)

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

	t.Run("L1-CLASS-006/fuzz-equivalence-1024-rules", func(t *testing.T) {
		// Rule counts crossing the 64-bit word boundaries of the 1,024-bit
		// rule bitmap, including full 1,024-rule RuleSets (R-014.4, S3).
		const (
			seedA            = 20261223
			seedB            = 606
			batchesPerConfig = 32 // 8 * 32 * 1024 = 262,144 packets (>= 200,000)
		)
		ruleCounts := []int{63, 64, 65, 127, 128, 129, 1023, 1024}
		rng := rand.New(rand.NewPCG(seedA, seedB)) // #nosec G404 -- deterministic PRNG for fuzz equivalence test
		batch := make([]classify.Packet, classBatchMax)
		wordHits := make([]int, classify.BitmapWords)
		var total int

		for cfg, nRules := range ruleCounts {
			rs, comp, err := fuzzCompileNarrowRuleSets(rng, nRules)
			if err != nil {
				t.Fatalf("compile config %d rules=%d: %v", cfg, nRules, err)
			}
			seq := uint32(200 + cfg) // #nosec G115 -- small loop index
			loadGeneration(t, spec, &objs, seq, comp)
			setActiveGen(t, &objs, seq)

			for b := range batchesPerConfig {
				for i := range classBatchMax {
					batch[i] = fuzzNarrowPacket(rng, rs[0])
				}
				runClassifyBatch(t, &objs, batch, dummyFrame, keys, inBuf, outBuf)
				for i := range classBatchMax {
					got := bpfResultToVerdict(outBuf[i])
					want := classify.ReferenceClassify(rs, batch[i])
					if got != want {
						t.Fatalf("mismatch seed=(%d,%d) cfg=%d rules=%d batch=%d idx=%d pkt=%+v: bpf=%+v ref=%+v",
							seedA, seedB, cfg, nRules, b, i, batch[i], got, want)
					}
					if nRules == classify.MaxRulesPerRuleset && got.Matched {
						word := int(got.RuleIdx) / 64
						if word < len(wordHits) {
							wordHits[word]++
						}
					}
				}
				total += classBatchMax
			}

			if nRules == classify.MaxRulesPerRuleset {
				for w, c := range wordHits {
					if c == 0 {
						t.Errorf("word %d (rules %d..%d) never won in the 1,024-rule configuration", w, w*64, w*64+63)
					}
				}
				t.Logf("seed=(%d,%d) rules=%d word histogram: %v", seedA, seedB, nRules, wordHits)
			}
		}
		t.Logf("verified %d eBPF classifications across rule counts %v with 0 mismatches", total, ruleCounts)
	})
}

// fuzzCompileNarrowRuleSets generates one RuleSet with nRules rules and
// compiles it, halving the number of distinct ports if the compiler rejects
// the port equivalence class table as full (MaxPortClasses).
func fuzzCompileNarrowRuleSets(rng *rand.Rand, nRules int) ([]classify.RuleSet, *classify.Compiled, error) {
	for portPool := 200; portPool >= 8; portPool /= 2 {
		rs := fuzzNarrowRuleSets(rng, nRules, portPool)
		comp, err := classify.Compile(rs)
		if err == nil {
			return rs, comp, nil
		}
		if !strings.Contains(err.Error(), "port equivalence classes") {
			return nil, nil, err
		}
	}
	return nil, nil, fmt.Errorf("port equivalence class table full for every pool size")
}

func fuzzNarrowRuleSets(rng *rand.Rand, nRules, portPool int) []classify.RuleSet {
	tcpPorts := fuzzRandomPortRanges(rng, portPool, 0, 65535)
	udpPorts := fuzzRandomPortRanges(rng, portPool, 0, 65535)
	sctpPorts := fuzzRandomPortRanges(rng, 8, 0, 65535)
	icmpPorts := fuzzRandomPortRanges(rng, portPool, 0, 65535)
	broadStart := max(0, nRules-4)

	rules := make([]classify.Rule, nRules)
	for i := range nRules {
		if i >= broadStart {
			rules[i] = fuzzBroadRule(rng)
			continue
		}
		var svcs []classify.ServiceEntry
		if rng.IntN(10) != 0 {
			proto := fuzzServiceProtos[rng.IntN(len(fuzzServiceProtos))]
			var ports []classify.PortRange
			switch proto {
			case classify.ProtoTCP:
				ports = []classify.PortRange{tcpPorts[rng.IntN(len(tcpPorts))]}
			case classify.ProtoUDP:
				ports = []classify.PortRange{udpPorts[rng.IntN(len(udpPorts))]}
			case classify.ProtoSCTP:
				ports = []classify.PortRange{sctpPorts[rng.IntN(len(sctpPorts))]}
			case classify.ProtoICMP:
				ports = []classify.PortRange{icmpPorts[rng.IntN(len(icmpPorts))]}
			}
			svcs = []classify.ServiceEntry{{Proto: proto, Ports: ports}}
		}
		act := classify.ActionDrop
		if rng.IntN(2) == 0 {
			act = classify.ActionAccept
		}
		rules[i] = classify.Rule{
			Src:      []netip.Prefix{fuzzRandomNarrowPrefix(rng)},
			Dst:      []netip.Prefix{fuzzRandomNarrowPrefix(rng)},
			Services: svcs,
			Action:   act,
			IsDNAT:   rng.IntN(8) == 0,
		}
	}
	return []classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: rules}}
}

func fuzzBroadRule(rng *rand.Rand) classify.Rule {
	broadPrefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	var src, dst []netip.Prefix
	if rng.IntN(4) != 0 {
		src = []netip.Prefix{broadPrefixes[rng.IntN(len(broadPrefixes))]}
	}
	if rng.IntN(4) != 0 {
		dst = []netip.Prefix{broadPrefixes[rng.IntN(len(broadPrefixes))]}
	}
	var svcs []classify.ServiceEntry
	if rng.IntN(3) == 0 {
		svcs = []classify.ServiceEntry{{Proto: fuzzServiceProtos[rng.IntN(len(fuzzServiceProtos))]}}
	}
	act := classify.ActionDrop
	if rng.IntN(2) == 0 {
		act = classify.ActionAccept
	}
	return classify.Rule{
		Src:      src,
		Dst:      dst,
		Services: svcs,
		Action:   act,
		IsDNAT:   rng.IntN(8) == 0,
	}
}

func fuzzRandomPortRanges(rng *rand.Rand, n, minPort, maxPort int) []classify.PortRange {
	out := make([]classify.PortRange, n)
	for i := range n {
		lo := minPort + rng.IntN(maxPort-minPort+1)
		width := 0
		if rng.IntN(5) < 2 {
			width = rng.IntN(16)
			if lo+width > maxPort {
				width = maxPort - lo
			}
		}
		out[i] = classify.PortRange{
			Min: uint16(lo),         // #nosec G115 -- <= 65535
			Max: uint16(lo + width), // #nosec G115 -- <= 65535
		}
	}
	return out
}

func fuzzRandomNarrowPrefix(rng *rand.Rand) netip.Prefix {
	v := rng.Uint32()
	a4 := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} // #nosec G115 -- explicit byte extraction
	bits := 24 + rng.IntN(9)                                           // /24 .. /32
	return netip.PrefixFrom(netip.AddrFrom4(a4), bits).Masked()
}

func fuzzRandomAddr(rng *rand.Rand) [16]byte {
	v := rng.Uint32()
	return classify.IPv4Mapped(
		byte(v>>24), // #nosec G115 -- explicit byte extraction
		byte(v>>16), // #nosec G115 -- explicit byte extraction
		byte(v>>8),  // #nosec G115 -- explicit byte extraction
		byte(v),     // #nosec G115 -- explicit byte extraction
	)
}

func fuzzAddrInPrefix(rng *rand.Rand, p netip.Prefix) [16]byte {
	p = p.Masked()
	a4 := p.Addr().As4()
	v := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
	hostBits := 32 - p.Bits()
	switch {
	case hostBits >= 32:
		v = rng.Uint32()
	case hostBits > 0:
		v |= rng.Uint32() & ((uint32(1) << uint(hostBits)) - 1) // #nosec G115 -- hostBits <= 31
	}
	return classify.IPv4Mapped(
		byte(v>>24), // #nosec G115 -- explicit byte extraction
		byte(v>>16), // #nosec G115 -- explicit byte extraction
		byte(v>>8),  // #nosec G115 -- explicit byte extraction
		byte(v),     // #nosec G115 -- explicit byte extraction
	)
}

// Protocols that rules name, and those of packets: a few more. 0 and 255 were once
// used as "any" and as "every other protocol".
var (
	fuzzServiceProtos = []uint16{classify.ProtoTCP, classify.ProtoUDP, classify.ProtoICMP, classify.ProtoSCTP, 47, 50, 0, 255}
	fuzzPacketProtos  = []uint8{classify.ProtoTCP, classify.ProtoUDP, classify.ProtoICMP, classify.ProtoSCTP, 47, 50, 0, 255, 2, 89}
)

func fuzzRandomProto(rng *rand.Rand) uint8 {
	return fuzzPacketProtos[rng.IntN(len(fuzzPacketProtos))]
}

func fuzzRandomDport(rng *rand.Rand) uint16 {
	return uint16(rng.IntN(65536)) // #nosec G115 -- 0..65535
}

// fuzzNarrowPacket derives most packets from a random rule (address inside its
// prefix, port inside its range), plus some fully random and DNAT packets.
func fuzzNarrowPacket(rng *rand.Rand, rs classify.RuleSet) classify.Packet {
	if len(rs.Rules) > 0 && rng.IntN(4) != 0 {
		i := rng.IntN(len(rs.Rules))
		r := rs.Rules[i]
		pkt := classify.Packet{InIf: rs.InIf, OutIf: rs.OutIf}
		if len(r.Src) > 0 {
			pkt.Src = fuzzAddrInPrefix(rng, r.Src[rng.IntN(len(r.Src))])
		} else {
			pkt.Src = fuzzRandomAddr(rng)
		}
		if len(r.Dst) > 0 {
			pkt.Dst = fuzzAddrInPrefix(rng, r.Dst[rng.IntN(len(r.Dst))])
		} else {
			pkt.Dst = fuzzRandomAddr(rng)
		}
		if len(r.Services) > 0 {
			svc := r.Services[rng.IntN(len(r.Services))]
			pkt.Proto = uint8(svc.Proto) // #nosec G115 -- one of fuzzServiceProtos
			if len(svc.Ports) > 0 {
				pr := svc.Ports[rng.IntN(len(svc.Ports))]
				span := int(pr.Max) - int(pr.Min) + 1
				pkt.Dport = pr.Min + uint16(rng.IntN(span)) // #nosec G115 -- span <= 65536
			} else {
				pkt.Dport = fuzzRandomDport(rng)
			}
		} else {
			pkt.Proto = fuzzRandomProto(rng)
			pkt.Dport = fuzzRandomDport(rng)
		}
		if r.IsDNAT {
			if rng.IntN(8) != 0 {
				pkt.IsDNAT = true
				pkt.DNATRuleIdx = uint16(i) // #nosec G115 -- i < 1024
			}
		} else if rng.IntN(8) == 0 {
			pkt.IsDNAT = true
			pkt.DNATRuleIdx = uint16(rng.IntN(len(rs.Rules))) // #nosec G115 -- <= 1024
		}
		return pkt
	}

	pkt := classify.Packet{
		InIf:  rs.InIf,
		OutIf: rs.OutIf,
		Src:   fuzzRandomAddr(rng),
		Dst:   fuzzRandomAddr(rng),
		Proto: fuzzRandomProto(rng),
	}
	if rng.IntN(10) == 0 {
		pkt.InIf, pkt.OutIf = 99, 98
	}
	pkt.Dport = fuzzRandomDport(rng)
	if len(rs.Rules) > 0 && rng.IntN(6) == 0 {
		pkt.IsDNAT = true
		pkt.DNATRuleIdx = uint16(rng.IntN(len(rs.Rules))) // #nosec G115 -- <= 1024
	}
	return pkt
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
				p := fuzzServiceProtos[rng.IntN(len(fuzzServiceProtos))]
				var pr []classify.PortRange
				switch {
				case rng.IntN(3) == 0 || !classify.HasPorts(p):
				case p == classify.ProtoICMP:
					typ, code := uint8(rng.IntN(16)), uint8(rng.IntN(4)) // #nosec G115 -- 0..15
					pr = []classify.PortRange{classify.ICMPType(typ)}
					if rng.IntN(2) == 0 {
						pr = []classify.PortRange{{Min: classify.ICMPPort(typ, code), Max: classify.ICMPPort(typ, code)}}
					}
				default:
					pr = []classify.PortRange{portSets[rng.IntN(len(portSets))]}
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
	proto := fuzzRandomProto(rng)
	dport := ports[rng.IntN(len(ports))]
	if proto == classify.ProtoICMP {
		dport = classify.ICMPPort(uint8(rng.IntN(16)), uint8(rng.IntN(4))) // #nosec G115 -- 0..15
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
