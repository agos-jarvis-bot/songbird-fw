//go:build bpf

package bpf

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

// TestSuiteS3GenerationRace changes the Policies on one CPU while packets run on
// another. A Flow must never carry the number of one generation and the decision
// of the other: it would keep a permission that the new Policies took away
// (R-054), because only a different number makes the Data Plane ask again.
// Verifies-part: R-054, R-020.6
func TestSuiteS3GenerationRace(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs two CPUs")
	}
	b := newCTBench(t)
	dns := classify.Rule{Name: "dns", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 53, Max: 53}}}}, Action: classify.ActionAccept}
	web := classify.Rule{Name: "web", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 80, Max: 80}}}}, Action: classify.ActionAccept}
	// In slot 0 the packet matches rule 0, in slot 1 it matches rule 1, so rule_idx
	// tells which slot was asked.
	for slot, rules := range [][]classify.Rule{{dns}, {web, dns}} {
		comp, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: rules}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		loadCTGeneration(t, b.spec, &b.objs, uint32(slot), comp) // #nosec G115 -- 0 or 1
	}

	var stop atomic.Bool
	flips := make(chan uint32)
	go func() {
		seq := uint32(2)
		for ; !stop.Load(); seq++ {
			if err := b.objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{GenSeq: seq}); err != nil {
				t.Errorf("put gen_ctl: %v", err)
				break
			}
		}
		flips <- seq
	}()

	if err := b.objs.TestIfs.Put(uint32(0), ctharnessSbTestIfs{InIf: 1, OutIf: 2}); err != nil {
		t.Fatalf("put test_ifs: %v", err)
	}
	opts := &ebpf.RunOptions{Data: buildEth(0x0800, buildIPv4(benchClient, benchServer, 17, 5, 0, buildUDP(50000, 53, []byte("q"))))}
	key := ctharnessCtKey{
		Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
		Sport: htons(50000), Dport: htons(53), Proto: 17,
	}
	packets, wrong := 0, 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); packets++ {
		if _, err := b.objs.SbCtHarness.Run(opts); err != nil {
			t.Fatalf("SbCtHarness.Run: %v", err)
		}
		var e ctharnessCtPendingEntry
		if err := b.objs.CtPending.Lookup(key, &e); err != nil {
			t.Fatalf("lookup Flow: %v", err)
		}
		if e.E.PolicyGen&1 != uint32(e.E.RuleIdx) {
			wrong++
		}
	}
	stop.Store(true)
	t.Logf("%d packets during %d policy changes, %d with the number of the wrong generation", packets, <-flips, wrong)
	if wrong != 0 {
		t.Errorf("%d Flows carry the number of one generation and the decision of the other", wrong)
	}
}

// TestLoadGenerationIsSafe checks that loading Policies can neither change the
// ones in use nor leave a usable mix behind when it fails halfway.
// Verifies-part: R-020.6
func TestLoadGenerationIsSafe(t *testing.T) {
	dp, err := Load(Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	compile := func() *classify.Compiled {
		t.Helper()
		comp, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2, Rules: []classify.Rule{{Action: classify.ActionAccept}}}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return comp
	}
	usable := func(seq uint32) bool {
		var id uint32
		return dp.objs.GenRulesets.Lookup(genSlot(seq), &id) == nil
	}
	for seq := uint32(1); seq <= 3; seq++ {
		if err := dp.LoadGeneration(seq, compile()); err != nil {
			t.Fatalf("LoadGeneration(%d): %v", seq, err)
		}
		if err := dp.SetActiveGen(seq); err != nil {
			t.Fatalf("SetActiveGen(%d): %v", seq, err)
		}
	}
	if err := dp.LoadGeneration(5, compile()); err == nil {
		t.Errorf("LoadGeneration(5) replaced the Policies of the active generation 3")
	}
	broken := compile()
	broken.SvcBitmap[1<<30] = classify.Bitmap{} // outside the table
	if err := dp.LoadGeneration(4, broken); err == nil {
		t.Fatalf("LoadGeneration accepted a broken table")
	}
	if usable(4) {
		t.Errorf("a half-loaded generation can be activated")
	}
	if !usable(3) {
		t.Errorf("the active generation is gone")
	}
}
