//go:build bpf

package bpf

import (
	"math/rand/v2"
	"testing"

	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/internal/policy"
	"github.com/songbird-fw/songbird-fw/internal/policy/policytest"
)

// TestSuiteS3Explain asks `songbird explain` and the classifier in the kernel about the
// same packets, for random configurations written in YAML.
// Verifies-part: R-014.4, R-046.1, R-061
func TestSuiteS3Explain(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	spec, err := loadClassharness()
	if err != nil {
		t.Fatalf("loadClassharness: %v", err)
	}
	var objs classharnessObjects
	if err := loadClassharnessObjects(&objs, nil); err != nil {
		t.Fatalf("loadClassharnessObjects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	keys := make([]uint32, classBatchMax)
	for i := range keys {
		keys[i] = uint32(i) // #nosec G115 -- < 1024
	}
	frame := make([]byte, 64)
	in := make([]classharnessSbClassInput, classBatchMax)
	out := make([]classharnessSbClassResult, classBatchMax)

	t.Run("L1-CLASS-008/explain-agrees-with-the-kernel", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(20261225, 147)) // #nosec G404 -- deterministic test data
		packets, reasons := 0, map[policy.Reason]int{}
		for seq := uint32(1); seq <= 40; seq++ {
			c := policytest.Random(t, rng, classBatchMax)
			tables, err := classify.Compile(c.RuleSets)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			loadGeneration(t, spec, &objs, seq, tables)
			setActiveGen(t, &objs, seq)
			batch := make([]classify.Packet, len(c.Packets))
			for i, p := range c.Packets {
				batch[i] = p.Packet
			}
			runClassifyBatch(t, &objs, batch, frame, keys, in, out)
			for i, p := range c.Packets {
				packets++
				reasons[p.Answer.Reason]++
				if got := bpfResultToVerdict(out[i]); got != p.Want {
					t.Fatalf("%+v\nExplain: %v %s\nkernel %+v\nwant   %+v", p.Packet, p.Answer.Accept, p.Answer.Reason, got, p.Want)
				}
			}
		}
		t.Logf("%d packets: %v", packets, reasons)
	})
}
