//go:build bpf

package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// TestLoadMapsAndStubPrograms implements L1-CFG-001 (Test Plan §9, issues #55, #106):
// loads every declared BPF map (both non-GEN maps and every 2-slot GEN
// ARRAY_OF_MAPS plus its inner map template) and every stub program into the
// live kernel, failing fast on invalid ARRAY key sizes, bad map flags, or
// verifier errors.
func TestLoadMapsAndStubPrograms(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock rlimit: %v", err)
	}

	spec, err := loadSongbird()
	if err != nil {
		t.Fatalf("loadSongbird spec: %v", err)
	}

	for name, ms := range spec.Maps {
		switch ms.Type {
		case ebpf.Array, ebpf.PerCPUArray, ebpf.ArrayOfMaps, ebpf.ProgramArray:
			if ms.KeySize != 4 {
				t.Errorf("map %s (%s): key_size=%d, must be 4 (__u32)", name, ms.Type, ms.KeySize)
			}
		}
		if ms.InnerMap != nil {
			switch ms.InnerMap.Type {
			case ebpf.Array, ebpf.PerCPUArray:
				if ms.InnerMap.KeySize != 4 {
					t.Errorf("inner map of %s (%s): key_size=%d, must be 4 (__u32)", name, ms.InnerMap.Type, ms.InnerMap.KeySize)
				}
			}
		}
	}

	var objs songbirdObjects
	if err := loadSongbirdObjects(&objs, nil); err != nil {
		t.Fatalf("loadSongbirdObjects failed: %v", err)
	}
	defer func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close songbird objects: %v", err)
		}
	}()

	genOuter := []struct {
		name string
		m    *ebpf.Map
	}{
		{"gen_rulesets", objs.GenRulesets},
		{"gen_lpm_policy", objs.GenLpmPolicy},
		{"gen_port_class_tcp", objs.GenPortClassTcp},
		{"gen_port_class_udp", objs.GenPortClassUdp},
		{"gen_port_class_sctp", objs.GenPortClassSctp},
		{"gen_port_class_icmp", objs.GenPortClassIcmp},
		{"gen_proto_class", objs.GenProtoClass},
		{"gen_rule_action", objs.GenRuleAction},
		{"gen_svc_bitmap", objs.GenSvcBitmap},
		{"gen_ruleset_meta", objs.GenRulesetMeta},
		{"gen_rule_names", objs.GenRuleNames},
		{"gen_dnat_candidates", objs.GenDnatCandidates},
		{"gen_dnat_mask", objs.GenDnatMask},
		{"gen_blocklist", objs.GenBlocklist},
		{"gen_counters_rule", objs.GenCountersRule},
	}

	slot0 := uint32(0)
	for _, g := range genOuter {
		outerSpec := spec.Maps[g.name]
		if outerSpec == nil || outerSpec.InnerMap == nil {
			t.Fatalf("missing InnerMap spec for %s", g.name)
		}
		inner, err := ebpf.NewMap(outerSpec.InnerMap)
		if err != nil {
			t.Fatalf("create inner map for %s (type=%s key=%d val=%d max=%d): %v",
				g.name, outerSpec.InnerMap.Type, outerSpec.InnerMap.KeySize,
				outerSpec.InnerMap.ValueSize, outerSpec.InnerMap.MaxEntries, err)
		}
		if err := g.m.Put(slot0, inner); err != nil {
			_ = inner.Close()
			t.Fatalf("insert inner map into %s[0]: %v", g.name, err)
		}
		_ = inner.Close()
	}

	for name, prog := range map[string]*ebpf.Program{
		"sb_xdp_entry": objs.SbXdpEntry,
		"sb_tc_in":     objs.SbTcIn,
		"sb_tc_egress": objs.SbTcEgress,
	} {
		if prog == nil || prog.FD() < 0 {
			t.Errorf("program %s did not load", name)
		}
	}
}
