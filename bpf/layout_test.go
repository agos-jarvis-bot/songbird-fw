package bpf

import (
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

// TestWireStructSizes verifies that every bpf2go-generated Go struct matches
// the exact byte size and key field offsets declared in
// docs/detailed-design/data-plane.md §2 and §3.
func TestWireStructSizes(t *testing.T) {
	sizes := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"songbirdSbMeta", unsafe.Sizeof(songbirdSbMeta{}), 32},
		{"songbirdBitmap", unsafe.Sizeof(songbirdBitmap{}), 128},
		{"songbirdCtKey", unsafe.Sizeof(songbirdCtKey{}), 40},
		{"songbirdCtEntry", unsafe.Sizeof(songbirdCtEntry{}), 112},
		{"songbirdCtPendingEntry", unsafe.Sizeof(songbirdCtPendingEntry{}), 120},
		{"songbirdFlowEvent", unsafe.Sizeof(songbirdFlowEvent{}), 80},
		{"songbirdIfLogicalKey", unsafe.Sizeof(songbirdIfLogicalKey{}), 8},
		{"songbirdLocalAddrKey", unsafe.Sizeof(songbirdLocalAddrKey{}), 16},
		{"songbirdLocalInCfg", unsafe.Sizeof(songbirdLocalInCfg{}), 12},
		{"songbirdRulesetKey", unsafe.Sizeof(songbirdRulesetKey{}), 4},
		{"songbirdLpmPolicyKey", unsafe.Sizeof(songbirdLpmPolicyKey{}), 24},
		{"songbirdRulesetMetaVal", unsafe.Sizeof(songbirdRulesetMetaVal{}), 12},
		{"songbirdRuleNameKey", unsafe.Sizeof(songbirdRuleNameKey{}), 4},
		{"songbirdRuleNameVal", unsafe.Sizeof(songbirdRuleNameVal{}), 128},
		{"songbirdFragV4Key", unsafe.Sizeof(songbirdFragV4Key{}), 36},
		{"songbirdDnatCandKey", unsafe.Sizeof(songbirdDnatCandKey{}), 22},
		{"songbirdDnatCandVal", unsafe.Sizeof(songbirdDnatCandVal{}), 24},
		{"songbirdBlocklistKey", unsafe.Sizeof(songbirdBlocklistKey{}), 20},
		{"songbirdCounterVal", unsafe.Sizeof(songbirdCounterVal{}), 16},
		{"songbirdGenCtlVal", unsafe.Sizeof(songbirdGenCtlVal{}), 4},
		{"songbirdGenHeaderVal", unsafe.Sizeof(songbirdGenHeaderVal{}), 40},
	}
	for _, tc := range sizes {
		if tc.got != tc.want {
			t.Errorf("sizeof(%s) = %d, want %d", tc.name, tc.got, tc.want)
		}
	}

	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"sb_meta.RuleIdx", unsafe.Offsetof(songbirdSbMeta{}.RuleIdx), 10},
		{"sb_meta.NewAddr", unsafe.Offsetof(songbirdSbMeta{}.NewAddr), 16},
		{"ct_key.Sport", unsafe.Offsetof(songbirdCtKey{}.Sport), 32},
		{"ct_key.Proto", unsafe.Offsetof(songbirdCtKey{}.Proto), 36},
		{"ct_entry.PolicyGen", unsafe.Offsetof(songbirdCtEntry{}.PolicyGen), 24},
		{"ct_entry.RuleIdx", unsafe.Offsetof(songbirdCtEntry{}.RuleIdx), 28},
		{"ct_entry.NatAddr", unsafe.Offsetof(songbirdCtEntry{}.NatAddr), 32},
		{"ct_entry.InIf", unsafe.Offsetof(songbirdCtEntry{}.InIf), 54},
		{"ct_entry.Peer", unsafe.Offsetof(songbirdCtEntry{}.Peer), 56},
		{"ct_entry.TcpAck", unsafe.Offsetof(songbirdCtEntry{}.TcpAck), 96},
		{"ct_entry.OutIf", unsafe.Offsetof(songbirdCtEntry{}.OutIf), 104},
		{"ct_pending_entry.SrvIsn", unsafe.Offsetof(songbirdCtPendingEntry{}.SrvIsn), 112},
		{"flow_event.PolicyGen", unsafe.Offsetof(songbirdFlowEvent{}.PolicyGen), 8},
		{"flow_event.RulesetId", unsafe.Offsetof(songbirdFlowEvent{}.RulesetId), 12},
		{"flow_event.RuleIdx", unsafe.Offsetof(songbirdFlowEvent{}.RuleIdx), 14},
		{"flow_event.Saddr", unsafe.Offsetof(songbirdFlowEvent{}.Saddr), 24},
		{"flow_event.Packets", unsafe.Offsetof(songbirdFlowEvent{}.Packets), 64},
	}
	for _, tc := range offsets {
		if tc.got != tc.want {
			t.Errorf("offsetof(%s) = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestDropReasonWireValues(t *testing.T) {
	want := map[string]songbirdDropReason{
		"none":                songbirdDropReasonSB_DROP_NONE,
		"malformed":           songbirdDropReasonSB_DROP_MALFORMED,
		"ipv6-unsupported":    songbirdDropReasonSB_DROP_IPV6UNSUPPORTED,
		"blocklist":           songbirdDropReasonSB_DROP_BLOCKLIST,
		"no-ruleset":          songbirdDropReasonSB_DROP_NO_RULESET,
		"default-deny":        songbirdDropReasonSB_DROP_DEFAULT_DENY,
		"policy-drop":         songbirdDropReasonSB_DROP_POLICY_DROP,
		"local-in-denied":     songbirdDropReasonSB_DROP_LOCAL_IN_DENIED,
		"dnat-route-mismatch": songbirdDropReasonSB_DROP_DNAT_ROUTE_MISMATCH,
		"dnat-shadowed":       songbirdDropReasonSB_DROP_DNAT_SHADOWED,
		"snat-exhausted":      songbirdDropReasonSB_DROP_SNAT_EXHAUSTED,
		"fragment-dropped":    songbirdDropReasonSB_DROP_FRAGMENT_DROPPED,
		"ct-invalid":          songbirdDropReasonSB_DROP_CT_INVALID,
		"policy-change":       songbirdDropReasonSB_DROP_POLICY_CHANGE,
		"unmanaged-interface": songbirdDropReasonSB_DROP_UNMANAGED_INTERFACE,
		"not-routable":        songbirdDropReasonSB_DROP_NOT_ROUTABLE,
		"spoofed-source":      songbirdDropReasonSB_DROP_SPOOFED_SOURCE,
		"egress-check":        songbirdDropReasonSB_DROP_EGRESS_CHECK,
	}
	expectedIdx := []string{
		"none", "malformed", "ipv6-unsupported", "blocklist", "no-ruleset",
		"default-deny", "policy-drop", "local-in-denied", "dnat-route-mismatch",
		"dnat-shadowed", "snat-exhausted", "fragment-dropped", "ct-invalid",
		"policy-change",
	}
	for i, name := range expectedIdx {
		if got := want[name]; int(got) != i {
			t.Errorf("drop_reason[%s] = %d, want %d", name, got, i)
		}
	}
}

func TestSpecParsesUnprivileged(t *testing.T) {
	spec, err := loadSongbird()
	if err != nil {
		t.Fatalf("loadSongbird() failed: %v", err)
	}
	if len(spec.Programs) != 3 {
		t.Errorf("expected 3 BPF programs (sb_xdp_entry, sb_tc_in, sb_tc_egress), got %d", len(spec.Programs))
	}
	// 29 explicit SEC(".maps") maps from DD §2 (plus ELF .rodata/.bss data sections).
	if len(spec.Maps) < 29 {
		t.Errorf("expected at least 29 maps in spec (DD §2), got %d", len(spec.Maps))
	}
	// R-048, ADR-0023: room for a million Flows, two entries each, and no eviction.
	if m := spec.Maps["ct_main"]; m.MaxEntries != 2*DefaultMaxFlows || m.Type != ebpf.Hash {
		t.Errorf("ct_main is a %s with %d entries, want a Hash with %d", m.Type, m.MaxEntries, 2*DefaultMaxFlows)
	}
}
