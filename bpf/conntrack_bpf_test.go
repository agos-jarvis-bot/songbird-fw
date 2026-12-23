//go:build bpf

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

func loadCTGeneration(t *testing.T, spec *ebpf.CollectionSpec, objs *ctharnessObjects, slot uint32, comp *classify.Compiled) {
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
			if err := m.Put(ctharnessRulesetKey{InIf: pair[0], OutIf: pair[1]}, id); err != nil {
				t.Fatalf("put rulesets: %v", err)
			}
		}
	})
	install("gen_lpm_policy", objs.GenLpmPolicy, func(m *ebpf.Map) {
		for _, e := range comp.LPM {
			k := ctharnessLpmPolicyKey{
				Prefixlen: uint32(32 + e.Prefix.Bits()), // #nosec G115 -- 32..160
				RulesetId: e.RulesetID,
				Dir:       e.Dir,
				Addr:      e.Prefix.Addr().As16(),
			}
			if err := m.Put(k, ctharnessBitmap{W: e.Bitmap}); err != nil {
				t.Fatalf("put lpm_policy: %v", err)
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
					t.Fatalf("put port %d: %v", i, err)
				}
			}
		}
	}
	install("gen_port_class_tcp", objs.GenPortClassTcp, func(m *ebpf.Map) { putPortTable(m, comp.PortClassTCP[:]) })
	install("gen_port_class_udp", objs.GenPortClassUdp, func(m *ebpf.Map) { putPortTable(m, comp.PortClassUDP[:]) })
	install("gen_port_class_icmp", objs.GenPortClassIcmp, func(m *ebpf.Map) { putPortTable(m, comp.PortClassICMP[:]) })
	install("gen_svc_bitmap", objs.GenSvcBitmap, func(m *ebpf.Map) {
		for k, bm := range comp.SvcBitmap {
			if err := m.Put(k, ctharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put svc_bitmap: %v", err)
			}
		}
	})
	install("gen_dnat_mask", objs.GenDnatMask, func(m *ebpf.Map) {
		for rsID, bm := range comp.DNATMask {
			if err := m.Put(uint32(rsID), ctharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put dnat_mask: %v", err)
			}
		}
	})
	install("gen_rule_action", objs.GenRuleAction, func(m *ebpf.Map) {
		for rsID, bm := range comp.RuleAction {
			if err := m.Put(uint32(rsID), ctharnessBitmap{W: bm}); err != nil {
				t.Fatalf("put rule_action: %v", err)
			}
		}
	})
}

func runCT(t *testing.T, objs *ctharnessObjects, inIf, outIf uint16, pkt []byte) uint32 {
	t.Helper()
	if err := objs.TestIfs.Put(uint32(0), ctharnessSbTestIfs{InIf: inIf, OutIf: outIf}); err != nil {
		t.Fatalf("put test_ifs: %v", err)
	}
	ret, err := objs.SbCtHarness.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("SbCtHarness.Run: %v", err)
	}
	return ret
}

func readAllRingbufEvents(t *testing.T, rd *ringbuf.Reader) []ctharnessFlowEvent {
	t.Helper()
	var out []ctharnessFlowEvent
	rd.SetDeadline(time.Now().Add(20 * time.Millisecond))
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || isTimeout(err) {
				break
			}
			t.Fatalf("ringbuf read: %v", err)
		}
		var ev ctharnessFlowEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			t.Fatalf("decode flow_event: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func isTimeout(err error) bool {
	type timeouter interface{ Timeout() bool }
	var te timeouter
	return errors.As(err, &te) && te.Timeout()
}

func readMiscCounter(t *testing.T, m *ebpf.Map, idx uint32) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := m.Lookup(idx, &perCPU); err != nil {
		t.Fatalf("lookup counters_misc[%d]: %v", idx, err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum
}

// pinToOneCPU keeps the calling test on one CPU, for assertions about per-CPU
// state. The goroutine never unlocks its thread, so the runtime discards the
// thread, and its affinity, when the test ends.
func pinToOneCPU(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	var allowed, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	cpu := 0
	for !allowed.IsSet(cpu) {
		cpu++
	}
	one.Set(cpu)
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		t.Fatalf("sched_setaffinity(%d): %v", cpu, err)
	}
}

func buildICMPError(outerSrc, outerDst [4]byte, typ, code uint8, innerIPv4 []byte) []byte {
	icmp := make([]byte, 8+len(innerIPv4))
	icmp[0] = typ
	icmp[1] = code
	copy(icmp[8:], innerIPv4)
	return buildEth(0x0800, buildIPv4(outerSrc, outerDst, 1, 5, 0, icmp))
}

func htons(v uint16) uint16 {
	return (v>>8)&0xff | (v&0xff)<<8
}

// TestSuiteS4ConntrackAndEvents runs Test Plan §6 suite S4 (L1-CT) via BPF_PROG_TEST_RUN.
// Verifies-part: R-026, R-026.1, R-045, R-045.1, R-054
func TestSuiteS4ConntrackAndEvents(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	spec, err := loadCtharness()
	if err != nil {
		t.Fatalf("loadCtharness: %v", err)
	}
	var objs ctharnessObjects
	if err := loadCtharnessObjects(&objs, nil); err != nil {
		t.Fatalf("loadCtharnessObjects: %v", err)
	}
	defer func() { _ = objs.Close() }()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	defer func() { _ = rd.Close() }()

	cli := [4]byte{10, 0, 1, 10}
	srv := [4]byte{192, 0, 2, 50}
	rtr := [4]byte{198, 51, 100, 1}

	// Base policy: permit TCP 443 and UDP 53 from in_if=1 -> out_if=2; no reply policy (2 -> 1).
	rsAllow := []classify.RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []classify.Rule{
			{Name: "allow-https", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 443, Max: 443}}}}, Action: classify.ActionAccept},
			{Name: "allow-dns", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 53, Max: 53}}}}, Action: classify.ActionAccept},
		},
	}}
	compAllow, err := classify.Compile(rsAllow)
	if err != nil {
		t.Fatalf("Compile rsAllow: %v", err)
	}
	loadCTGeneration(t, spec, &objs, 0, compAllow)
	if err := objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 0, GenSeq: 1}); err != nil {
		t.Fatalf("put gen_ctl: %v", err)
	}

	t.Run("L1-CT-001/tcp-fsm-and-promotion-to-ct-main", func(t *testing.T) {
		syn := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCP(50001, 443, 0x02)))
		if ret := runCT(t, &objs, 1, 2, syn); ret != xdpPass {
			t.Fatalf("SYN: got %d, want XDP_PASS", ret)
		}

		// Both directions must be in ct_pending, NOT in ct_main.
		repKey := ctharnessCtKey{
			Saddr: mappedIPv4(192, 0, 2, 50), Daddr: mappedIPv4(10, 0, 1, 10),
			Sport: htons(443), Dport: htons(50001), Proto: 6,
		}
		var se ctharnessCtEntry
		origKey := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(50001), Dport: htons(443), Proto: 6,
		}
		pendingState := func(want uint8) {
			t.Helper()
			for _, k := range []ctharnessCtKey{origKey, repKey} {
				var pe ctharnessCtPendingEntry
				if err := objs.CtPending.Lookup(k, &pe); err != nil || pe.E.State != want {
					t.Fatalf("ct_pending %+v: err=%v state=%d, want state %d", k, err, pe.E.State, want)
				}
				if err := objs.CtMain.Lookup(k, &se); err == nil {
					t.Fatalf("Flow in ct_main before the client confirmed it")
				}
			}
		}
		pendingState(CTStateSynSent)

		// Verify FLOW_NEW event emitted on ringbuf.
		evs := readAllRingbufEvents(t, rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowNew || evs[0].PolicyGen != 1 {
			t.Fatalf("expected 1 FLOW_NEW event, got %+v", evs)
		}

		// SYN-ACK in reply direction (2 -> 1, no policy needed!) passes, but the Flow
		// stays pending until the client answers it.
		synAck := buildEth(0x0800, buildIPv4(srv, cli, 6, 5, 0, buildTCP(443, 50001, 0x12)))
		if ret := runCT(t, &objs, 2, 1, synAck); ret != xdpPass {
			t.Fatalf("SYN-ACK: got %d, want XDP_PASS", ret)
		}
		pendingState(CTStateSynRecv)

		// The ACK of the client moves both directions to ct_main; no event.
		data := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCPSeq(50001, 443, tcpACK, 1, 1)))
		if ret := runCT(t, &objs, 1, 2, data); ret != xdpPass {
			t.Fatalf("ACK: got %d, want XDP_PASS", ret)
		}
		for _, k := range []ctharnessCtKey{origKey, repKey} {
			var pe ctharnessCtPendingEntry
			if err := objs.CtPending.Lookup(k, &pe); err == nil {
				t.Fatalf("expected ct_pending entry deleted after promotion")
			}
			if err := objs.CtMain.Lookup(k, &se); err != nil || se.State != CTStateEstablished {
				t.Fatalf("expected ESTABLISHED in ct_main, got err=%v state=%d", err, se.State)
			}
		}
		if ret := runCT(t, &objs, 1, 2, data); ret != xdpPass {
			t.Fatalf("established ACK: got %d, want XDP_PASS", ret)
		}
		if evs := readAllRingbufEvents(t, rd); len(evs) != 0 {
			t.Fatalf("established packet must not emit events, got %d", len(evs))
		}

		// Server-side RST transitions BOTH entries to CLOSE.
		rst := buildEth(0x0800, buildIPv4(srv, cli, 6, 5, 0, buildTCP(443, 50001, 0x04)))
		if ret := runCT(t, &objs, 2, 1, rst); ret != xdpPass {
			t.Fatalf("RST: got %d, want XDP_PASS", ret)
		}
		var oe ctharnessCtEntry
		if err := objs.CtMain.Lookup(origKey, &oe); err != nil || oe.State != CTStateClose {
			t.Fatalf("after server RST (orig): err=%v state=%d, want CLOSE", err, oe.State)
		}
		if err := objs.CtMain.Lookup(repKey, &se); err != nil || se.State != CTStateClose {
			t.Fatalf("after server RST (reply): err=%v state=%d, want CLOSE", err, se.State)
		}

		// Non-SYN TCP without CT entry -> dropped as ct-invalid.
		strayAck := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCPSeq(59999, 443, tcpACK, 1, 1)))
		if ret := runCT(t, &objs, 1, 2, strayAck); ret != xdpDrop {
			t.Fatalf("stray ACK: got %d, want XDP_DROP", ret)
		}
		evs = readAllRingbufEvents(t, rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowDrop || evs[0].Reason != uint16(songbirdDropReasonSB_DROP_CT_INVALID) {
			t.Fatalf("stray ACK event: got %+v", evs)
		}
	})

	t.Run("L1-CT-002/syn-flood-isolates-ct-main", func(t *testing.T) {
		// Establish one real flow in ct_main.
		syn := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCP(50100, 443, 0x02)))
		synAck := buildEth(0x0800, buildIPv4(srv, cli, 6, 5, 0, buildTCP(443, 50100, 0x12)))
		if runCT(t, &objs, 1, 2, syn) != xdpPass || runCT(t, &objs, 2, 1, synAck) != xdpPass {
			t.Fatalf("failed to establish baseline flow")
		}

		// Send 200 half-open SYNs: all land in ct_pending, never touch ct_main.
		for p := uint16(40000); p < 40200; p++ {
			f := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCP(p, 443, 0x02)))
			if runCT(t, &objs, 1, 2, f) != xdpPass {
				t.Fatalf("flood SYN port %d dropped", p)
			}
		}
		_ = readAllRingbufEvents(t, rd)

		// Baseline established flow in ct_main still passes untouched.
		data := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCPSeq(50100, 443, tcpACK, 1, 1)))
		if ret := runCT(t, &objs, 1, 2, data); ret != xdpPass {
			t.Fatalf("baseline flow disrupted by SYN flood: ret=%d", ret)
		}
	})

	t.Run("L1-CT-003/udp-bidirectional-and-icmp-related-pmtud", func(t *testing.T) {
		udpReq := buildEth(0x0800, buildIPv4(cli, srv, 17, 5, 0, buildUDP(53100, 53, []byte("q"))))
		if ret := runCT(t, &objs, 1, 2, udpReq); ret != xdpPass {
			t.Fatalf("UDP req: got %d", ret)
		}
		udpRep := buildEth(0x0800, buildIPv4(srv, cli, 17, 5, 0, buildUDP(53, 53100, []byte("a"))))
		if ret := runCT(t, &objs, 2, 1, udpRep); ret != xdpPass {
			t.Fatalf("UDP rep: got %d", ret)
		}
		// The second request confirms the Flow (ADR-0022).
		if ret := runCT(t, &objs, 1, 2, udpReq); ret != xdpPass {
			t.Fatalf("second UDP req: got %d", ret)
		}
		origKey := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(53100), Dport: htons(53), Proto: 17,
		}
		var oe ctharnessCtEntry
		if err := objs.CtMain.Lookup(origKey, &oe); err != nil || oe.Flags&CTFlagSeenReply == 0 {
			t.Fatalf("expected SEEN_REPLY on UDP flow: err=%v flags=%#x", err, oe.Flags)
		}

		// ICMP Type 3 Code 4 (Fragmentation Needed / PMTUD) referencing the active UDP flow -> RELATED pass!
		inner := buildIPv4(cli, srv, 17, 5, 0, buildUDP(53100, 53, []byte("big")))
		pmtud := buildICMPError(rtr, cli, 3, 4, inner)
		if ret := runCT(t, &objs, 2, 1, pmtud); ret != xdpPass {
			t.Fatalf("ICMP RELATED PMTUD: got %d, want XDP_PASS", ret)
		}

		// ICMP error for an unknown tuple (no active Flow) -> dropped (no ICMP policy on 2->1).
		unknownInner := buildIPv4(cli, srv, 17, 5, 0, buildUDP(61111, 9999, []byte("nope")))
		unrelated := buildICMPError(rtr, cli, 3, 4, unknownInner)
		if ret := runCT(t, &objs, 2, 1, unrelated); ret != xdpDrop {
			t.Fatalf("unrelated ICMP error: got %d, want XDP_DROP", ret)
		}
		_ = readAllRingbufEvents(t, rd)
	})

	// An ICMP error belongs to a Flow only if it is addressed to the host that sent
	// the embedded packet (same check as Linux conntrack; CVE-2019-5598 in pf).
	t.Run("L1-CT-007/icmp-related-only-to-the-sender-of-the-embedded-packet", func(t *testing.T) {
		other := [4]byte{10, 0, 1, 99}
		udpReq := buildEth(0x0800, buildIPv4(cli, srv, 17, 5, 0, buildUDP(53200, 53, []byte("q"))))
		if ret := runCT(t, &objs, 1, 2, udpReq); ret != xdpPass {
			t.Fatalf("UDP req: got %d, want XDP_PASS", ret)
		}
		udpRep := buildEth(0x0800, buildIPv4(srv, cli, 17, 5, 0, buildUDP(53, 53200, []byte("a"))))
		if runCT(t, &objs, 2, 1, udpRep) != xdpPass || runCT(t, &objs, 1, 2, udpReq) != xdpPass {
			t.Fatalf("could not confirm the UDP Flow")
		}
		origKey := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(53200), Dport: htons(53), Proto: 17,
		}
		replyKey := ctharnessCtKey{
			Saddr: mappedIPv4(192, 0, 2, 50), Daddr: mappedIPv4(10, 0, 1, 10),
			Sport: htons(53), Dport: htons(53200), Proto: 17,
		}
		lookup := func(k ctharnessCtKey) ctharnessCtEntry {
			t.Helper()
			var e ctharnessCtEntry
			if err := objs.CtMain.Lookup(k, &e); err != nil {
				t.Fatalf("lookup %+v: %v", k, err)
			}
			return e
		}
		sent := buildIPv4(cli, srv, 17, 5, 0, buildUDP(53200, 53, []byte("big")))
		answered := buildIPv4(srv, cli, 17, 5, 0, buildUDP(53, 53200, []byte("big")))
		_ = readAllRingbufEvents(t, rd)

		// The embedded packet is from an active Flow, but the error goes to another host.
		for _, typ := range []uint8{3, 11, 12} {
			before := lookup(origKey)
			if ret := runCT(t, &objs, 2, 1, buildICMPError(rtr, other, typ, 0, sent)); ret != xdpDrop {
				t.Fatalf("ICMP type %d to a host outside the Flow: got %d, want XDP_DROP", typ, ret)
			}
			if after := lookup(origKey); after != before {
				t.Fatalf("ICMP type %d to a host outside the Flow changed its entry: %+v -> %+v", typ, before, after)
			}
			evs := readAllRingbufEvents(t, rd)
			if len(evs) != 1 || evs[0].Kind != EventKindFlowDrop {
				t.Fatalf("ICMP type %d to a host outside the Flow: want one FLOW_DROP, got %+v", typ, evs)
			}
		}

		// Genuine errors pass in both directions. They are counted on the Flow but do
		// not keep it alive: only its own packets do.
		for _, c := range []struct {
			name        string
			in, out     uint16
			outerDst    [4]byte
			inner       []byte
			embeddedKey ctharnessCtKey
		}{
			{"about a packet of the client", 2, 1, cli, sent, origKey},
			{"about a packet of the server", 1, 2, srv, answered, replyKey},
		} {
			before := lookup(c.embeddedKey)
			if ret := runCT(t, &objs, c.in, c.out, buildICMPError(rtr, c.outerDst, 3, 4, c.inner)); ret != xdpPass {
				t.Fatalf("ICMP error %s: got %d, want XDP_PASS", c.name, ret)
			}
			after := lookup(c.embeddedKey)
			if after.Packets != before.Packets+1 {
				t.Fatalf("ICMP error %s: packets %d -> %d, want +1", c.name, before.Packets, after.Packets)
			}
			if after.LastSeenNs != before.LastSeenNs {
				t.Fatalf("ICMP error %s refreshed last_seen_ns", c.name)
			}
		}
		_ = readAllRingbufEvents(t, rd)
	})

	t.Run("L1-CT-004/policy-change-on-active-flow", func(t *testing.T) {
		// Establish TCP flow under gen_seq=1.
		syn := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCP(50200, 443, 0x02)))
		synAck := buildEth(0x0800, buildIPv4(srv, cli, 6, 5, 0, buildTCP(443, 50200, 0x12)))
		if runCT(t, &objs, 1, 2, syn) != xdpPass || runCT(t, &objs, 2, 1, synAck) != xdpPass {
			t.Fatalf("establish flow for policy-change test")
		}
		_ = readAllRingbufEvents(t, rd)

		// Generation 2: still allows TCP 443 -> next packet passes and updates policy_gen to 2.
		loadCTGeneration(t, spec, &objs, 1, compAllow)
		if err := objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 1, GenSeq: 2}); err != nil {
			t.Fatalf("swap to gen 2: %v", err)
		}
		ack := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCPSeq(50200, 443, tcpACK, 1, 1)))
		if ret := runCT(t, &objs, 1, 2, ack); ret != xdpPass {
			t.Fatalf("gen 2 still-allowed flow: got %d, want XDP_PASS", ret)
		}
		origKey := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(50200), Dport: htons(443), Proto: 6,
		}
		var oe ctharnessCtEntry
		if err := objs.CtMain.Lookup(origKey, &oe); err != nil || oe.PolicyGen != 2 {
			t.Fatalf("expected policy_gen=2, got err=%v gen=%d", err, oe.PolicyGen)
		}

		// Generation 3: drops TCP 443 -> next packet is dropped, both CT entries deleted, FLOW_END(policy-change) emitted (ADR-0004, R-054).
		rsDeny := []classify.RuleSet{{
			ID: 0, InIf: 1, OutIf: 2,
			Rules: []classify.Rule{{Name: "deny-all", Src: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Action: classify.ActionDrop}},
		}}
		compDeny, err := classify.Compile(rsDeny)
		if err != nil {
			t.Fatalf("Compile rsDeny: %v", err)
		}
		loadCTGeneration(t, spec, &objs, 0, compDeny)
		if err := objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 0, GenSeq: 3}); err != nil {
			t.Fatalf("swap to gen 3: %v", err)
		}
		if ret := runCT(t, &objs, 1, 2, ack); ret != xdpDrop {
			t.Fatalf("gen 3 revoked flow: got %d, want XDP_DROP", ret)
		}
		if err := objs.CtMain.Lookup(origKey, &oe); err == nil {
			t.Fatalf("expected revoked flow deleted from ct_main")
		}
		evs := readAllRingbufEvents(t, rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowEnd || evs[0].Reason != uint16(songbirdDropReasonSB_DROP_POLICY_CHANGE) || evs[0].Packets == 0 || evs[0].Bytes == 0 {
			t.Fatalf("expected FLOW_END(policy-change) with counters, got %+v", evs)
		}

		// Half-open TCP flow in ct_pending revoked before SYN-ACK arrives -> dropped with FLOW_END(policy-change).
		loadCTGeneration(t, spec, &objs, 1, compAllow)
		_ = objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 1, GenSeq: 4})
		synHO := buildEth(0x0800, buildIPv4(cli, srv, 6, 5, 0, buildTCP(50201, 443, 0x02)))
		if ret := runCT(t, &objs, 1, 2, synHO); ret != xdpPass {
			t.Fatalf("half-open SYN under allow: got %d, want XDP_PASS", ret)
		}
		_ = readAllRingbufEvents(t, rd)
		loadCTGeneration(t, spec, &objs, 0, compDeny)
		_ = objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 0, GenSeq: 5})
		synAckHO := buildEth(0x0800, buildIPv4(srv, cli, 6, 5, 0, buildTCP(443, 50201, 0x12)))
		if ret := runCT(t, &objs, 2, 1, synAckHO); ret != xdpDrop {
			t.Fatalf("half-open SYN-ACK under deny: got %d, want XDP_DROP", ret)
		}
		evs = readAllRingbufEvents(t, rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowEnd || evs[0].Reason != uint16(songbirdDropReasonSB_DROP_POLICY_CHANGE) {
			t.Fatalf("expected half-open FLOW_END(policy-change), got %+v", evs)
		}

		// Restore allow policy on slot 0 for subsequent subtests.
		loadCTGeneration(t, spec, &objs, 0, compAllow)
		_ = objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 0, GenSeq: 6})
	})

	t.Run("L1-CT-004b/icmp-echo-id-distinct-and-related", func(t *testing.T) {
		rsICMP := []classify.RuleSet{{
			ID: 0, InIf: 1, OutIf: 2,
			Rules: []classify.Rule{
				{Name: "allow-icmp-echo", Services: []classify.ServiceEntry{{Proto: classify.ProtoICMP, Ports: []classify.PortRange{{Min: 8, Max: 8}}}}, Action: classify.ActionAccept},
			},
		}}
		compICMP, err := classify.Compile(rsICMP)
		if err != nil {
			t.Fatalf("Compile rsICMP: %v", err)
		}
		loadCTGeneration(t, spec, &objs, 1, compICMP)
		_ = objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 1, GenSeq: 7})

		echo1 := buildEth(0x0800, buildIPv4(cli, srv, 1, 5, 0, buildICMPEcho(8, 0, 0x1111)))
		echo2 := buildEth(0x0800, buildIPv4(cli, srv, 1, 5, 0, buildICMPEcho(8, 0, 0x2222)))
		if runCT(t, &objs, 1, 2, echo1) != xdpPass || runCT(t, &objs, 1, 2, echo2) != xdpPass {
			t.Fatalf("expected both ICMP echo flows accepted")
		}
		k1 := ctharnessCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(0x1111), Dport: htons(8), Proto: 1}
		k2 := ctharnessCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(0x2222), Dport: htons(8), Proto: 1}
		var e1, e2 ctharnessCtPendingEntry
		if err := objs.CtPending.Lookup(k1, &e1); err != nil {
			t.Fatalf("missing CT entry for ICMP id 0x1111: %v", err)
		}
		if err := objs.CtPending.Lookup(k2, &e2); err != nil {
			t.Fatalf("missing CT entry for ICMP id 0x2222: %v", err)
		}
		// ICMP error referencing ICMP echo id 0x1111 matches RELATED; unknown id 0x9999 drops.
		innerOK := buildIPv4(cli, srv, 1, 5, 0, buildICMPEcho(8, 0, 0x1111))
		if ret := runCT(t, &objs, 2, 1, buildICMPError(rtr, cli, 3, 4, innerOK)); ret != xdpPass {
			t.Fatalf("ICMP error referencing echo id 0x1111: got %d, want XDP_PASS", ret)
		}
		innerMiss := buildIPv4(cli, srv, 1, 5, 0, buildICMPEcho(8, 0, 0x9999))
		if ret := runCT(t, &objs, 2, 1, buildICMPError(rtr, cli, 3, 4, innerMiss)); ret != xdpDrop {
			t.Fatalf("ICMP error referencing unknown echo id 0x9999: got %d, want XDP_DROP", ret)
		}

		// Restore allow policy on slot 0 for subsequent subtests.
		loadCTGeneration(t, spec, &objs, 0, compAllow)
		_ = objs.GenCtl.Put(uint32(0), ctharnessGenCtlVal{ActiveGen: 0, GenSeq: 8})
		_ = readAllRingbufEvents(t, rd)
	})

	t.Run("L1-CT-005/event-rate-limiting-token-bucket", func(t *testing.T) {
		// Flood one CPU with more denied packets than its token bucket holds. The
		// bucket is per CPU: if the scheduler moved this thread halfway, two
		// buckets would share the flood and nothing would be lost.
		const (
			packets      = 5000
			refillPerSec = 1000             // EV_TOKENS_PER_SEC
			burst        = 4 * refillPerSec // SB_EV_BURST
		)
		pinToOneCPU(t)
		// A zeroed bucket starts with a full burst at its first packet.
		if err := objs.EvRl.Put(uint32(0), make([]ctharnessEvRlVal, ebpf.MustPossibleCPU())); err != nil {
			t.Fatalf("reset ev_rl: %v", err)
		}
		_ = readAllRingbufEvents(t, rd)

		denied := buildEth(0x0800, buildIPv4(cli, srv, 17, 5, 0, buildUDP(55555, 9999, []byte("x"))))
		lostBefore := readMiscCounter(t, objs.CountersMisc, MiscEventsLost)
		start := time.Now()
		for range packets {
			if ret := runCT(t, &objs, 1, 2, denied); ret != xdpDrop {
				t.Fatalf("expected drop during flood")
			}
		}
		elapsed := time.Since(start)
		lost := readMiscCounter(t, objs.CountersMisc, MiscEventsLost) - lostBefore
		emitted := uint64(len(readAllRingbufEvents(t, rd)))
		t.Logf("rate-limiting under %d drops in %s: emitted=%d, events_lost_delta=%d", packets, elapsed, emitted, lost)

		if lost == 0 {
			t.Fatalf("no event was rate-limited in %d drops over %s", packets, elapsed)
		}
		if emitted+lost != packets {
			t.Fatalf("every drop must be emitted or counted as lost: %d + %d != %d", emitted, lost, packets)
		}
		refill := uint64(elapsed.Seconds() * refillPerSec)
		if emitted < burst || emitted > burst+refill {
			t.Fatalf("emitted %d events, want between %d (burst) and %d (burst + refill over %s)", emitted, burst, burst+refill, elapsed)
		}
	})

	t.Run("L1-CT-006/lazy-timeout-and-go-sweeper-flow-end", func(t *testing.T) {
		udpReq := buildEth(0x0800, buildIPv4(cli, srv, 17, 5, 0, buildUDP(53200, 53, []byte("sweep"))))
		if ret := runCT(t, &objs, 1, 2, udpReq); ret != xdpPass {
			t.Fatalf("UDP req: got %d", ret)
		}
		udpRep := buildEth(0x0800, buildIPv4(srv, cli, 17, 5, 0, buildUDP(53, 53200, []byte("a"))))
		if runCT(t, &objs, 2, 1, udpRep) != xdpPass || runCT(t, &objs, 1, 2, udpReq) != xdpPass {
			t.Fatalf("could not confirm the UDP Flow")
		}

		origKey := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(53200), Dport: htons(53), Proto: 17,
		}
		var oe ctharnessCtEntry
		if err := objs.CtMain.Lookup(origKey, &oe); err != nil {
			t.Fatalf("lookup udp flow: %v", err)
		}
		// Keep reply fresh while orig is backdated: sweeper must NOT reap an active reply-heavy flow.
		var pe ctharnessCtEntry
		if err := objs.CtMain.Lookup(oe.Peer, &pe); err != nil {
			t.Fatalf("lookup udp peer: %v", err)
		}
		nowNs := uint64(1000 * time.Second)
		oe.LastSeenNs = 1
		pe.LastSeenNs = nowNs - uint64(5*time.Second)
		if err := objs.CtMain.Put(origKey, oe); err != nil {
			t.Fatalf("backdate orig last_seen_ns: %v", err)
		}
		if err := objs.CtMain.Put(oe.Peer, pe); err != nil {
			t.Fatalf("refresh peer last_seen_ns: %v", err)
		}
		if _, err := SweepCTMain(objs.CtMain, nowNs, DefaultFlowTimeouts(), nil); err != nil {
			t.Fatalf("SweepCTMain (fresh peer): %v", err)
		}
		if err := objs.CtMain.Lookup(origKey, &oe); err != nil {
			t.Fatalf("sweeper reaped flow with fresh reply direction: %v", err)
		}

		// Now backdate both directions and run the Go sweeper.
		pe.LastSeenNs = 1
		if err := objs.CtMain.Put(oe.Peer, pe); err != nil {
			t.Fatalf("backdate peer last_seen_ns: %v", err)
		}

		var ended []FlowEndEvent
		reaped, err := SweepCTMain(objs.CtMain, nowNs, DefaultFlowTimeouts(), func(ev FlowEndEvent) {
			ended = append(ended, ev)
		})
		if err != nil {
			t.Fatalf("SweepCTMain: %v", err)
		}
		if reaped < 1 || len(ended) < 1 {
			t.Fatalf("expected >= 1 reaped flow with FLOW_END, got reaped=%d ended=%d", reaped, len(ended))
		}
		if ended[0].Reason != FlowEndReasonTimeout {
			t.Fatalf("FLOW_END reason = %d, want %d (timeout)", ended[0].Reason, FlowEndReasonTimeout)
		}
		if err := objs.CtMain.Lookup(origKey, &oe); err == nil {
			t.Fatalf("expected swept entry deleted from ct_main")
		}
	})
}
