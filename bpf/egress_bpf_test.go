//go:build bpf

package bpf

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

// egressBench runs sb_tc_egress alone. The packet leaves through the loopback device
// (ifindex 1, Interface 2); it arrived on ifindex 7 (Interface 1) unless iif says
// something else.
type egressBench struct {
	t  *testing.T
	dp *Dataplane
}

func (b *egressBench) run(iif uint32, frame []byte) uint32 {
	b.t.Helper()
	var ctx [48]uint32 // struct __sk_buff
	ctx[9] = iif       // ingress_ifindex
	ret, err := b.dp.objs.SbTcEgress.Run(&ebpf.RunOptions{Data: frame, Context: ctx})
	if err != nil {
		b.t.Fatalf("run: %v", err)
	}
	return ret
}

// flow writes both entries of a Flow from benchClient to benchServer.
func (b *egressBench) flow(m *ebpf.Map, proto uint8, sport, dport, inIf, outIf uint16) {
	b.t.Helper()
	orig := songbirdCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(sport), Dport: htons(dport), Proto: proto}
	reply := songbirdCtKey{Saddr: orig.Daddr, Daddr: orig.Saddr, Sport: orig.Dport, Dport: orig.Sport, Proto: proto}
	for _, e := range []struct {
		key songbirdCtKey
		val songbirdCtEntry
	}{{orig, songbirdCtEntry{InIf: inIf, OutIf: outIf, Peer: reply}}, {reply, songbirdCtEntry{InIf: outIf, OutIf: inIf, Flags: CTFlagReply, Peer: orig}}} {
		var err error
		if m == b.dp.objs.CtPending {
			err = m.Put(e.key, songbirdCtPendingEntry{E: e.val})
		} else {
			err = m.Put(e.key, e.val)
		}
		if err != nil {
			b.t.Fatalf("put entry: %v", err)
		}
	}
}

func newEgressBench(t *testing.T) *egressBench {
	t.Helper()
	dp, err := Load(Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	b := &egressBench{t: t, dp: dp}
	for k, lid := range map[songbirdIfLogicalKey]uint16{{PhysIfindex: 7}: 1, {PhysIfindex: 1}: 2, {PhysIfindex: 8}: 3, {PhysIfindex: 1, VlanId: 100}: 4} {
		if err := b.dp.objs.IfLogical.Put(k, lid); err != nil {
			t.Fatalf("put if_logical: %v", err)
		}
	}
	b.flow(b.dp.objs.CtMain, 6, 50000, 443, 1, 2)
	b.flow(b.dp.objs.CtPending, 17, 50001, 53, 1, 2)
	b.flow(b.dp.objs.CtMain, 6, 50002, 443, 1, 3) // accepted for Interface 3
	b.flow(b.dp.objs.CtMain, 6, 50003, 443, 1, 4) // accepted for the VLAN of the loopback device
	b.flow(b.dp.objs.CtMain, 6, 443, 50004, 2, 1) // opened by the other side
	return b
}

// TestSuiteS4EgressCheck covers the single decisions of the check on the way out.
// Verifies-part: R-033, R-045
func TestSuiteS4EgressCheck(t *testing.T) {
	const pass, drop = 0, 2 // TC_ACT_OK, TC_ACT_SHOT
	b := newEgressBench(t)
	tcp := func(sport uint16) []byte { return buildTCPSeq(sport, 443, tcpACK, 1, 1) }
	ipv4 := func(proto uint8, l4 []byte) []byte { return buildIPv4(benchClient, benchServer, proto, 5, 0, l4) }
	eth := func(ip []byte) []byte { return buildEth(0x0800, ip) }
	fragment := buildIPv4(benchClient, benchServer, 17, 5, 185, make([]byte, 64))
	// An error about a packet from benchClient goes back to him. In the Flow of port
	// 50004 he is behind Interface 2, in all others behind Interface 1.
	about := func(sport, dport uint16) []byte {
		return buildIPv4(benchClient, benchServer, 6, 5, 0, buildTCP(sport, dport, tcpACK))
	}

	for _, c := range []struct {
		name  string
		iif   uint32
		frame []byte
		want  uint32
	}{
		{"L1-EGR-001/accepted", 7, eth(ipv4(6, tcp(50000))), pass},
		{"L1-EGR-002/accepted-not-confirmed-yet", 7, eth(ipv4(17, buildUDP(50001, 53, []byte("q")))), pass},
		{"L1-EGR-003/ip-options", 7, eth(buildIPv4(benchClient, benchServer, 6, 8, 0, tcp(50000))), pass},
		{"L1-EGR-004/sent-by-the-firewall", 0, eth(ipv4(6, tcp(1))), pass},
		{"L1-EGR-005/vlan-tag-in-the-packet", 7, buildVLAN(0x8100, 100, 0x0800, ipv4(6, tcp(50003))), pass},
		{"L1-EGR-006/fragment-made-by-the-kernel", 7, eth(fragment), pass},

		{"L1-EGR-010/no-flow", 7, eth(ipv4(6, tcp(1))), drop},
		{"L1-EGR-011/arrived-on-another-interface", 8, eth(ipv4(6, tcp(50000))), drop},
		{"L1-EGR-012/arrived-on-an-unknown-interface", 9, eth(ipv4(6, tcp(50000))), drop},
		{"L1-EGR-013/leaves-through-another-interface", 7, eth(ipv4(6, tcp(50002))), drop},
		{"L1-EGR-014/leaves-through-another-vlan", 7, buildVLAN(0x8100, 100, 0x0800, ipv4(6, tcp(50000))), drop},
		{"L1-EGR-015/leaves-without-its-vlan", 7, eth(ipv4(6, tcp(50003))), drop},
		{"L1-EGR-016/leaves-through-an-unknown-vlan", 7, buildVLAN(0x8100, 101, 0x0800, ipv4(6, tcp(50003))), drop},
		{"L1-EGR-017/two-vlan-tags", 7, wrapVLAN(0x88a8, 100, buildVLAN(0x8100, 100, 0x0800, ipv4(6, tcp(50003)))), drop},
		{"L1-EGR-018/fragment-from-an-unknown-interface", 9, eth(fragment), drop},
		{"L1-EGR-019/ipv6", 7, buildEth(0x86dd, make([]byte, 60)), drop},
		{"L1-EGR-020/forwarded-arp", 7, buildEth(0x0806, make([]byte, 46)), drop},
		{"L1-EGR-021/header-cut-off", 7, eth(ipv4(6, tcp(50000))[:22]), drop},

		{"L1-EGR-030/icmp-error-about-a-flow", 7, buildICMPError(benchRouter, benchClient, 3, 1, about(443, 50004)), pass},
		{"L1-EGR-031/icmp-error-from-any-interface", 8, buildICMPError(benchRouter, benchClient, 11, 0, about(443, 50004)), pass},
		{"L1-EGR-032/icmp-error-to-another-host", 7, buildICMPError(benchRouter, benchRouter, 3, 1, about(443, 50004)), drop},
		{"L1-EGR-033/icmp-error-through-another-interface", 7, buildICMPError(benchRouter, benchClient, 3, 1, about(50000, 443)), drop},
		{"L1-EGR-034/icmp-error-about-nothing", 7, buildICMPError(benchRouter, benchClient, 3, 1, about(1, 2)), drop},
		{"L1-EGR-035/ping-that-looks-like-an-error", 7, buildICMPError(benchRouter, benchClient, 8, 0, about(443, 50004)), drop},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := b.run(c.iif, c.frame); got != c.want {
				t.Errorf("got %d, want %d (0 = pass, 2 = drop)", got, c.want)
			}
		})
	}

	client := songbirdCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(50000), Dport: htons(443), Proto: 6}
	server := songbirdCtKey{Saddr: client.Daddr, Daddr: client.Saddr, Sport: client.Dport, Dport: client.Sport, Proto: 6}
	t.Run("L1-EGR-040/entry-of-the-other-direction-is-missing", func(t *testing.T) {
		b := newEgressBench(t)
		if err := b.dp.objs.CtMain.Delete(server); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if got := b.run(7, eth(ipv4(6, tcp(50000)))); got != pass {
			t.Errorf("got %d, want pass: the entry of this direction knows both Interfaces", got)
		}
	})

	t.Run("L1-EGR-046/older-flow-with-the-same-ports-on-another-interface", func(t *testing.T) {
		// XDP has accepted the new Flow 1 -> 2, which is still pending. ct_main holds
		// an older one 1 -> 3.
		b := newEgressBench(t)
		b.flow(b.dp.objs.CtMain, 17, 50010, 53, 1, 3)
		packet := eth(ipv4(17, buildUDP(50010, 53, []byte("q"))))
		if got := b.run(7, packet); got != drop {
			t.Errorf("before the new Flow: got %d, want drop", got)
		}
		b.flow(b.dp.objs.CtPending, 17, 50010, 53, 1, 2)
		if got := b.run(7, packet); got != pass {
			t.Errorf("got %d, want pass", got)
		}
	})

	// XDP normally asks new Policies before the packet comes here. It does not on a
	// card where it is missing.
	for _, c := range []struct {
		name  string
		outIf uint16 // Interface that the new Policies permit
		frame []byte
		want  uint32
	}{
		{"L1-EGR-041/new-policies-permit-the-flow", 2, eth(ipv4(6, tcp(50000))), pass},
		{"L1-EGR-042/new-policies-forbid-the-flow", 3, eth(ipv4(6, tcp(50000))), drop},
		{"L1-EGR-044/new-policies-permit-a-pending-flow", 2, eth(ipv4(17, buildUDP(50001, 53, []byte("q")))), pass},
		{"L1-EGR-045/new-policies-forbid-a-pending-flow", 3, eth(ipv4(17, buildUDP(50001, 53, []byte("q")))), drop},
		{"L1-EGR-043/new-policies-forbid-the-flow-of-an-icmp-error", 3, buildICMPError(benchRouter, benchServer, 3, 1, buildIPv4(benchServer, benchClient, 6, 5, 0, buildTCP(443, 50000, tcpACK))), drop},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newEgressBench(t)
			if c.want == drop { // the same packet passes under the old Policies
				if got := b.run(7, c.frame); got != pass {
					t.Fatalf("before the change: got %d, want pass", got)
				}
			}
			comp, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: 1, OutIf: c.outIf, Rules: []classify.Rule{{Action: classify.ActionAccept}}}})
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if err := b.dp.LoadGeneration(1, comp); err != nil {
				t.Fatalf("LoadGeneration: %v", err)
			}
			if err := b.dp.SetActiveGen(1); err != nil {
				t.Fatalf("SetActiveGen: %v", err)
			}
			if got := b.run(7, c.frame); got != c.want {
				t.Errorf("got %d, want %d (0 = pass, 2 = drop)", got, c.want)
			}
			for _, k := range []songbirdCtKey{client, server} {
				var e songbirdCtPendingEntry
				var err error
				if strings.Contains(c.name, "pending") {
					k.Proto = 17
					if k.Sport == client.Sport {
						k.Sport, k.Dport = htons(50001), htons(53)
					} else {
						k.Sport, k.Dport = htons(53), htons(50001)
					}
					err = b.dp.objs.CtPending.Lookup(k, &e)
				} else {
					err = b.dp.objs.CtMain.Lookup(k, &e.E)
				}
				if c.want == pass && (err != nil || e.E.PolicyGen != 1) {
					t.Errorf("entry: %v, generation %d, want 1", err, e.E.PolicyGen)
				}
				if c.want == drop && err == nil {
					t.Errorf("the Flow is still in the table")
				}
			}
		})
	}
}
