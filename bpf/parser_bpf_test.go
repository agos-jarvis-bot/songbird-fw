//go:build bpf

package bpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	xdpDrop = 1
	xdpPass = 2

	parseActionOK          = 0
	parseActionPassthrough = 1
	parseActionDrop        = 2

	pktFlagPPPoE        = 1 << 0
	pktFlagFirstFrag    = 1 << 1
	pktFlagARP          = 1 << 2
	pktFlagDHCP         = 1 << 3
	pktFlagPPPoECtrl    = 1 << 4
	pktFlagNonFirstFrag = 1 << 5
)

// Packet builders (pure stdlib, no opaque binaries — Test Plan §8).

func buildEth(etherType uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(b[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(b[12:14], etherType)
	copy(b[14:], payload)
	return b
}

func buildVLAN(tpid, vid, innerProto uint16, payload []byte) []byte {
	v := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(v[0:2], vid&0x0FFF)
	binary.BigEndian.PutUint16(v[2:4], innerProto)
	copy(v[4:], payload)
	return buildEth(tpid, v)
}

func wrapVLAN(tpid, vid uint16, innerFrame []byte) []byte {
	// Insert a 4-byte VLAN tag right after the 12-byte MAC addresses.
	out := make([]byte, len(innerFrame)+4)
	copy(out[0:12], innerFrame[0:12])
	binary.BigEndian.PutUint16(out[12:14], tpid)
	binary.BigEndian.PutUint16(out[14:16], vid&0x0FFF)
	copy(out[16:], innerFrame[12:])
	return out
}

func buildPPPoESession(sid, pppProto uint16, payload []byte) []byte {
	p := make([]byte, 8+len(payload))
	p[0] = 0x11 // version 1, type 1
	p[1] = 0x00 // session data
	binary.BigEndian.PutUint16(p[2:4], sid)
	binary.BigEndian.PutUint16(p[4:6], uint16(2+len(payload))) // #nosec G115 -- test fixture < 1500 B
	binary.BigEndian.PutUint16(p[6:8], pppProto)
	copy(p[8:], payload)
	return buildEth(0x8864, p)
}

func buildIPv4(src, dst [4]byte, proto uint8, ihl uint8, fragOff uint16, l4 []byte) []byte {
	hdrLen := int(ihl) * 4
	totLen := hdrLen + len(l4)
	b := make([]byte, totLen)
	b[0] = (4 << 4) | (ihl & 0x0F)
	binary.BigEndian.PutUint16(b[2:4], uint16(totLen)) // #nosec G115 -- test fixture < 1500 B
	binary.BigEndian.PutUint16(b[6:8], fragOff)
	b[8] = 64
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	// Fill any IP options (IHL > 5) with NOP (0x01).
	for i := 20; i < hdrLen; i++ {
		b[i] = 1
	}
	copy(b[hdrLen:], l4)
	return b
}

func buildTCP(sport, dport uint16, flags uint8) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	b[12] = 5 << 4 // doff = 5 (20 B)
	b[13] = flags
	return b
}

func buildUDP(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b))) // #nosec G115 -- test fixture < 1500 B
	copy(b[8:], payload)
	return b
}

func buildICMPEcho(typ, code uint8, id uint16) []byte {
	b := make([]byte, 8)
	b[0] = typ
	b[1] = code
	binary.BigEndian.PutUint16(b[4:6], id)
	return b
}

func buildIPv6() []byte {
	b := make([]byte, 40)
	b[0] = 6 << 4
	b[6] = 59 // No Next Header
	b[7] = 64
	return buildEth(0x86DD, b)
}

func mappedIPv4(a, b, c, d byte) [16]uint8 {
	return [16]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d}
}

func ntohs(v uint16) uint16 {
	return (v>>8)&0xff | (v&0xff)<<8
}

func readDropCounter(t *testing.T, m *ebpf.Map, reason songbirdDropReason) uint64 {
	t.Helper()
	var perCPU []uint64
	key := uint32(reason)
	if err := m.Lookup(key, &perCPU); err != nil {
		t.Fatalf("lookup counters_drop[%d]: %v", reason, err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum
}

func runBoth(t *testing.T, prod *songbirdObjects, harness *parseharnessObjects, pkt []byte) (uint32, parseharnessSbParsedPkt) {
	t.Helper()
	// XDP BPF_PROG_TEST_RUN requires at least 14 bytes; pad only if < 14 is not tested.
	resProd, err := prod.SbXdpEntry.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("sb_xdp_entry Run failed: %v", err)
	}
	resH, err := harness.SbParseHarness.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("sb_parse_harness Run failed: %v", err)
	}
	var parsed parseharnessSbParsedPkt
	if err := harness.LastParsed.Lookup(uint32(0), &parsed); err != nil {
		t.Fatalf("lookup last_parsed: %v", err)
	}
	// After a successful parse the verdict of sb_xdp_entry depends on routes and
	// Policies, which are not the subject here.
	if parsed.Action != parseActionOK && resProd != resH {
		t.Errorf("verdict mismatch: sb_xdp_entry=%d, sb_parse_harness=%d", resProd, resH)
	}
	return resH, parsed
}

// TestSuiteS2Parser runs Test Plan §6 suite S2 (L1-PARSE) via BPF_PROG_TEST_RUN.
// Verifies-part: R-001.2, R-053, R-057
func TestSuiteS2Parser(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	var prod songbirdObjects
	if err := loadSongbirdObjects(&prod, nil); err != nil {
		t.Fatalf("loadSongbirdObjects: %v", err)
	}
	defer func() { _ = prod.Close() }()
	// BPF_PROG_TEST_RUN packets arrive on the loopback device, ifindex 1. An
	// unknown Interface would drop them before the parser's answer counts.
	if err := prod.IfLogical.Put(songbirdIfLogicalKey{PhysIfindex: 1}, uint16(1)); err != nil {
		t.Fatalf("register loopback: %v", err)
	}

	var harness parseharnessObjects
	if err := loadParseharnessObjects(&harness, nil); err != nil {
		t.Fatalf("loadParseharnessObjects: %v", err)
	}
	defer func() { _ = harness.Close() }()

	src := [4]byte{10, 0, 1, 10}
	dst := [4]byte{192, 0, 2, 50}
	wantSrc := mappedIPv4(10, 0, 1, 10)
	wantDst := mappedIPv4(192, 0, 2, 50)

	t.Run("L1-PARSE-001/ipv4-tcp-udp-icmp-and-128bit-normalisation", func(t *testing.T) {
		tcpPkt := buildEth(0x0800, buildIPv4(src, dst, 6, 5, 0, buildTCP(51234, 443, 0x02)))
		act, p := runBoth(t, &prod, &harness, tcpPkt)
		if act != xdpPass || p.Action != parseActionOK {
			t.Fatalf("TCP: act=%d action=%d reason=%d", act, p.Action, p.DropReason)
		}
		if p.Saddr != wantSrc || p.Daddr != wantDst {
			t.Errorf("normalised addr mismatch: got %v -> %v", netip.AddrFrom16(p.Saddr), netip.AddrFrom16(p.Daddr))
		}
		if gotSP := ntohs(p.Sport); gotSP != 51234 {
			t.Errorf("sport = %d, want 51234", gotSP)
		}
		gotDP := ntohs(p.Dport)
		if gotDP != 443 || p.Proto != 6 || p.TcpFlags != 0x02 || p.Ihl != 5 {
			t.Errorf("TCP fields mismatch: dport=%d proto=%d flags=%#x ihl=%d", gotDP, p.Proto, p.TcpFlags, p.Ihl)
		}

		udpPkt := buildEth(0x0800, buildIPv4(src, dst, 17, 5, 0, buildUDP(53000, 53, []byte("dns"))))
		act, p = runBoth(t, &prod, &harness, udpPkt)
		if act != xdpPass || p.Action != parseActionOK || p.Proto != 17 {
			t.Fatalf("UDP: act=%d action=%d proto=%d", act, p.Action, p.Proto)
		}
		if got := (p.Dport>>8)&0xff | (p.Dport&0xff)<<8; got != 53 {
			t.Errorf("UDP dport = %d, want 53", got)
		}

		icmpPkt := buildEth(0x0800, buildIPv4(src, dst, 1, 5, 0, buildICMPEcho(8, 0, 0x1234)))
		act, p = runBoth(t, &prod, &harness, icmpPkt)
		if act != xdpPass || p.Action != parseActionOK || p.Proto != 1 || p.IcmpType != 8 || p.IcmpCode != 0 || ntohs(p.Sport) != 0x1234 || ntohs(p.Dport) != 8<<8 {
			t.Fatalf("ICMP: act=%d action=%d proto=%d type=%d code=%d sport=%#x dport=%d", act, p.Action, p.Proto, p.IcmpType, p.IcmpCode, ntohs(p.Sport), ntohs(p.Dport))
		}
	})

	t.Run("L1-PARSE-011/sctp-ports-and-icmp-code", func(t *testing.T) {
		sctp := append([]byte{0x13, 0x88, 0x13, 0xc4}, make([]byte, 8)...) // 5000 -> 5060
		act, p := runBoth(t, &prod, &harness, buildEth(0x0800, buildIPv4(src, dst, 132, 5, 0, sctp)))
		if act != xdpPass || p.Proto != 132 || ntohs(p.Sport) != 5000 || ntohs(p.Dport) != 5060 {
			t.Errorf("SCTP: act=%d proto=%d sport=%d dport=%d", act, p.Proto, ntohs(p.Sport), ntohs(p.Dport))
		}
		act, p = runBoth(t, &prod, &harness, buildEth(0x0800, buildIPv4(src, dst, 132, 5, 0, sctp[:11])))
		if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_MALFORMED) {
			t.Errorf("SCTP header of 11 bytes: act=%d reason=%d, want malformed", act, p.DropReason)
		}
		_, p = runBoth(t, &prod, &harness, buildEth(0x0800, buildIPv4(src, dst, 1, 5, 0, buildICMPEcho(3, 4, 0))))
		if ntohs(p.Dport) != 3<<8|4 || p.Sport != 0 {
			t.Errorf("ICMP 3/4: sport=%d dport=%#x, want 0 and 0x304", ntohs(p.Sport), ntohs(p.Dport))
		}
	})

	// Ethernet frames have at least 60 bytes. What follows the IP packet is padding: it
	// must not complete a header that is too short.
	t.Run("L1-PARSE-012/padding-is-not-a-header", func(t *testing.T) {
		tcpOptions := append(buildTCP(51234, 443, 0x02), 1, 1, 1, 1)
		tcpOptions[12] = 6 << 4 // header of 24 bytes
		for _, c := range []struct {
			name   string
			proto  uint8
			header []byte
		}{
			{"TCP", 6, buildTCP(51234, 443, 0x02)},
			{"TCP with options", 6, tcpOptions},
			{"UDP", 17, buildUDP(53000, 53, nil)},
			{"SCTP", 132, append([]byte{0x13, 0x88, 0x13, 0xc4}, make([]byte, 8)...)},
			{"ICMP", 1, buildICMPEcho(8, 0, 7)},
		} {
			for n := range len(c.header) + 1 {
				frame := buildEth(0x0800, buildIPv4(src, dst, c.proto, 5, 0, c.header[:n]))
				frame = append(frame, c.header[n:]...)
				frame = append(frame, make([]byte, max(0, 60-len(frame)))...)
				act, p := runBoth(t, &prod, &harness, frame)
				if n == len(c.header) {
					if act != xdpPass || p.Action != parseActionOK {
						t.Errorf("%s, whole header: act=%d reason=%d, want accepted", c.name, act, p.DropReason)
					}
				} else if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_MALFORMED) {
					t.Errorf("%s, %d of %d bytes: act=%d reason=%d, want malformed", c.name, n, len(c.header), act, p.DropReason)
				}
			}
		}
	})

	t.Run("L1-PARSE-002/vlan-single-and-double-tag", func(t *testing.T) {
		ipPayload := buildIPv4(src, dst, 6, 5, 0, buildTCP(12345, 80, 0x02))
		single := buildVLAN(0x8100, 100, 0x0800, ipPayload)
		act, p := runBoth(t, &prod, &harness, single)
		if act != xdpPass || p.VlanCount != 1 || p.VlanIds[0] != 100 || p.Saddr != wantSrc {
			t.Fatalf("single VLAN: act=%d count=%d ids=%v", act, p.VlanCount, p.VlanIds)
		}

		qinq := wrapVLAN(0x88A8, 200, single)
		act, p = runBoth(t, &prod, &harness, qinq)
		if act != xdpPass || p.VlanCount != 2 || p.VlanIds[0] != 200 || p.VlanIds[1] != 100 {
			t.Fatalf("QinQ VLAN: act=%d count=%d ids=%v", act, p.VlanCount, p.VlanIds)
		}
	})

	t.Run("L1-PARSE-003/triple-vlan-dropped-malformed", func(t *testing.T) {
		ipPayload := buildIPv4(src, dst, 6, 5, 0, buildTCP(12345, 80, 0x02))
		triple := wrapVLAN(0x8100, 300, wrapVLAN(0x88A8, 200, buildVLAN(0x8100, 100, 0x0800, ipPayload)))
		before := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_MALFORMED)
		act, p := runBoth(t, &prod, &harness, triple)
		after := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_MALFORMED)
		if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_MALFORMED) || after != before+1 {
			t.Fatalf("triple VLAN: act=%d reason=%d counter=%d->%d", act, p.DropReason, before, after)
		}
	})

	t.Run("L1-PARSE-004/pppoe-session-and-control", func(t *testing.T) {
		ipPayload := buildIPv4(src, dst, 17, 5, 0, buildUDP(40000, 443, []byte("quic")))
		pkt := buildPPPoESession(0x1234, 0x0021, ipPayload)
		act, p := runBoth(t, &prod, &harness, pkt)
		if act != xdpPass || p.Action != parseActionOK || p.Flags&pktFlagPPPoE == 0 || p.PppoeSessionId != 0x1234 || p.Daddr != wantDst {
			t.Fatalf("PPPoE IPv4: act=%d flags=%#x sid=%#x", act, p.Flags, p.PppoeSessionId)
		}

		// PPPoE carrying IPv6 -> dropped with ipv6-unsupported (R-057).
		before := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_IPV6UNSUPPORTED)
		v6pppoe := buildPPPoESession(0x1234, 0x0057, make([]byte, 40))
		act, p = runBoth(t, &prod, &harness, v6pppoe)
		after := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_IPV6UNSUPPORTED)
		if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_IPV6UNSUPPORTED) || after != before+1 {
			t.Fatalf("PPPoE IPv6: act=%d reason=%d counter=%d->%d", act, p.DropReason, before, after)
		}

		// PPPoE Discovery & LCP control -> passthrough.
		disc := buildEth(0x8863, make([]byte, 16))
		act, p = runBoth(t, &prod, &harness, disc)
		if act != xdpPass || p.Action != parseActionPassthrough || p.Flags&pktFlagPPPoECtrl == 0 {
			t.Fatalf("PPPoE discovery: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}
		lcp := buildPPPoESession(0x1234, 0xC021, make([]byte, 12))
		act, p = runBoth(t, &prod, &harness, lcp)
		if act != xdpPass || p.Action != parseActionPassthrough || p.Flags&pktFlagPPPoECtrl == 0 {
			t.Fatalf("PPPoE LCP: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}
	})

	t.Run("L1-PARSE-005/ipv4-options-ihl-gt-5", func(t *testing.T) {
		pkt := buildEth(0x0800, buildIPv4(src, dst, 6, 7, 0, buildTCP(22222, 22, 0x02)))
		act, p := runBoth(t, &prod, &harness, pkt)
		gotDP := (p.Dport>>8)&0xff | (p.Dport&0xff)<<8
		if act != xdpPass || p.Action != parseActionOK || p.Ihl != 7 || gotDP != 22 {
			t.Fatalf("IHL>5: act=%d ihl=%d dport=%d", act, p.Ihl, gotDP)
		}
	})

	t.Run("L1-PARSE-006/ipv4-non-initial-fragment-dropped", func(t *testing.T) {
		// Fragment offset = 185 (non-initial fragment, R-053 / ADR-0005).
		// Forwarded (non-local dst) fragments are dropped by sb_xdp_entry.
		pkt := buildEth(0x0800, buildIPv4(src, dst, 17, 5, 185, make([]byte, 32)))
		before := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_FRAGMENT_DROPPED)
		act, p := runBoth(t, &prod, &harness, pkt)
		after := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_FRAGMENT_DROPPED)
		if act != xdpDrop || p.Flags&pktFlagNonFirstFrag == 0 || p.DropReason != uint16(songbirdDropReasonSB_DROP_FRAGMENT_DROPPED) || after != before+1 {
			t.Fatalf("non-initial frag: act=%d flags=%#x reason=%d counter=%d->%d", act, p.Flags, p.DropReason, before, after)
		}
	})

	t.Run("L1-PARSE-007/ipv4-initial-fragment-accepted", func(t *testing.T) {
		// MF=1 (0x2000), offset=0 -> initial fragment carries L4 header.
		pkt := buildEth(0x0800, buildIPv4(src, dst, 17, 5, 0x2000, buildUDP(5000, 5001, make([]byte, 24))))
		act, p := runBoth(t, &prod, &harness, pkt)
		if act != xdpPass || p.Action != parseActionOK || p.Flags&pktFlagFirstFrag == 0 {
			t.Fatalf("initial frag: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}
	})

	t.Run("L1-PARSE-008/ipv6-dropped-and-counted", func(t *testing.T) {
		for _, pkt := range [][]byte{buildIPv6(), wrapVLAN(0x8100, 10, buildIPv6())} {
			before := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_IPV6UNSUPPORTED)
			act, p := runBoth(t, &prod, &harness, pkt)
			after := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_IPV6UNSUPPORTED)
			if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_IPV6UNSUPPORTED) || after != before+1 {
				t.Fatalf("IPv6: act=%d reason=%d counter=%d->%d", act, p.DropReason, before, after)
			}
		}
	})

	t.Run("L1-PARSE-009/arp-and-dhcp-passthrough", func(t *testing.T) {
		arp := buildEth(0x0806, make([]byte, 28))
		act, p := runBoth(t, &prod, &harness, arp)
		if act != xdpPass || p.Action != parseActionPassthrough || p.Flags&pktFlagARP == 0 {
			t.Fatalf("ARP: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}

		dhcpReq := buildEth(0x0800, buildIPv4([4]byte{0, 0, 0, 0}, [4]byte{255, 255, 255, 255}, 17, 5, 0, buildUDP(68, 67, make([]byte, 16))))
		act, p = runBoth(t, &prod, &harness, dhcpReq)
		if act != xdpPass || p.Action != parseActionOK || p.Flags&pktFlagDHCP == 0 {
			t.Fatalf("DHCP req: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}

		dhcpRep := buildEth(0x0800, buildIPv4(src, dst, 17, 5, 0, buildUDP(67, 68, make([]byte, 16))))
		act, p = runBoth(t, &prod, &harness, dhcpRep)
		if act != xdpPass || p.Action != parseActionOK || p.Flags&pktFlagDHCP == 0 {
			t.Fatalf("DHCP rep: act=%d action=%d flags=%#x", act, p.Action, p.Flags)
		}
	})

	t.Run("L1-PARSE-010/malformed-packets-dropped", func(t *testing.T) {
		badIPv4Ver := buildEth(0x0800, make([]byte, 20))
		badIPv4Ver[14] = (6 << 4) | 5 // version 6 inside EtherType 0x0800

		badIHL := buildEth(0x0800, make([]byte, 20))
		badIHL[14] = (4 << 4) | 3 // IHL < 5

		truncOpts := buildEth(0x0800, make([]byte, 24))
		truncOpts[14] = (4 << 4) | 8 // claims 32 B header, only 24 B present
		binary.BigEndian.PutUint16(truncOpts[16:18], 32)

		badTotLen := buildEth(0x0800, make([]byte, 28))
		badTotLen[14] = (4 << 4) | 5
		binary.BigEndian.PutUint16(badTotLen[16:18], 12) // tot_len < 20

		truncTCP := buildEth(0x0800, buildIPv4(src, dst, 6, 5, 0, make([]byte, 10)))

		badTCPDoff := buildEth(0x0800, buildIPv4(src, dst, 6, 5, 0, make([]byte, 20))) // doff == 0

		badUDPLen := buildEth(0x0800, buildIPv4(src, dst, 17, 5, 0, make([]byte, 8))) // udp len == 0

		truncICMP := buildEth(0x0800, buildIPv4(src, dst, 1, 5, 0, make([]byte, 4)))

		badPPPoE := buildEth(0x8864, make([]byte, 16)) // ver_type == 0x00

		unknownEther := buildEth(0x9999, make([]byte, 16))

		cases := []struct {
			name string
			pkt  []byte
		}{
			{"bad-ipv4-version", badIPv4Ver},
			{"bad-ihl", badIHL},
			{"truncated-ip-options", truncOpts},
			{"tot-len-lt-ihl", badTotLen},
			{"truncated-tcp", truncTCP},
			{"bad-tcp-doff", badTCPDoff},
			{"bad-udp-len", badUDPLen},
			{"truncated-icmp", truncICMP},
			{"bad-pppoe-header", badPPPoE},
			{"unknown-ethertype", unknownEther},
		}

		for _, tc := range cases {
			before := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_MALFORMED)
			act, p := runBoth(t, &prod, &harness, tc.pkt)
			after := readDropCounter(t, prod.CountersDrop, songbirdDropReasonSB_DROP_MALFORMED)
			if act != xdpDrop || p.DropReason != uint16(songbirdDropReasonSB_DROP_MALFORMED) || after != before+1 {
				t.Errorf("%s: act=%d reason=%d counter=%d->%d", tc.name, act, p.DropReason, before, after)
			}
		}
	})
}
