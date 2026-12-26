//go:build bpf

package bpf

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

const (
	tcpFIN uint8 = 0x01
	tcpSYN uint8 = 0x02
	tcpRST uint8 = 0x04
	tcpACK uint8 = 0x10

	// Small tables, so that a flood of a few thousand Flows really overflows them.
	testCTEntries = 4096
	testFloodSize = 2 * testCTEntries
)

func buildTCPSeq(sport, dport uint16, flags uint8, seq, ack uint32) []byte {
	b := buildTCP(sport, dport, flags)
	binary.BigEndian.PutUint32(b[4:8], seq)
	binary.BigEndian.PutUint32(b[8:12], ack)
	return b
}

// ctBench is one conntrack harness with small tables and the policy
// "TCP 443, UDP 53 and ICMP echo from interface 1 to interface 2".
type ctBench struct {
	t    *testing.T
	spec *ebpf.CollectionSpec
	objs ctharnessObjects
	comp *classify.Compiled // the policy above
	rd   *ringbuf.Reader
}

var (
	benchClient = [4]byte{10, 0, 1, 10}
	benchServer = [4]byte{192, 0, 2, 50}
	benchRouter = [4]byte{198, 51, 100, 1}
)

func newCTBench(t *testing.T) *ctBench {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	spec, err := loadCtharness()
	if err != nil {
		t.Fatalf("loadCtharness: %v", err)
	}
	for _, name := range []string{"ct_main", "ct_pending"} {
		spec.Maps[name].MaxEntries = testCTEntries
	}
	b := &ctBench{t: t, spec: spec}
	if err := spec.LoadAndAssign(&b.objs, nil); err != nil {
		t.Fatalf("load ctharness: %v", err)
	}
	t.Cleanup(func() { _ = b.objs.Close() })
	b.rd, err = ringbuf.NewReader(b.objs.Events)
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = b.rd.Close() })

	comp, err := classify.Compile([]classify.RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []classify.Rule{
			{Name: "https", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 443, Max: 443}}}}, Action: classify.ActionAccept},
			{Name: "dns", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 53, Max: 53}}}}, Action: classify.ActionAccept},
			{Name: "echo", Services: []classify.ServiceEntry{{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(8)}}}, Action: classify.ActionAccept},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	b.comp = comp
	b.activate(1, comp)
	return b
}

// activate puts comp into effect as generation seq; the bench starts with 1.
func (b *ctBench) activate(seq uint32, comp *classify.Compiled) {
	b.t.Helper()
	activateCT(b.t, b.spec, &b.objs, seq, comp)
}

// out and in send one packet from the client side and from the server side.
func (b *ctBench) out(src [4]byte, proto uint8, l4 []byte) uint32 {
	b.t.Helper()
	return runCT(b.t, &b.objs, 1, 2, buildEth(0x0800, buildIPv4(src, benchServer, proto, 5, 0, l4)))
}

func (b *ctBench) in(dst [4]byte, proto uint8, l4 []byte) uint32 {
	b.t.Helper()
	return runCT(b.t, &b.objs, 2, 1, buildEth(0x0800, buildIPv4(benchServer, dst, proto, 5, 0, l4)))
}

// wrongSide sends a packet with the address of the server that arrives on the
// interface of the clients.
func (b *ctBench) wrongSide(dst [4]byte, proto uint8, l4 []byte) uint32 {
	b.t.Helper()
	return runCT(b.t, &b.objs, 1, 1, buildEth(0x0800, buildIPv4(benchServer, dst, proto, 5, 0, l4)))
}

func (b *ctBench) want(what string, got, want uint32) {
	b.t.Helper()
	if got != want {
		b.t.Fatalf("%s: got %d, want %d (1 = drop, 2 = pass)", what, got, want)
	}
}

func (b *ctBench) mainEntries() int {
	b.t.Helper()
	return b.count(b.objs.CtMain)
}

func (b *ctBench) count(m *ebpf.Map) int {
	b.t.Helper()
	var k ctharnessCtKey
	var v []byte
	n := 0
	it := m.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		b.t.Fatalf("iterate %s: %v", m, err)
	}
	return n
}

// establish completes a TCP handshake from benchClient.
func (b *ctBench) establish(sport uint16) {
	b.t.Helper()
	b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
	b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
	b.want("ACK", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001)), xdpPass)
}

func (b *ctBench) data(sport uint16) uint32 {
	b.t.Helper()
	return b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001))
}

func spoofed(i int) ([4]byte, uint16) {
	return [4]byte{10, 9, byte(i >> 8), byte(i)}, uint16(1024 + i%60000) // #nosec G115 -- small test index
}

// TestSuiteS4PendingFlows checks which Flows may enter the main conntrack
// table, and that a flood of the others cannot evict them (ADR-0022).
// Verifies-part: R-045, R-045.1, R-045.2, R-026
func TestSuiteS4PendingFlows(t *testing.T) {
	floods := []struct {
		name string
		send func(b *ctBench, src [4]byte, sport uint16)
	}{
		{"L1-CT-010/flood-of-answered-syns", func(b *ctBench, src [4]byte, sport uint16) {
			b.want("SYN", b.out(src, 6, buildTCPSeq(sport, 443, tcpSYN, 1, 0)), xdpPass)
			b.want("SYN-ACK", b.in(src, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 0xdeadbeef, 2)), xdpPass)
		}},
		{"L1-CT-011/flood-of-syns-with-a-blind-ack", func(b *ctBench, src [4]byte, sport uint16) {
			b.want("SYN", b.out(src, 6, buildTCPSeq(sport, 443, tcpSYN, 1, 0)), xdpPass)
			b.want("SYN-ACK", b.in(src, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 0xdeadbeef, 2)), xdpPass)
			b.out(src, 6, buildTCPSeq(sport, 443, tcpACK, 2, 0x01020304))
		}},
		{"L1-CT-012/flood-of-unanswered-udp", func(b *ctBench, src [4]byte, sport uint16) {
			b.want("UDP", b.out(src, 17, buildUDP(sport, 53, []byte("q"))), xdpPass)
		}},
		{"L1-CT-013/flood-of-answered-udp", func(b *ctBench, src [4]byte, sport uint16) {
			b.want("query", b.out(src, 17, buildUDP(sport, 53, []byte("q"))), xdpPass)
			b.want("answer", b.in(src, 17, buildUDP(53, sport, []byte("a"))), xdpPass)
		}},
		{"L1-CT-022/flood-with-a-forged-server", func(b *ctBench, src [4]byte, sport uint16) {
			// The attacker also sends the answer of the server, so he knows its
			// sequence number. It arrives on his interface, not on the server's.
			b.want("SYN", b.out(src, 6, buildTCPSeq(sport, 443, tcpSYN, 1, 0)), xdpPass)
			b.wrongSide(src, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 5000, 2))
			b.out(src, 6, buildTCPSeq(sport, 443, tcpACK, 2, 5001))
		}},
		{"L1-CT-023/flood-with-a-forged-udp-server", func(b *ctBench, src [4]byte, sport uint16) {
			b.want("query", b.out(src, 17, buildUDP(sport, 53, []byte("q"))), xdpPass)
			b.wrongSide(src, 17, buildUDP(53, sport, []byte("a")))
			b.out(src, 17, buildUDP(sport, 53, []byte("q")))
		}},
	}
	for _, f := range floods {
		t.Run(f.name, func(t *testing.T) {
			b := newCTBench(t)
			b.establish(50000)
			for i := range testFloodSize {
				src, sport := spoofed(i)
				f.send(b, src, sport)
			}
			b.want("data of the established connection after the flood", b.data(50000), xdpPass)
			if n := b.mainEntries(); n != 2 {
				t.Fatalf("ct_main holds %d entries after the flood, want the 2 of the established connection", n)
			}
		})
	}

	t.Run("L1-CT-014/connection-refused-reaches-the-client", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50001, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("RST of the server", b.in(benchClient, 6, buildTCPSeq(443, 50001, tcpRST|tcpACK, 0, 101)), xdpPass)
		// The same ports can be used again at once.
		b.establish(50001)
		b.want("data", b.data(50001), xdpPass)
	})

	t.Run("L1-CT-015/challenge-ack-reaches-the-client", func(t *testing.T) {
		// A server that still holds an old connection answers a SYN with a plain ACK.
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50002, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("challenge ACK", b.in(benchClient, 6, buildTCPSeq(443, 50002, tcpACK, 9000, 55)), xdpPass)
		b.want("RST of the client", b.out(benchClient, 6, buildTCPSeq(50002, 443, tcpRST, 55, 0)), xdpPass)
		b.establish(50002)
	})

	t.Run("L1-CT-016/icmp-error-about-a-half-open-connection", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50003, 443, tcpSYN, 100, 0)), xdpPass)
		inner := buildIPv4(benchClient, benchServer, 6, 5, 0, buildTCPSeq(50003, 443, tcpSYN, 100, 0))
		b.want("host unreachable", runCT(t, &b.objs, 2, 1, buildICMPError(benchRouter, benchClient, 3, 1, inner)), xdpPass)
		other := [4]byte{10, 0, 1, 99}
		b.want("the same error to another host", runCT(t, &b.objs, 2, 1, buildICMPError(benchRouter, other, 3, 1, inner)), xdpDrop)
	})

	t.Run("L1-CT-017/a-repeated-syn-is-one-flow", func(t *testing.T) {
		b := newCTBench(t)
		for range 3 {
			b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50004, 443, tcpSYN, 100, 0)), xdpPass)
		}
		evs := readAllRingbufEvents(t, b.rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowNew {
			t.Fatalf("want one FLOW_NEW for a SYN sent three times, got %+v", evs)
		}
	})

	t.Run("L1-CT-018/one-side-keeps-the-flow-alive", func(t *testing.T) {
		// WireGuard and SIP clients send keepalives so that the server can reach
		// them later: packets of one side keep both directions open.
		b := newCTBench(t)
		tmo := 80 * time.Millisecond
		if err := b.objs.CtTimeouts.Put(uint32(0), ctharnessCtTimeoutsVal{
			UdpNs: uint64(tmo.Nanoseconds()), UdpBiNs: uint64(tmo.Nanoseconds()), // #nosec G115 -- positive constant
		}); err != nil {
			t.Fatalf("put ct_timeouts: %v", err)
		}
		q, a := buildUDP(50005, 53, []byte("q")), buildUDP(53, 50005, []byte("a"))
		b.want("request", b.out(benchClient, 17, q), xdpPass)
		b.want("reply", b.in(benchClient, 17, a), xdpPass)
		b.want("second request", b.out(benchClient, 17, q), xdpPass)
		for range 6 {
			time.Sleep(tmo / 4)
			b.want("keepalive", b.out(benchClient, 17, q), xdpPass)
		}
		b.want("late packet of the server", b.in(benchClient, 17, a), xdpPass)
		// When both sides are silent the Flow does expire.
		time.Sleep(2 * tmo)
		b.want("packet of the server after the timeout", b.in(benchClient, 17, a), xdpDrop)
	})

	t.Run("L1-CT-021/handshakes-that-must-be-confirmed", func(t *testing.T) {
		// If the ACK were misread, the connection would still pass but stay in the
		// small table, so look at ct_main and not only at the verdict.
		plain := func(ip []byte) []byte { return buildEth(0x0800, ip) }
		cases := []struct {
			name     string
			frame    func(ip []byte) []byte
			ihl      uint8
			isn, ack uint32
			flags    uint8
			state    uint8
		}{
			{"plain", plain, 5, 7000, 7001, tcpACK, CTStateEstablished},
			{"one VLAN tag", func(ip []byte) []byte { return buildVLAN(0x8100, 100, 0x0800, ip) }, 5, 7000, 7001, tcpACK, CTStateEstablished},
			{"two VLAN tags", func(ip []byte) []byte { return wrapVLAN(0x88a8, 200, buildVLAN(0x8100, 100, 0x0800, ip)) }, 5, 7000, 7001, tcpACK, CTStateEstablished},
			{"PPPoE", func(ip []byte) []byte { return buildPPPoESession(1, 0x0021, ip) }, 5, 7000, 7001, tcpACK, CTStateEstablished},
			{"IP options", plain, 8, 7000, 7001, tcpACK, CTStateEstablished},
			{"sequence number wraps", plain, 5, 0xffffffff, 0, tcpACK, CTStateEstablished},
			{"Fast Open data already acknowledged", plain, 5, 7000, 7001 + 14600, tcpACK, CTStateEstablished},
			{"client closes with the ACK, not confirmed yet", plain, 5, 7000, 7001, tcpACK | tcpFIN, CTStateEstablished},
		}
		for i, c := range cases {
			b := newCTBench(t)
			sport := uint16(51000 + i) // #nosec G115 -- small test index
			send := func(in, out uint16, src, dst [4]byte, l4 []byte) {
				t.Helper()
				b.want(c.name, runCT(t, &b.objs, in, out, c.frame(buildIPv4(src, dst, 6, c.ihl, 0, l4))), xdpPass)
			}
			send(1, 2, benchClient, benchServer, buildTCPSeq(sport, 443, tcpSYN, 100, 0))
			send(2, 1, benchServer, benchClient, buildTCPSeq(443, sport, tcpSYN|tcpACK, c.isn, 101))
			send(1, 2, benchClient, benchServer, buildTCPSeq(sport, 443, c.flags, 101, c.ack))
			var e ctharnessCtEntry
			k := ctharnessCtKey{
				Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
				Sport: htons(sport), Dport: htons(443), Proto: 6,
			}
			if err := b.objs.CtMain.Lookup(k, &e); err != nil || e.State != c.state {
				t.Errorf("%s: err=%v state=%d, want state %d in ct_main", c.name, err, e.State, c.state)
			}
		}
	})

	t.Run("L1-CT-019/one-evicted-direction-is-restored", func(t *testing.T) {
		// The LRU evicts single entries, so a pending Flow can lose one direction.
		b := newCTBench(t)
		client := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(50006), Dport: htons(443), Proto: 6,
		}
		server := ctharnessCtKey{
			Saddr: mappedIPv4(192, 0, 2, 50), Daddr: mappedIPv4(10, 0, 1, 10),
			Sport: htons(443), Dport: htons(50006), Proto: 6,
		}
		evict := func(k ctharnessCtKey) {
			t.Helper()
			if err := b.objs.CtPending.Delete(k); err != nil {
				t.Fatalf("delete %+v: %v", k, err)
			}
		}
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50006, 443, tcpSYN, 100, 0)), xdpPass)
		evict(client)
		b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, 50006, tcpSYN|tcpACK, 7000, 101)), xdpPass)
		evict(server)
		b.want("ACK", b.out(benchClient, 6, buildTCPSeq(50006, 443, tcpACK, 101, 7001)), xdpPass)
		b.want("data of the server", b.in(benchClient, 6, buildTCPSeq(443, 50006, tcpACK, 7001, 101)), xdpPass)
		if n := b.mainEntries(); n != 2 {
			t.Fatalf("ct_main holds %d entries, want both directions", n)
		}
		var ce, se ctharnessCtEntry
		if err := b.objs.CtMain.Lookup(client, &ce); err != nil || ce.Flags&CTFlagReply != 0 || ce.Peer != server {
			t.Fatalf("client direction: err=%v flags=%#x peer=%+v", err, ce.Flags, ce.Peer)
		}
		if err := b.objs.CtMain.Lookup(server, &se); err != nil || se.Flags&CTFlagReply == 0 || se.Peer != client {
			t.Fatalf("server direction: err=%v flags=%#x peer=%+v", err, se.Flags, se.Peer)
		}
	})

	t.Run("L1-CT-024/packets-from-the-wrong-side-do-not-touch-a-flow", func(t *testing.T) {
		b := newCTBench(t)
		b.establish(50010)
		b.want("RST from the wrong side", b.wrongSide(benchClient, 6, buildTCPSeq(443, 50010, tcpRST, 7001, 0)), xdpDrop)
		var e ctharnessCtEntry
		k := ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(50010), Dport: htons(443), Proto: 6,
		}
		if err := b.objs.CtMain.Lookup(k, &e); err != nil || e.State != CTStateEstablished {
			t.Fatalf("err=%v state=%d, want the connection still ESTABLISHED", err, e.State)
		}
		b.want("data of the server", b.in(benchClient, 6, buildTCPSeq(443, 50010, tcpACK, 7001, 101)), xdpPass)
	})

	t.Run("L1-CT-025/either-syn-ack-can-be-confirmed", func(t *testing.T) {
		// With SYN cookies a server may answer a repeated SYN with a new number.
		// The client may have received the first answer or only the second.
		for i, ack := range []uint32{7001, 9001} {
			b := newCTBench(t)
			sport := uint16(50020 + i) // #nosec G115 -- small test index
			b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
			b.want("first SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
			b.want("second SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 9000, 101)), xdpPass)
			b.want("ACK", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, ack)), xdpPass)
			if n := b.mainEntries(); n != 2 {
				t.Errorf("ACK %d: ct_main holds %d entries, want 2", ack, n)
			}
		}
	})

	t.Run("L1-CT-026/only-a-new-syn-restarts-a-refused-connection", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50030, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("RST", b.in(benchClient, 6, buildTCPSeq(443, 50030, tcpRST|tcpACK, 0, 101)), xdpPass)
		b.in(benchClient, 6, buildTCPSeq(443, 50030, tcpSYN|tcpACK, 7000, 101))
		b.out(benchClient, 6, buildTCPSeq(50030, 443, tcpACK, 101, 7001))
		if n := b.mainEntries(); n != 0 {
			t.Fatalf("ct_main holds %d entries of a refused connection", n)
		}
		b.establish(50030)
		if n := b.mainEntries(); n != 2 {
			t.Fatalf("ct_main holds %d entries after the new connection, want 2", n)
		}
	})

	t.Run("L1-CT-027/icmp-errors-follow-a-policy-change", func(t *testing.T) {
		deny, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		inner := buildIPv4(benchClient, benchServer, 6, 5, 0, buildTCPSeq(50040, 443, tcpSYN, 100, 0))
		icmpErr := buildICMPError(benchRouter, benchClient, 3, 4, inner)
		for _, c := range []struct {
			name  string
			start func(b *ctBench)
		}{
			{"established", func(b *ctBench) { b.establish(50040) }},
			{"pending", func(b *ctBench) {
				b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50040, 443, tcpSYN, 100, 0)), xdpPass)
			}},
		} {
			b := newCTBench(t)
			c.start(b)
			// New generation, same Policies: the error still belongs to the Flow.
			b.activate(2, b.comp)
			b.want(c.name+": ICMP error, still permitted", runCT(t, &b.objs, 2, 1, icmpErr), xdpPass)
			// The Policy is gone: the error is dropped and the Flow removed (R-054).
			b.activate(3, deny)
			b.want(c.name+": ICMP error, no longer permitted", runCT(t, &b.objs, 2, 1, icmpErr), xdpDrop)
			if n := b.mainEntries() + b.count(b.objs.CtPending); n != 0 {
				t.Errorf("%s: %d entries left after the Policy was removed", c.name, n)
			}
		}
	})

	t.Run("L1-CT-028/only-the-first-packet-needs-a-source-check", func(t *testing.T) {
		b := newCTBench(t)
		b.establish(50050)
		elsewhere := func(l4proto uint8, l4 []byte) uint32 {
			t.Helper()
			if err := b.objs.TestIfs.Put(uint32(0), ctharnessSbTestIfs{InIf: 1, OutIf: 2, SrcIf: 3}); err != nil {
				t.Fatalf("put test_ifs: %v", err)
			}
			ret, err := b.objs.SbCtHarness.Run(&ebpf.RunOptions{Data: buildEth(0x0800, buildIPv4(benchClient, benchServer, l4proto, 5, 0, l4))})
			if err != nil {
				t.Fatalf("SbCtHarness.Run: %v", err)
			}
			return ret
		}
		_ = readAllRingbufEvents(t, b.rd)
		b.want("SYN, source behind another Interface", elsewhere(6, buildTCPSeq(50051, 443, tcpSYN, 100, 0)), xdpDrop)
		b.want("UDP, source behind another Interface", elsewhere(17, buildUDP(50052, 53, []byte("q"))), xdpDrop)
		evs := readAllRingbufEvents(t, b.rd)
		if len(evs) != 2 || evs[0].Reason != uint16(songbirdDropReasonSB_DROP_SPOOFED_SOURCE) || evs[1].Reason != evs[0].Reason {
			t.Fatalf("want two FLOW_DROP(spoofed-source), got %+v", evs)
		}
		if n := b.count(b.objs.CtPending); n != 0 {
			t.Fatalf("ct_pending holds %d entries of dropped packets", n)
		}
		b.want("data of the established Flow", elsewhere(6, buildTCPSeq(50050, 443, tcpACK, 101, 7001)), xdpPass)
	})

	reused := func(sport uint16) (ctharnessCtKey, []byte) {
		return ctharnessCtKey{
			Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
			Sport: htons(sport), Dport: htons(443), Proto: 6,
		}, buildTCPSeq(sport, 443, tcpSYN, 900, 0)
	}
	for _, c := range []struct {
		name    string
		packets uint64 // of the first Flow, both directions
		end     func(b *ctBench, sport uint16)
	}{
		{"L1-CT-030/ports-used-again-after-a-normal-close", 6, func(b *ctBench, sport uint16) {
			b.establish(sport)
			b.want("FIN of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpFIN|tcpACK, 101, 7001)), xdpPass)
			b.want("FIN of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpFIN|tcpACK, 7001, 102)), xdpPass)
			b.want("last ACK of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 102, 7002)), xdpPass)
		}},
		{"L1-CT-031/ports-used-again-after-a-reset", 4, func(b *ctBench, sport uint16) {
			b.establish(sport)
			b.want("RST of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 7001, 0)), xdpPass)
		}},
		{"L1-CT-032/ports-used-again-after-a-refusal", 2, func(b *ctBench, sport uint16) {
			b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
			b.want("RST of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST|tcpACK, 0, 101)), xdpPass)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newCTBench(t)
			c.end(b, 50060)
			_ = readAllRingbufEvents(t, b.rd)
			key, syn := reused(50060)
			b.want("SYN of the second connection", b.out(benchClient, 6, syn), xdpPass)
			evs := readAllRingbufEvents(t, b.rd)
			if len(evs) != 2 || evs[0].Kind != EventKindFlowEnd || evs[1].Kind != EventKindFlowNew {
				t.Fatalf("want FLOW_END of the first Flow, then FLOW_NEW, got %+v", evs)
			}
			if evs[0].Packets != c.packets || evs[0].Reason != 0 || evs[0].Sport != htons(50060) || evs[0].InIf != 1 {
				t.Errorf("FLOW_END: packets=%d reason=%d sport=%d in_if=%d, want %d packets of the originator's tuple",
					evs[0].Packets, evs[0].Reason, htons(evs[0].Sport), evs[0].InIf, c.packets)
			}
			if m, p := b.mainEntries(), b.count(b.objs.CtPending); m != 0 || p != 2 {
				t.Errorf("ct_main=%d ct_pending=%d, want the new Flow in ct_pending only", m, p)
			}
			b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, 50060, tcpSYN|tcpACK, 8000, 901)), xdpPass)
			b.want("ACK", b.out(benchClient, 6, buildTCPSeq(50060, 443, tcpACK, 901, 8001)), xdpPass)
			var e ctharnessCtEntry
			if err := b.objs.CtMain.Lookup(key, &e); err != nil || e.State != CTStateEstablished {
				t.Errorf("second connection: err=%v state=%d, want ESTABLISHED (not the 10 s of a closed Flow)", err, e.State)
			}
		})
	}

	t.Run("L1-CT-033/only-the-originator-can-use-the-ports-again", func(t *testing.T) {
		// Anyone on the WAN can send RST and SYN with the address of the server. They
		// must neither open a connection to the client nor remove his Flow.
		b := newCTBench(t)
		b.establish(50070)
		b.want("forged RST", b.in(benchClient, 6, buildTCPSeq(443, 50070, tcpRST, 1, 0)), xdpPass)
		b.want("SYN from the side of the server", b.in(benchClient, 6, buildTCPSeq(443, 50070, tcpSYN, 1, 0)), xdpDrop)
		// Some systems also open a connection for SYN+FIN.
		b.want("SYN+FIN from the side of the server", b.in(benchClient, 6, buildTCPSeq(443, 50070, tcpSYN|tcpFIN, 1, 0)), xdpDrop)
		b.want("SYN+RST from the side of the server", b.in(benchClient, 6, buildTCPSeq(443, 50070, tcpSYN|tcpRST, 1, 0)), xdpDrop)
		b.want("data of the client", b.data(50070), xdpPass)
		b.want("data of the server", b.in(benchClient, 6, buildTCPSeq(443, 50070, tcpACK, 7001, 101)), xdpPass)
	})

	t.Run("L1-CT-034/a-syn-does-not-end-an-open-connection", func(t *testing.T) {
		b := newCTBench(t)
		b.establish(50080)
		_, syn := reused(50080)
		b.want("stray SYN", b.out(benchClient, 6, syn), xdpPass) // the server answers with a challenge ACK
		if n := b.mainEntries(); n != 2 {
			t.Fatalf("ct_main holds %d entries, want the open connection", n)
		}
		b.want("data", b.data(50080), xdpPass)
	})

	t.Run("L1-CT-035/flow-end-names-the-originator", func(t *testing.T) {
		// FLOW_END must carry the same tuple as FLOW_NEW, whichever side sends the
		// packet that ends the Flow. Otherwise the log cannot be matched.
		deny, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: 1, OutIf: 2}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		for _, c := range []struct {
			name string
			send func(b *ctBench) uint32
		}{
			{"client", func(b *ctBench) uint32 { return b.data(50090) }},
			{"server", func(b *ctBench) uint32 {
				return b.in(benchClient, 6, buildTCPSeq(443, 50090, tcpACK, 7001, 101))
			}},
		} {
			b := newCTBench(t)
			b.establish(50090)
			_ = readAllRingbufEvents(t, b.rd)
			b.activate(2, deny)
			b.want("packet of the "+c.name+" after the policy change", c.send(b), xdpDrop)
			evs := readAllRingbufEvents(t, b.rd)
			if len(evs) != 1 || evs[0].Kind != EventKindFlowEnd {
				t.Fatalf("%s: want one FLOW_END, got %+v", c.name, evs)
			}
			if ev := evs[0]; ev.InIf != 1 || ev.Sport != htons(50090) || ev.Dport != htons(443) || ev.Packets != 3 {
				t.Errorf("%s: in_if=%d sport=%d dport=%d packets=%d, want 1, 50090, 443, 3",
					c.name, ev.InIf, htons(ev.Sport), htons(ev.Dport), ev.Packets)
			}
			if n := b.mainEntries(); n != 0 {
				t.Errorf("%s: %d entries left in ct_main", c.name, n)
			}
		}
	})

	t.Run("L1-CT-020/pending-flows-end-with-an-event", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50007, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("query", b.out(benchClient, 17, buildUDP(50008, 53, []byte("q"))), xdpPass)
		b.want("answer", b.in(benchClient, 17, buildUDP(53, 50008, []byte("a"))), xdpPass)

		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
			t.Fatalf("clock_gettime: %v", err)
		}
		now := time.Duration(ts.Nano())
		sweep := func(after time.Duration) []FlowEndEvent {
			t.Helper()
			var ended []FlowEndEvent
			if _, err := SweepCTPending(b.objs.CtPending, uint64(now+after), DefaultFlowTimeouts(), func(e FlowEndEvent) { // #nosec G115 -- positive
				ended = append(ended, e)
			}); err != nil {
				t.Fatalf("SweepCTPending: %v", err)
			}
			return ended
		}
		if ended := sweep(20 * time.Second); len(ended) != 0 {
			t.Fatalf("nothing has expired after 20 s, got %+v", ended)
		}
		if ended := sweep(40 * time.Second); len(ended) != 1 || ended[0].Proto != 6 || ended[0].Packets != 1 {
			t.Fatalf("after 40 s only the unanswered SYN ends, got %+v", ended)
		}
		if ended := sweep(200 * time.Second); len(ended) != 1 || ended[0].Proto != 17 || ended[0].Packets != 2 {
			t.Fatalf("after 200 s the DNS query ends with its 2 packets, got %+v", ended)
		}
		if n := b.count(b.objs.CtPending); n != 0 {
			t.Fatalf("ct_pending holds %d entries after the sweep, want 0", n)
		}
	})
}

// TestSuiteS4RouteChange changes the Interface through which the packets of a Flow
// leave. A decision of the Policies is only valid for the pair of Interfaces it was
// made for, and the other direction must then arrive on the new Interface.
// Verifies-part: R-045, R-054
func TestSuiteS4RouteChange(t *testing.T) {
	const sport = uint16(50300)
	https := []classify.Rule{{Name: "https", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 443, Max: 443}}}}, Action: classify.ActionAccept}}
	compile := func(t *testing.T, pairs ...[2]uint16) *classify.Compiled {
		t.Helper()
		var rs []classify.RuleSet
		for i, p := range pairs {
			rs = append(rs, classify.RuleSet{ID: uint16(i), InIf: p[0], OutIf: p[1], Rules: https}) // #nosec G115 -- small index
		}
		comp, err := classify.Compile(rs)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return comp
	}
	client := func(b *ctBench, inIf, outIf uint16, flags uint8, seq, ack uint32) uint32 {
		return runCT(b.t, &b.objs, inIf, outIf, buildEth(0x0800, buildIPv4(benchClient, benchServer, 6, 5, 0, buildTCPSeq(sport, 443, flags, seq, ack))))
	}
	server := func(b *ctBench, inIf, outIf uint16, flags uint8, seq, ack uint32) uint32 {
		return runCT(b.t, &b.objs, inIf, outIf, buildEth(0x0800, buildIPv4(benchServer, benchClient, 6, 5, 0, buildTCPSeq(443, sport, flags, seq, ack))))
	}

	t.Run("L1-CT-060/route-to-the-server-moves", func(t *testing.T) {
		b := newCTBench(t)
		b.activate(2, compile(t, [2]uint16{1, 2}, [2]uint16{1, 3}))
		b.establish(sport)
		b.want("client, new route", client(b, 1, 3, tcpACK, 101, 7001), xdpPass)
		b.want("server, new Interface", server(b, 3, 1, tcpACK, 7001, 101), xdpPass)
		b.want("server, old Interface", server(b, 2, 1, tcpACK, 7001, 101), xdpDrop)
	})
	t.Run("L1-CT-061/route-to-the-client-moves", func(t *testing.T) {
		b := newCTBench(t)
		b.activate(2, compile(t, [2]uint16{1, 2}, [2]uint16{4, 2}))
		b.establish(sport)
		b.want("server, new route", server(b, 2, 4, tcpACK, 7001, 101), xdpPass)
		b.want("client, new Interface", client(b, 4, 2, tcpACK, 101, 7001), xdpPass)
		b.want("client, old Interface", client(b, 1, 2, tcpACK, 101, 7001), xdpDrop)
	})
	t.Run("L1-CT-062/new-route-is-forbidden", func(t *testing.T) {
		b := newCTBench(t)
		b.establish(sport)
		_ = readAllRingbufEvents(t, b.rd)
		b.want("client, new route", client(b, 1, 3, tcpACK, 101, 7001), xdpDrop)
		if n := b.mainEntries(); n != 0 {
			t.Errorf("ct_main holds %d entries, want 0", n)
		}
		evs := readAllRingbufEvents(t, b.rd)
		if len(evs) != 1 || evs[0].Kind != EventKindFlowEnd || evs[0].Reason != uint16(songbirdDropReasonSB_DROP_POLICY_CHANGE) || evs[0].InIf != 1 {
			t.Errorf("got %+v, want one FLOW_END with reason policy-change", evs)
		}
	})
	t.Run("L1-CT-063/policies-change-while-the-route-is-elsewhere", func(t *testing.T) {
		b := newCTBench(t)
		b.establish(sport)
		b.activate(2, compile(t, [2]uint16{1, 3})) // 1 -> 2 is forbidden now
		b.want("client, through Interface 3", client(b, 1, 3, tcpACK, 101, 7001), xdpPass)
		b.want("client, back to Interface 2", client(b, 1, 2, tcpACK, 101, 7001), xdpDrop)
	})
	t.Run("L1-CT-064/route-moves-during-the-handshake", func(t *testing.T) {
		b := newCTBench(t)
		b.activate(2, compile(t, [2]uint16{1, 2}, [2]uint16{1, 3}))
		b.want("SYN", client(b, 1, 2, tcpSYN, 100, 0), xdpPass)
		// The entry of the server is evicted and restored by the next packet, which
		// takes another route.
		k := ctharnessCtKey{Saddr: mappedIPv4(192, 0, 2, 50), Daddr: mappedIPv4(10, 0, 1, 10), Sport: htons(443), Dport: htons(sport), Proto: 6}
		if err := b.objs.CtPending.Delete(k); err != nil {
			t.Fatalf("delete: %v", err)
		}
		b.want("SYN again, new route", client(b, 1, 3, tcpSYN, 100, 0), xdpPass)
		var e ctharnessCtPendingEntry
		if err := b.objs.CtPending.Lookup(k, &e); err != nil || e.E.InIf != 3 || e.E.OutIf != 1 {
			t.Errorf("restored entry: %v, Interface %d -> %d, want 3 -> 1", err, e.E.InIf, e.E.OutIf)
		}
		b.want("SYN-ACK, old Interface", server(b, 2, 1, tcpSYN|tcpACK, 7000, 101), xdpDrop)
		b.want("SYN-ACK, new Interface", server(b, 3, 1, tcpSYN|tcpACK, 7000, 101), xdpPass)
		b.want("ACK", client(b, 1, 3, tcpACK, 101, 7001), xdpPass)
		if n := b.mainEntries(); n != 2 {
			t.Errorf("ct_main holds %d entries, want 2", n)
		}
	})
}
