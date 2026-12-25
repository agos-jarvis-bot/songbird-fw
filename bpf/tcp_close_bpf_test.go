//go:build bpf

package bpf

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

// states returns the conntrack state of both directions of a TCP Flow of the bench.
func (b *ctBench) states(sport uint16) (client, server uint8) {
	b.t.Helper()
	k := ctharnessCtKey{
		Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50),
		Sport: htons(sport), Dport: htons(443), Proto: 6,
	}
	var c, s ctharnessCtEntry
	if err := b.objs.CtMain.Lookup(k, &c); err != nil {
		b.t.Fatalf("lookup client direction: %v", err)
	}
	if err := b.objs.CtMain.Lookup(c.Peer, &s); err != nil {
		b.t.Fatalf("lookup server direction: %v", err)
	}
	return c.State, s.State
}

// TestSuiteS4TCPClose checks which packets end a TCP connection. A closed
// connection expires after 10 s of silence instead of an hour, so nobody may
// close it from outside with a guessed packet.
// Verifies-part: R-045, R-045.2
func TestSuiteS4TCPClose(t *testing.T) {
	const (
		est, fin, closed = CTStateEstablished, CTStateFinWait, CTStateClose
		sport            = uint16(50100)
	)
	// establish leaves the connection with client number 101 and server number 7001.
	type packet struct {
		client  bool // direction
		flags   uint8
		seq     uint32
		ack     uint32
		payload int
	}
	for _, c := range []struct {
		name           string
		packets        []packet
		client, server uint8
	}{
		{"L1-CT-040/forged-reset", []packet{
			{false, tcpRST, 1, 0, 0}, {false, tcpRST | tcpACK, 7000, 101, 0}, {false, tcpRST, 7002, 0, 0}, {false, tcpRST, 7001 + 1<<31, 0, 0},
		}, est, est},
		{"L1-CT-041/forged-fin", []packet{
			{false, tcpFIN | tcpACK, 1, 101, 0}, {true, tcpACK, 101, 7001, 0}, {true, tcpACK, 101, 7001, 100},
		}, est, est},
		{"L1-CT-042/forged-data-does-not-help-a-forged-reset", []packet{
			{false, tcpACK, 90000, 101, 0}, {false, tcpACK, 90000, 101, 50}, {false, tcpRST, 90000, 0, 0}, {false, tcpRST, 90050, 0, 0},
		}, est, est},
		{"L1-CT-043/reset-by-the-server", []packet{{false, tcpRST | tcpACK, 7001, 101, 0}}, closed, closed},
		{"L1-CT-044/reset-by-the-client", []packet{
			{false, tcpACK, 7001, 101, 500}, {true, tcpACK, 101, 7501, 0}, {false, tcpACK, 7501, 101, 0}, {true, tcpRST, 101, 0, 0},
		}, closed, closed},
		{"L1-CT-045/client-closes-first", []packet{
			{true, tcpFIN | tcpACK, 101, 7001, 0}, {false, tcpACK, 7001, 102, 0},
		}, fin, est},
		{"L1-CT-046/both-close", []packet{
			{true, tcpFIN | tcpACK, 101, 7001, 0}, {false, tcpFIN | tcpACK, 7001, 102, 0}, {true, tcpACK, 102, 7002, 0},
		}, closed, closed},
		{"L1-CT-047/last-data-and-fin-in-one-packet", []packet{
			{false, tcpFIN | tcpACK, 7001, 101, 300}, {true, tcpACK, 101, 7302, 0}, {true, tcpFIN | tcpACK, 101, 7302, 0}, {false, tcpACK, 7302, 102, 0},
		}, closed, closed},
		{"L1-CT-048/fin-while-data-is-on-the-way", []packet{
			{false, tcpACK, 7001, 101, 1000}, {false, tcpFIN | tcpACK, 8001, 101, 200}, {true, tcpACK, 101, 8001, 0}, {true, tcpACK, 101, 8202, 0},
		}, est, fin},
		{"L1-CT-049/fin-sent-twice", []packet{
			{true, tcpFIN | tcpACK, 101, 7001, 0}, {true, tcpFIN | tcpACK, 101, 7001, 0}, {false, tcpACK, 7001, 102, 0}, {true, tcpFIN | tcpACK, 101, 7001, 0},
		}, fin, est},
		{"L1-CT-050/both-close-at-the-same-time", []packet{
			{true, tcpFIN | tcpACK, 101, 7001, 0}, {false, tcpFIN | tcpACK, 7001, 101, 0}, {true, tcpACK, 102, 7002, 0}, {false, tcpACK, 7002, 102, 0},
		}, closed, closed},
		// Known limit: the client accepts this RST, but we cannot tell it from a guess
		// before the client has acknowledged the data. The Flow ends with its timeout.
		{"L1-CT-052/reset-right-behind-data-is-missed", []packet{
			{false, tcpACK, 7001, 101, 500}, {false, tcpRST, 7501, 0, 0},
		}, est, est},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newCTBench(t)
			b.establish(sport)
			for i, p := range c.packets {
				what := fmt.Sprintf("packet %d", i+1)
				if p.client {
					b.want(what, b.out(benchClient, 6, append(buildTCPSeq(sport, 443, p.flags, p.seq, p.ack), make([]byte, p.payload)...)), xdpPass)
				} else {
					b.want(what, b.in(benchClient, 6, append(buildTCPSeq(443, sport, p.flags, p.seq, p.ack), make([]byte, p.payload)...)), xdpPass)
				}
			}
			if cl, sv := b.states(sport); cl != c.client || sv != c.server {
				t.Errorf("client %d, server %d, want %d and %d (%d established, %d one side closed, %d closed)", cl, sv, c.client, c.server, est, fin, closed)
			}
		})
	}

	t.Run("L1-CT-051/forged-refusal-does-not-stop-a-new-connection", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("forged RST+ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST|tcpACK, 0, 5)), xdpPass)
		b.want("forged RST", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 12345, 0)), xdpPass)
		b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
		b.want("forged RST after the SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 12345, 0)), xdpPass)
		b.want("ACK", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001)), xdpPass)
		if n := b.mainEntries(); n != 2 {
			t.Fatalf("ct_main holds %d entries, want the new connection", n)
		}
	})

	t.Run("L1-CT-053/fin-in-the-first-ack-of-the-client", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
		b.want("ACK, data and FIN", b.out(benchClient, 6, append(buildTCPSeq(sport, 443, tcpACK|tcpFIN, 101, 7001), make([]byte, 40)...)), xdpPass)
		b.want("ACK of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 142)), xdpPass)
		if cl, sv := b.states(sport); cl != fin || sv != est {
			t.Errorf("client %d, server %d, want %d and %d", cl, sv, fin, est)
		}
	})

	// Conntrack does not know every number at every moment: the server has not
	// answered yet, or one direction was evicted from ct_pending and restored. The
	// field is 0 then, and a RST with the number 0 must not match it.
	client := ctharnessCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(sport), Dport: htons(443), Proto: 6}
	server := ctharnessCtKey{Saddr: client.Daddr, Daddr: client.Saddr, Sport: client.Dport, Dport: client.Sport, Proto: 6}
	type step func(t *testing.T, b *ctBench)
	evict := func(k ctharnessCtKey) step {
		return func(t *testing.T, b *ctBench) {
			t.Helper()
			if err := b.objs.CtPending.Delete(k); err != nil {
				t.Fatalf("delete: %v", err)
			}
		}
	}
	syn := func(_ *testing.T, b *ctBench) {
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
	}
	synAck := func(_ *testing.T, b *ctBench) {
		b.want("SYN-ACK", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
	}
	ack := func(_ *testing.T, b *ctBench) {
		b.want("ACK", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001)), xdpPass)
	}
	zeroFromClient := func(_ *testing.T, b *ctBench) {
		b.want("RST 0 from the client side", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpRST, 0, 0)), xdpPass)
		b.want("RST+ACK 0 from the client side", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpRST|tcpACK, 0, 0)), xdpPass)
	}
	zeroFromServer := func(_ *testing.T, b *ctBench) {
		b.want("RST 0 from the server side", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 0, 0)), xdpPass)
		b.want("RST+ACK 0 from the server side", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST|tcpACK, 0, 0)), xdpPass)
	}
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{"L1-CT-055/reset-0-before-the-server-answers", []step{syn, zeroFromClient, zeroFromServer, synAck, ack}},
		{"L1-CT-056/reset-0-after-the-client-entry-was-restored", []step{syn, evict(client), synAck, zeroFromServer, ack}},
		{"L1-CT-057/reset-0-after-the-server-entry-was-restored", []step{syn, synAck, evict(server), ack, zeroFromClient}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newCTBench(t)
			for _, s := range c.steps {
				s(t, b)
			}
			if n := b.mainEntries(); n != 2 {
				t.Fatalf("ct_main holds %d entries, want the new connection", n)
			}
			if cl, sv := b.states(sport); cl != est || sv != est {
				t.Errorf("client %d, server %d, want both %d", cl, sv, est)
			}
		})
	}

	t.Run("L1-CT-054/the-other-side-cannot-open-a-connection", func(t *testing.T) {
		syn := buildTCPSeq(443, sport, tcpSYN, 1, 0)
		b := newCTBench(t)
		b.establish(sport)
		b.want("SYN of the server, connection open", b.in(benchClient, 6, syn), xdpDrop)
		b.want("RST of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpRST, 101, 0)), xdpPass)
		b.want("SYN of the server, connection closed", b.in(benchClient, 6, syn), xdpDrop)

		b = newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
		b.want("refusal", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST|tcpACK, 0, 101)), xdpPass)
		b.want("SYN of the server, connection refused", b.in(benchClient, 6, syn), xdpDrop)
	})
}

// TestSuiteS4RealTCPClose closes connections between two real Linux TCP stacks, to
// check that the numbers they send are those that conntrack expects.
// Verifies-part: R-045, R-045.2
func TestSuiteS4RealTCPClose(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s4-tcp"})
	dp, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	const lan, wan uint16 = 1, 2
	for dev, lid := range map[string]uint16{"fw-lan": lan, "fw-wan": wan} {
		idx := top.IfIndex(t, top.FWNS, dev)
		if err := dp.RegisterInterface(uint32(idx), 0, lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
		top.WithNS(t, top.FWNS, func() {
			var l link.Link
			if l, err = dp.AttachXDP(idx); err != nil {
				t.Fatalf("AttachXDP: %v", err)
			}
			t.Cleanup(func() { _ = l.Close() })
		})
	}
	comp, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: lan, OutIf: wan, Rules: []classify.Rule{{Action: classify.ActionAccept}}}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := dp.LoadGeneration(1, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}

	var ln net.Listener
	top.WithNS(t, top.ServerNS, func() { ln, err = net.Listen("tcp4", netns.ServerIP+":9090") })
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	type conns struct{ client, server *net.TCPConn }
	must := func(t *testing.T, what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	abort := func(t *testing.T, c *net.TCPConn) {
		t.Helper()
		must(t, "SO_LINGER", c.SetLinger(0)) // Close sends RST
		must(t, "abort", c.Close())
	}
	// ping sends data in both directions, so that both sides have acknowledged.
	ping := func(t *testing.T, c conns) {
		t.Helper()
		buf := make([]byte, 4)
		for _, d := range [][2]*net.TCPConn{{c.client, c.server}, {c.server, c.client}} {
			_, err := d[0].Write([]byte("ping"))
			must(t, "write", err)
			must(t, "deadline", d[1].SetReadDeadline(time.Now().Add(2*time.Second)))
			_, err = io.ReadFull(d[1], buf)
			must(t, "read", err)
		}
		time.Sleep(60 * time.Millisecond) // delayed ACK
	}
	// forge sends a TCP packet with the addresses of the server and a wrong number.
	forge := func(t *testing.T, c conns, flags uint8) {
		t.Helper()
		sport := uint16(c.client.LocalAddr().(*net.TCPAddr).Port) // #nosec G115 -- a port
		seg := buildTCPSeq(9090, sport, flags, 0x12345678, 0)
		ip := buildIPv4([4]byte(net.ParseIP(netns.ServerIP).To4()), [4]byte(net.ParseIP(netns.ClientIP).To4()), 6, 5, 0, seg)
		// Real receivers check the header checksum.
		binary.BigEndian.PutUint16(ip[10:], 0)
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		sum = sum&0xffff + sum>>16
		sum = sum&0xffff + sum>>16
		binary.BigEndian.PutUint16(ip[10:], ^uint16(sum)) // #nosec G115 -- folded to 16 bits
		mac := func(ns, dev string) net.HardwareAddr {
			m, err := net.ParseMAC(top.Exec(t, ns, "cat", "/sys/class/net/"+dev+"/address")[:17])
			must(t, "MAC", err)
			return m
		}
		frame := append(append(append([]byte{}, mac(top.FWNS, "fw-wan")...), mac(top.ServerNS, "srv0")...), 0x08, 0x00)
		frame = append(frame, ip...)
		idx := top.IfIndex(t, top.ServerNS, "srv0")
		top.WithNS(t, top.ServerNS, func() {
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
			must(t, "socket", err)
			defer func() { _ = unix.Close(fd) }()
			must(t, "send", unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: idx, Halen: 6}))
		})
		time.Sleep(50 * time.Millisecond)
	}

	const est, fin, closed = CTStateEstablished, CTStateFinWait, CTStateClose
	for _, c := range []struct {
		name           string
		run            func(t *testing.T, c conns)
		client, server uint8
	}{
		{"L2-CT-001/open", ping, est, est},
		{"L2-CT-002/client-closes-then-server", func(t *testing.T, c conns) {
			ping(t, c)
			must(t, "close", c.client.Close())
			_, _ = io.ReadAll(c.server)
			must(t, "close", c.server.Close())
		}, closed, closed},
		{"L2-CT-003/server-sends-1-MB-and-closes", func(t *testing.T, c conns) {
			go func() {
				_, _ = c.server.Write(make([]byte, 1<<20))
				_ = c.server.Close()
			}()
			got, err := io.ReadAll(c.client)
			must(t, "read", err)
			if len(got) != 1<<20 {
				t.Fatalf("received %d bytes", len(got))
			}
			must(t, "close", c.client.Close())
		}, closed, closed},
		{"L2-CT-004/only-the-client-closes", func(t *testing.T, c conns) {
			ping(t, c)
			must(t, "half-close", c.client.CloseWrite())
		}, fin, est},
		{"L2-CT-005/server-aborts", func(t *testing.T, c conns) { ping(t, c); abort(t, c.server) }, closed, closed},
		{"L2-CT-006/client-aborts", func(t *testing.T, c conns) { ping(t, c); abort(t, c.client) }, closed, closed},
		{"L2-CT-007/client-is-gone-while-the-server-sends", func(t *testing.T, c conns) {
			ping(t, c)
			must(t, "close", c.client.Close())
			_, _ = c.server.Write([]byte("nobody reads this"))
		}, closed, closed},
		{"L2-CT-008/forged-reset", func(t *testing.T, c conns) {
			ping(t, c)
			forge(t, c, tcpRST)
			forge(t, c, tcpRST|tcpACK)
		}, est, est},
		{"L2-CT-009/forged-fin", func(t *testing.T, c conns) {
			ping(t, c)
			forge(t, c, tcpFIN|tcpACK)
			ping(t, c)
		}, est, est},
	} {
		t.Run(c.name, func(t *testing.T) {
			var conn conns
			accepted := make(chan *net.TCPConn, 1)
			go func() {
				s, err := ln.Accept()
				if err != nil {
					close(accepted)
					return
				}
				accepted <- s.(*net.TCPConn)
			}()
			top.WithNS(t, top.ClientNS, func() {
				var cc net.Conn
				cc, err = net.DialTimeout("tcp4", netns.ServerIP+":9090", 2*time.Second)
				if err == nil {
					conn.client = cc.(*net.TCPConn)
				}
			})
			must(t, "dial", err)
			conn.server = <-accepted
			t.Cleanup(func() { _ = conn.client.Close(); _ = conn.server.Close() })

			port := uint16(conn.client.LocalAddr().(*net.TCPAddr).Port) // #nosec G115 -- a port
			c.run(t, conn)
			k := songbirdCtKey{Saddr: mappedIPv4(10, 50, 1, 2), Daddr: mappedIPv4(10, 50, 2, 2), Sport: htons(port), Dport: htons(9090), Proto: 6}
			var cl, sv songbirdCtEntry
			for deadline := time.Now().Add(time.Second); ; time.Sleep(20 * time.Millisecond) {
				must(t, "lookup client direction", dp.objs.CtMain.Lookup(k, &cl))
				must(t, "lookup server direction", dp.objs.CtMain.Lookup(cl.Peer, &sv))
				if (cl.State == c.client && sv.State == c.server) || time.Now().After(deadline) {
					break
				}
			}
			if cl.State != c.client || sv.State != c.server {
				t.Errorf("client %d, server %d, want %d and %d (%d established, %d one side closed, %d closed)", cl.State, sv.State, c.client, c.server, est, fin, closed)
			}
		})
	}
}
