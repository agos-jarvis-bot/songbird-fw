//go:build bpf

package bpf

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// misc returns counters_misc[idx], summed over the CPUs.
func (b *ctBench) misc(idx uint32) uint64 {
	b.t.Helper()
	var perCPU []uint64
	if err := b.objs.CountersMisc.Lookup(idx, &perCPU); err != nil {
		b.t.Fatalf("lookup counters_misc: %v", err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum
}

// establishFrom completes a TCP handshake from any client.
func (b *ctBench) establishFrom(client [4]byte, sport uint16) {
	b.t.Helper()
	b.want("SYN", b.out(client, 6, buildTCPSeq(sport, 443, tcpSYN, 100, 0)), xdpPass)
	b.want("SYN-ACK", b.in(client, 6, buildTCPSeq(443, sport, tcpSYN|tcpACK, 7000, 101)), xdpPass)
	b.want("ACK", b.out(client, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001)), xdpPass)
}

// fill opens real connections until ct_main is full, and some more.
func (b *ctBench) fill() {
	b.t.Helper()
	for i := range testCTEntries/2 + 64 {
		b.establishFrom([4]byte{10, 7, byte(i >> 8), byte(i)}, 50000)
	}
}

// benchKeys returns the keys of the connection of benchClient with this port.
func benchKeys(sport uint16) (client, server ctharnessCtKey) {
	client = ctharnessCtKey{Saddr: mappedIPv4(10, 0, 1, 10), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(sport), Dport: htons(443), Proto: 6}
	server = ctharnessCtKey{Saddr: client.Daddr, Daddr: client.Saddr, Sport: client.Dport, Dport: client.Sport, Proto: 6}
	return client, server
}

// waiting returns the states of a connection that must be in ct_pending.
func (b *ctBench) waiting(sport uint16) (client, server uint8) {
	b.t.Helper()
	ck, sk := benchKeys(sport)
	var c, s ctharnessCtPendingEntry
	if err := b.objs.CtPending.Lookup(ck, &c); err != nil {
		b.t.Fatalf("lookup client direction in ct_pending: %v", err)
	}
	if err := b.objs.CtPending.Lookup(sk, &s); err != nil {
		b.t.Fatalf("lookup server direction in ct_pending: %v", err)
	}
	return c.E.State, s.E.State
}

// makeRoom ends n of the connections of fill.
func (b *ctBench) makeRoom(n int) {
	b.t.Helper()
	for i := range n {
		k := ctharnessCtKey{Saddr: mappedIPv4(10, 7, byte(i>>8), byte(i)), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(50000), Dport: htons(443), Proto: 6}
		var e ctharnessCtEntry
		if err := b.objs.CtMain.LookupAndDelete(k, &e); err != nil {
			b.t.Fatalf("delete: %v", err)
		}
		if err := b.objs.CtMain.Delete(e.Peer); err != nil {
			b.t.Fatalf("delete the other direction: %v", err)
		}
	}
}

// TestSuiteS4FullTable fills ct_main with real connections. A full table must not
// break any connection in it, and new connections must work while they wait for
// room (ADR-0023).
// Verifies-part: R-045, R-045.2
func TestSuiteS4FullTable(t *testing.T) {
	const (
		est, finWait, closed = CTStateEstablished, CTStateFinWait, CTStateClose
		sport                = uint16(50400)
	)

	t.Run("L1-CT-070/idle-connections-survive", func(t *testing.T) {
		b := newCTBench(t)
		const conns = 100
		for i := range uint16(conns) {
			b.establish(sport + i)
		}
		b.fill()
		broken := 0
		for i := range uint16(conns) {
			up := b.out(benchClient, 6, buildTCPSeq(sport+i, 443, tcpACK, 101, 7001))
			down := b.in(benchClient, 6, buildTCPSeq(443, sport+i, tcpACK, 7001, 101))
			if up != xdpPass || down != xdpPass {
				broken++
			}
		}
		if broken != 0 {
			t.Errorf("%d of %d idle connections are broken", broken, conns)
		}
	})

	t.Run("L1-CT-071/a-new-connection-works-while-it-waits", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		full := b.misc(MiscCTFull)
		if full != 64 {
			t.Errorf("ct-full counter is %d, want 64: one per connection without room", full)
		}
		b.establish(sport)
		for i := range uint32(20) {
			b.want("data of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001+i*50000, 101)), xdpPass)
			b.want("ACK of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001+(i+1)*50000)), xdpPass)
		}
		if c, s := b.waiting(sport); c != est || s != est {
			t.Errorf("client %d, server %d, want both ESTABLISHED", c, s)
		}
		if n := b.misc(MiscCTFull) - full; n != 1 {
			t.Errorf("ct-full counter grew by %d for one connection, want 1", n)
		}
	})

	t.Run("L1-CT-072/it-moves-when-there-is-room", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		b.establish(sport)
		// Far more data than the window that counts as the ACK of a handshake.
		b.want("ACK of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001+10_000_000)), xdpPass)
		b.makeRoom(1)
		b.want("packet of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001+10_000_000, 101)), xdpPass)
		b.waiting(sport) // only the originator moves it, so that two CPUs do not do it at once
		b.want("packet of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 101, 7001+10_000_000)), xdpPass)
		if c, s := b.states(sport); c != est || s != est {
			t.Errorf("client %d, server %d, want both ESTABLISHED", c, s)
		}
		ck, _ := benchKeys(sport)
		var e ctharnessCtPendingEntry
		if err := b.objs.CtPending.Lookup(ck, &e); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Errorf("the connection is still in ct_pending: %v", err)
		}
	})

	t.Run("L1-CT-073/idle-time-of-a-waiting-connection", func(t *testing.T) {
		// It is an established connection, not a handshake that nobody finishes.
		b := newCTBench(t)
		if err := b.objs.CtTimeouts.Put(uint32(0), ctharnessCtTimeoutsVal{TcpHsNs: uint64(60 * time.Millisecond)}); err != nil {
			t.Fatalf("put ct_timeouts: %v", err)
		}
		b.fill()
		b.establish(sport)
		time.Sleep(150 * time.Millisecond)
		b.want("packet of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 101)), xdpPass)
		b.want("packet of the client", b.data(sport), xdpPass)
	})

	t.Run("L1-CT-074/a-waiting-connection-closes", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		b.establish(sport)
		b.want("forged RST", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 7005, 0)), xdpPass)
		b.want("SYN of the other side", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpSYN, 9000, 0)), xdpDrop)
		if c, s := b.waiting(sport); c != est || s != est {
			t.Fatalf("after forged packets: client %d, server %d, want both ESTABLISHED", c, s)
		}
		b.want("FIN of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpFIN|tcpACK, 101, 7001)), xdpPass)
		b.want("ACK of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 102)), xdpPass)
		if c, _ := b.waiting(sport); c != finWait {
			t.Errorf("client %d after its FIN, want FIN_WAIT", c)
		}
		b.want("FIN of the server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpFIN|tcpACK, 7001, 102)), xdpPass)
		b.want("ACK of the client", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 102, 7002)), xdpPass)
		if c, s := b.waiting(sport); c != closed || s != closed {
			t.Errorf("client %d, server %d, want both CLOSE", c, s)
		}
		// A closed connection must not take the room that others wait for.
		b.makeRoom(1)
		b.want("last ACK again", b.out(benchClient, 6, buildTCPSeq(sport, 443, tcpACK, 102, 7002)), xdpPass)
		b.waiting(sport)
		b.establish(sport)
		if c, s := b.states(sport); c != est || s != est {
			t.Errorf("same ports again: client %d, server %d, want both ESTABLISHED", c, s)
		}
	})

	t.Run("L1-CT-075/reset-of-a-waiting-connection", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		b.establish(sport)
		b.want("RST", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpRST, 7001, 0)), xdpPass)
		if c, s := b.waiting(sport); c != closed || s != closed {
			t.Errorf("client %d, server %d, want both CLOSE", c, s)
		}
	})

	t.Run("L1-CT-076/udp-waits-too", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		full := b.misc(MiscCTFull)
		q, a := buildUDP(sport, 53, []byte("q")), buildUDP(53, sport, []byte("a"))
		for range 4 {
			b.want("request", b.out(benchClient, 17, q), xdpPass)
			b.want("reply", b.in(benchClient, 17, a), xdpPass)
		}
		if n := b.misc(MiscCTFull) - full; n != 1 {
			t.Errorf("ct-full counter grew by %d for one Flow, want 1", n)
		}
		before := b.mainEntries()
		b.makeRoom(1)
		b.want("request", b.out(benchClient, 17, q), xdpPass)
		if n := b.mainEntries(); n != before {
			t.Errorf("ct_main holds %d entries, want %d: the Flow must have moved", n, before)
		}
	})

	t.Run("L1-CT-077/room-for-one-direction-only", func(t *testing.T) {
		b := newCTBench(t)
		b.fill()
		b.makeRoom(1)
		var filler ctharnessCtEntry
		if err := b.objs.CtMain.Put(ctharnessCtKey{Proto: 99}, filler); err != nil {
			t.Fatalf("put: %v", err)
		}
		b.establish(sport)
		b.want("data", b.data(sport), xdpPass)
		b.want("reply", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 101)), xdpPass)
		b.waiting(sport)
		ck, sk := benchKeys(sport)
		for _, k := range []ctharnessCtKey{ck, sk} {
			var e ctharnessCtEntry
			if err := b.objs.CtMain.Lookup(k, &e); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Errorf("ct_main holds one half of the connection: %v", err)
			}
		}
	})

	t.Run("L1-CT-078/half-of-a-waiting-connection-is-restored", func(t *testing.T) {
		// ct_pending still evicts, one entry at a time.
		for _, evictClient := range []bool{true, false} {
			b := newCTBench(t)
			b.fill()
			b.establish(sport)
			ck, sk := benchKeys(sport)
			if evictClient {
				if err := b.objs.CtPending.Delete(ck); err != nil {
					t.Fatalf("delete: %v", err)
				}
				b.want("server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 101)), xdpPass)
			} else {
				if err := b.objs.CtPending.Delete(sk); err != nil {
					t.Fatalf("delete: %v", err)
				}
				b.want("client", b.data(sport), xdpPass)
			}
			if c, s := b.waiting(sport); c != est || s != est {
				t.Errorf("client %d, server %d, want both ESTABLISHED", c, s)
			}
			b.want("client", b.data(sport), xdpPass)
			b.want("server", b.in(benchClient, 6, buildTCPSeq(443, sport, tcpACK, 7001, 101)), xdpPass)
		}
	})
}

// TestLoadOptions checks the size of ct_main.
// Verifies-part: R-048
func TestLoadOptions(t *testing.T) {
	if _, err := Load(Options{MaxFlows: 1 << 31}); err == nil {
		t.Errorf("Load accepts a number of Flows that does not fit in 32 bits")
	}
	const flows = 1000
	dp, err := Load(Options{MaxFlows: flows})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	put := func(i int) error {
		return dp.objs.CtMain.Put(songbirdCtKey{Sport: uint16(i)}, songbirdCtEntry{}) // #nosec G115 -- small test index
	}
	for i := range 2 * flows {
		if err := put(i); err != nil {
			t.Fatalf("entry %d of %d: %v", i+1, 2*flows, err)
		}
	}
	if err := put(2 * flows); err == nil {
		t.Errorf("a full table accepts one more entry, so it must have evicted another one")
	}
}
