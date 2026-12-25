//go:build bpf

package bpf

import (
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const sweepNow = 10 * time.Hour // the clock of these tests

// sweepFlow is a Flow that a test writes directly into a table.
type sweepFlow struct {
	id             int
	proto          uint8
	client, server time.Duration // since the last packet of each direction
	clientState    uint8
	serverState    uint8
}

func (f sweepFlow) keys() (client, server ctharnessCtKey) {
	client = ctharnessCtKey{Saddr: mappedIPv4(10, 1, byte(f.id>>8), byte(f.id)), Daddr: mappedIPv4(192, 0, 2, 50), Sport: htons(40000), Dport: htons(443), Proto: f.proto} // #nosec G115 -- small test index
	server = ctharnessCtKey{Saddr: client.Daddr, Daddr: client.Saddr, Sport: client.Dport, Dport: client.Sport, Proto: f.proto}
	return client, server
}

func (f sweepFlow) entries() (client, server ctharnessCtEntry) {
	ck, sk := f.keys()
	seen := func(ago time.Duration) uint64 { return uint64(sweepNow - ago) } // #nosec G115 -- positive
	client = ctharnessCtEntry{LastSeenNs: seen(f.client), Packets: 3, Bytes: 300, State: f.clientState, Flags: CTFlagSeenReply, Peer: sk}
	server = ctharnessCtEntry{LastSeenNs: seen(f.server), Packets: 2, Bytes: 200, State: f.serverState, Flags: CTFlagSeenReply | CTFlagReply, Peer: ck}
	return client, server
}

func tcpFlow(id int, idle time.Duration) sweepFlow {
	return sweepFlow{id: id, proto: 6, client: idle, server: idle, clientState: CTStateEstablished, serverState: CTStateEstablished}
}

func (b *ctBench) put(f sweepFlow) {
	b.t.Helper()
	ck, sk := f.keys()
	ce, se := f.entries()
	for k, e := range map[ctharnessCtKey]ctharnessCtEntry{ck: ce, sk: se} {
		if err := b.objs.CtMain.Put(k, e); err != nil {
			b.t.Fatalf("put: %v", err)
		}
	}
}

func (b *ctBench) sweep(emit func(FlowEndEvent)) (events []FlowEndEvent) {
	b.t.Helper()
	n, err := SweepCTMain(b.objs.CtMain, uint64(sweepNow), DefaultFlowTimeouts(), func(e FlowEndEvent) {
		events = append(events, e)
		if emit != nil {
			emit(e)
		}
	})
	if err != nil {
		b.t.Fatalf("SweepCTMain: %v", err)
	}
	if n != len(events) {
		b.t.Errorf("SweepCTMain returns %d, but sent %d events", n, len(events))
	}
	return events
}

// TestSuiteS4Sweep checks which Flows the sweeper ends, and that every one ends once.
// Verifies-part: R-045.2, R-026
func TestSuiteS4Sweep(t *testing.T) {
	for _, reply := range []bool{true, false} {
		name := "L1-CT-080/lone-entry-of-the-server"
		if !reply {
			name = "L1-CT-081/lone-entry-of-the-client"
		}
		t.Run(name, func(t *testing.T) {
			b := newCTBench(t)
			f := tcpFlow(1, 2*time.Hour)
			b.put(f)
			ck, sk := f.keys()
			lost, packets := sk, uint64(3)
			if reply {
				lost, packets = ck, 2
			}
			if err := b.objs.CtMain.Delete(lost); err != nil {
				t.Fatalf("delete: %v", err)
			}
			evs := b.sweep(nil)
			if n := b.mainEntries(); n != 0 {
				t.Errorf("ct_main still holds %d entries", n)
			}
			if len(evs) != 1 || evs[0].Src != ck.Saddr || evs[0].Dst != ck.Daddr || evs[0].Sport != ck.Sport || evs[0].Packets != packets {
				t.Errorf("got %+v, want one FLOW_END of the client's tuple with %d packets", evs, packets)
			}
		})
	}

	t.Run("L1-CT-082/lone-entry-in-ct-pending", func(t *testing.T) {
		b := newCTBench(t)
		b.want("SYN", b.out(benchClient, 6, buildTCPSeq(50500, 443, tcpSYN, 100, 0)), xdpPass)
		ck, _ := benchKeys(50500)
		if err := b.objs.CtPending.Delete(ck); err != nil {
			t.Fatalf("delete: %v", err)
		}
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
			t.Fatalf("clock_gettime: %v", err)
		}
		var evs []FlowEndEvent
		later := uint64(ts.Nano()) + uint64(40*time.Second) // #nosec G115 -- positive
		if _, err := SweepCTPending(b.objs.CtPending, later, DefaultFlowTimeouts(), func(e FlowEndEvent) { evs = append(evs, e) }); err != nil {
			t.Fatalf("SweepCTPending: %v", err)
		}
		if n := b.count(b.objs.CtPending); n != 0 || len(evs) != 1 || evs[0].Src != ck.Saddr {
			t.Errorf("%d entries left, events %+v; want 0 entries and one FLOW_END of the client", n, evs)
		}
	})

	t.Run("L1-CT-083/a-flow-that-starts-again-during-the-sweep", func(t *testing.T) {
		// A new connection with the same ports replaces the expired one while the
		// sweeper works. The first event stands for "during the sweep".
		b := newCTBench(t)
		const flows = 50
		for i := range flows {
			b.put(tcpFlow(i, 2*time.Hour))
		}
		var once sync.Once
		evs := b.sweep(func(first FlowEndEvent) {
			once.Do(func() {
				for i := range flows {
					f := tcpFlow(i, 0)
					if ck, _ := f.keys(); ck.Saddr != first.Src {
						b.put(f)
					}
				}
			})
		})
		if n := b.mainEntries(); len(evs) != 1 || n != 2*(flows-1) {
			t.Errorf("%d Flows ended, %d entries left; want 1 and %d: the others are new connections", len(evs), n, 2*(flows-1))
		}
	})

	t.Run("L1-CT-084/a-flow-that-ends-during-the-sweep", func(t *testing.T) {
		// The data plane ends Flows too and sends their event.
		b := newCTBench(t)
		const flows = 50
		for i := range flows {
			b.put(tcpFlow(i, 2*time.Hour))
		}
		var once sync.Once
		evs := b.sweep(func(first FlowEndEvent) {
			once.Do(func() {
				for i := range flows {
					ck, sk := tcpFlow(i, 0).keys()
					if ck.Saddr != first.Src {
						_ = b.objs.CtMain.Delete(ck)
						_ = b.objs.CtMain.Delete(sk)
					}
				}
			})
		})
		if len(evs) != 1 {
			t.Errorf("%d FLOW_END events, want 1: the other Flows already had theirs", len(evs))
		}
	})

	t.Run("L1-CT-085/which-flows-end", func(t *testing.T) {
		const est, fin = CTStateEstablished, CTStateFinWait
		for i, c := range []struct {
			name string
			flow sweepFlow
			ends bool
		}{
			{"idle for less than the timeout", tcpFlow(1, 59*time.Minute), false},
			{"idle for more than the timeout", tcpFlow(1, 61*time.Minute), true},
			{"only the server sends", sweepFlow{1, 17, time.Hour, time.Second, est, est}, false},
			{"only the client sends", sweepFlow{1, 17, time.Second, time.Hour, est, est}, false},
			{"UDP, both silent", sweepFlow{1, 17, 4 * time.Minute, 5 * time.Minute, est, est}, true},
			{"half closed by the client, silent", sweepFlow{1, 6, 11 * time.Second, 11 * time.Second, fin, est}, true},
			{"half closed by the server, silent", sweepFlow{1, 6, 11 * time.Second, 11 * time.Second, est, fin}, true},
			{"half closed, the server still sends", sweepFlow{1, 6, time.Minute, time.Second, fin, est}, false},
		} {
			b := newCTBench(t)
			b.put(c.flow)
			evs := b.sweep(nil)
			if n := b.mainEntries(); (len(evs) == 1) != c.ends || (n == 0) != c.ends {
				t.Errorf("case %d, %s: %d events and %d entries left, want it to end: %v", i, c.name, len(evs), n, c.ends)
			}
			if _, left, err := sweepCTMain(b.objs.CtMain, uint64(sweepNow), DefaultFlowTimeouts(), nil); !c.ends && (left != 2 || err != nil) {
				t.Errorf("case %d, %s: %d entries reported as left, %v; want 2", i, c.name, left, err)
			}
			if c.ends && len(evs) == 1 && (evs[0].Packets != 5 || evs[0].Bytes != 500) {
				t.Errorf("case %d, %s: event has %d packets and %d bytes, want the sum of both directions: 5 and 500", i, c.name, evs[0].Packets, evs[0].Bytes)
			}
		}
	})

	t.Run("L1-CT-088/only-one-entry-knows-about-the-reply", func(t *testing.T) {
		// Two CPUs that write the flags at once can lose one of them.
		b := newCTBench(t)
		f := sweepFlow{1, 17, 2 * time.Minute, 2 * time.Minute, CTStateEstablished, CTStateEstablished}
		b.put(f)
		ck, _ := f.keys()
		ce, _ := f.entries()
		ce.Flags = 0
		if err := b.objs.CtMain.Put(ck, ce); err != nil {
			t.Fatalf("put: %v", err)
		}
		if evs := b.sweep(nil); len(evs) != 0 {
			t.Errorf("the Flow ended after 2 minutes; with a reply, UDP has 3")
		}
	})

	t.Run("L1-CT-086/a-table-that-changes-all-the-time", func(t *testing.T) {
		b := newCTBench(t)
		const flows = 1000
		for i := range flows {
			b.put(tcpFlow(i, 0))
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				f := tcpFlow(i%flows, 0)
				ck, sk := f.keys()
				ce, se := f.entries()
				_ = b.objs.CtMain.Delete(ck)
				_ = b.objs.CtMain.Delete(sk)
				_ = b.objs.CtMain.Put(ck, ce)
				_ = b.objs.CtMain.Put(sk, se)
			}
		}()
		defer wg.Wait()
		defer close(stop)
		for i := range 200 {
			b.put(tcpFlow(flows+i, 2*time.Hour))
			var evs []FlowEndEvent
			_, err := SweepCTMain(b.objs.CtMain, uint64(sweepNow), DefaultFlowTimeouts(), func(e FlowEndEvent) { evs = append(evs, e) })
			if err != nil || len(evs) != 1 {
				t.Fatalf("sweep %d: %d Flows ended, error %v; want the expired one", i, len(evs), err)
			}
		}
	})

	t.Run("L1-CT-087/timeouts-shorten-when-the-table-fills-up", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			flows int // of testCTEntries/2 that fit
			ended int
		}{
			{"half full", testCTEntries / 4, testCTEntries / 4 / 64},
			{"full", testCTEntries / 2, testCTEntries / 4},
		} {
			b := newCTBench(t)
			for i := range c.flows {
				idle := 10 * time.Minute
				switch {
				case i%64 == 0:
					idle = 2 * time.Hour // ends in the first pass
				case i%2 == 0:
					idle = 30 * time.Minute // ends only in the second one
				}
				b.put(tcpFlow(i, idle))
			}
			if evs := b.sweep(nil); len(evs) != c.ended {
				t.Errorf("%s: %d Flows ended, want %d", c.name, len(evs), c.ended)
			}
		}
	})
}

// TestSweepManyBatches sweeps a table that does not fit in one batch.
func TestSweepManyBatches(t *testing.T) {
	const flows = 3 * sweepBatch
	dp, err := Load(Options{MaxFlows: 2 * flows})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	for i := range flows {
		seen := uint64(sweepNow)
		if i%2 == 0 {
			seen = uint64(sweepNow - 2*time.Hour)
		}
		addr := mappedIPv4(10, 1, byte(i>>8), byte(i)) // #nosec G115 -- the two low bytes of the index
		k, peer := songbirdCtKey{Saddr: addr, Proto: 6}, songbirdCtKey{Daddr: addr, Proto: 6}
		for key, v := range map[songbirdCtKey]songbirdCtEntry{
			k:    {LastSeenNs: seen, State: CTStateEstablished, Peer: peer},
			peer: {LastSeenNs: seen, State: CTStateEstablished, Flags: CTFlagReply, Peer: k},
		} {
			if err := dp.objs.CtMain.Put(key, v); err != nil {
				t.Fatalf("put: %v", err)
			}
		}
	}
	seen := map[[16]byte]int{}
	ended, left, err := sweepCTMain(dp.objs.CtMain, uint64(sweepNow), DefaultFlowTimeouts(), func(e FlowEndEvent) { seen[e.Src]++ })
	if err != nil || ended != flows/2 || left != flows || len(seen) != flows/2 {
		t.Errorf("%d Flows ended, %d of them different, %d entries left, %v; want %d Flows and %d entries", ended, len(seen), left, err, flows/2, flows)
	}
}

// TestDataplaneSweep sweeps both tables of the real data plane with its clock and its
// configured timeouts.
// Verifies-part: R-045.2
func TestDataplaneSweep(t *testing.T) {
	dp, err := Load(Options{MaxFlows: 100})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	if got, err := dp.flowTimeouts(); err != nil || got != DefaultFlowTimeouts() {
		t.Errorf("timeouts of a new data plane: %+v, %v; want the defaults", got, err)
	}
	if err := dp.SetFlowTimeouts(FlowTimeouts{1, 2, 3, 4, 5, 6}); err != nil {
		t.Fatalf("SetFlowTimeouts: %v", err)
	}
	var raw songbirdCtTimeoutsVal
	if err := dp.objs.CtTimeouts.Lookup(uint32(0), &raw); err != nil {
		t.Fatalf("lookup ct_timeouts: %v", err)
	}
	if want := (songbirdCtTimeoutsVal{TcpEstNs: 1, TcpHsNs: 2, TcpCloseNs: 3, UdpNs: 4, UdpBiNs: 5, IcmpNs: 6}); raw != want {
		t.Errorf("ct_timeouts is %+v, want %+v", raw, want)
	}
	if err := dp.SetFlowTimeouts(FlowTimeouts{UDP: time.Second, UDPBidirectional: 5 * time.Second}); err != nil {
		t.Fatalf("SetFlowTimeouts: %v", err)
	}
	want := DefaultFlowTimeouts()
	want.UDP, want.UDPBidirectional = time.Second, 5*time.Second
	if got, err := dp.flowTimeouts(); err != nil || got != want {
		t.Errorf("timeouts: %+v, %v; want %+v", got, err, want)
	}

	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatalf("clock_gettime: %v", err)
	}
	// Three Flows in each table: idle for 2, 4 and 6 seconds. Not longer, because the
	// clock starts at boot and a CI machine is only minutes old.
	for i := range 3 {
		seen := uint64(ts.Nano()) - uint64(2*(i+1))*uint64(time.Second) // #nosec G115 -- a small number of seconds
		k := songbirdCtKey{Saddr: mappedIPv4(10, 0, 0, byte(i)), Sport: 1, Proto: 17}
		peer := songbirdCtKey{Daddr: k.Saddr, Dport: 1, Proto: 17}
		e := songbirdCtEntry{LastSeenNs: seen, State: CTStateEstablished, Flags: CTFlagSeenReply, Peer: peer}
		re := e
		re.Peer, re.Flags = k, CTFlagSeenReply|CTFlagReply
		for key, v := range map[songbirdCtKey]songbirdCtEntry{k: e, peer: re} {
			if err := dp.objs.CtMain.Put(key, v); err != nil {
				t.Fatalf("put: %v", err)
			}
			if err := dp.objs.CtPending.Put(key, songbirdCtPendingEntry{E: v}); err != nil {
				t.Fatalf("put: %v", err)
			}
		}
	}
	events := 0
	res, err := dp.Sweep(func(FlowEndEvent) { events++ })
	if want := (SweepResult{Ended: 2, Entries: 4, Capacity: 200}); err != nil || res != want || events != 2 {
		t.Errorf("Sweep: %+v, %d events, %v; want %+v and 2 events: one Flow of each table is older than 5 seconds", res, events, err, want)
	}
}
