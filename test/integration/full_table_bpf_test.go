//go:build bpf

package integration

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

// TestSuiteS5FullTable opens more TCP connections than ct_main can hold. All of them
// must work, those in the table and those that wait for room (ADR-0023).
// Verifies-part: R-033, R-045
func TestSuiteS5FullTable(t *testing.T) {
	const (
		tableSize = 8
		more      = 24
		blob      = 300_000 // more than the numbers accepted for the ACK of a handshake

		ifLan, ifWan uint16 = 1, 2
	)
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-full"})
	dp, err := bpf.Load(bpf.Options{MaxFlows: tableSize})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	for dev, lid := range map[string]uint16{"fw-lan": ifLan, "fw-wan": ifWan} {
		idx := top.IfIndex(t, top.FWNS, dev)
		if err := dp.RegisterInterface(uint32(idx), 0, lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
		top.WithNS(t, top.FWNS, func() {
			a, err := dp.Attach(idx)
			if err != nil {
				t.Fatalf("Attach(%s): %v", dev, err)
			}
			t.Cleanup(func() { _ = a.Close() })
		})
	}
	activate := func(gen uint32, outIf uint16) {
		t.Helper()
		comp, err := classify.Compile([]classify.RuleSet{{ID: 0, InIf: ifLan, OutIf: outIf, Rules: []classify.Rule{{Action: classify.ActionAccept}}}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := dp.LoadGeneration(gen, comp); err != nil {
			t.Fatalf("LoadGeneration: %v", err)
		}
		if err := dp.SetActiveGen(gen); err != nil {
			t.Fatalf("SetActiveGen: %v", err)
		}
	}
	activate(1, ifWan)
	startTCPEchoInNS(t, top.ServerNS, netns.ServerIP+":9090")

	dial := func(i int) net.Conn {
		t.Helper()
		var c net.Conn
		var err error
		top.WithNS(t, top.ClientNS, func() { c, err = net.DialTimeout("tcp4", netns.ServerIP+":9090", 2*time.Second) })
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	// echo sends n bytes and waits until they are back.
	echo := func(c net.Conn, n int) error {
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		sent := make(chan error, 1)
		go func() { _, err := c.Write(make([]byte, n)); sent <- err }()
		if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
			return err
		}
		return <-sent
	}

	var conns []net.Conn
	for i := range tableSize + more {
		c := dial(i)
		if err := echo(c, 10); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	all := func(t *testing.T, n int, works bool) {
		t.Helper()
		for i, c := range conns {
			if err := echo(c, n); (err == nil) != works {
				t.Errorf("connection %d of %d (table size %d): %v, want it to work: %v", i, len(conns), tableSize, err, works)
			}
		}
	}
	t.Run("L2-FULL-001/every-connection-works", func(t *testing.T) { all(t, blob, true) })
	t.Run("L2-FULL-002/and-after-a-policy-change", func(t *testing.T) {
		activate(2, ifWan)
		all(t, blob, true)
	})
	t.Run("L2-FULL-004/the-sweeper-makes-room", func(t *testing.T) {
		res, err := dp.Sweep(nil)
		if err != nil || res.Entries != 2*tableSize || res.Ended != 0 {
			t.Fatalf("Sweep: %+v, %v; want a full table and nothing to end", res, err)
		}
		if err := dp.SetFlowTimeouts(bpf.FlowTimeouts{TCPClosing: 50 * time.Millisecond}); err != nil {
			t.Fatalf("SetFlowTimeouts: %v", err)
		}
		for _, c := range conns[:tableSize] {
			_ = c.Close()
		}
		conns = conns[tableSize:]
		time.Sleep(200 * time.Millisecond)
		var ended []bpf.FlowEndEvent
		if res, err = dp.Sweep(func(e bpf.FlowEndEvent) { ended = append(ended, e) }); err != nil || res.Entries != 0 || len(ended) != tableSize {
			t.Fatalf("Sweep: %+v, %d events, %v; want an empty table and %d events", res, len(ended), err, tableSize)
		}
		for _, e := range ended {
			if e.Dport != 9090>>8|9090&0xff<<8 || e.Bytes < 2*blob {
				t.Errorf("event %+v: want the tuple of the client and all bytes of both directions", e)
			}
		}
		all(t, 10, true)
		if res, err = dp.Sweep(nil); err != nil || res.Entries != 2*tableSize {
			t.Errorf("Sweep: %+v, %v; want a full table again: waiting connections must have moved", res, err)
		}
		all(t, blob, true)
	})
	t.Run("L2-FULL-003/a-forbidden-connection-ends-wherever-it-is", func(t *testing.T) {
		activate(3, ifWan+1)
		for _, c := range conns {
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = c.Write([]byte("x"))
		}
		time.Sleep(300 * time.Millisecond)
		buf := make([]byte, 1)
		for i, c := range conns {
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			if n, _ := c.Read(buf); n != 0 {
				t.Errorf("connection %d still works after a Policy change that forbids it", i)
			}
		}
	})
}
