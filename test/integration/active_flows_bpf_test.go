//go:build bpf

package integration

import (
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

// udpService answers every datagram with name + ":" + payload and also reports it.
func udpService(t *testing.T, ns, addr, name string) <-chan string {
	t.Helper()
	var pc net.PacketConn
	var err error
	if nerr := netns.WithNSErr(ns, func() { pc, err = net.ListenPacket("udp4", addr) }); nerr != nil || err != nil {
		t.Fatalf("listen %s in %s: %v %v", addr, ns, nerr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ch := make(chan string, 64)
	go func() {
		buf := make([]byte, 256)
		for {
			n, from, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			ch <- string(buf[:n])
			_, _ = pc.WriteTo([]byte(name+":"+string(buf[:n])), from)
		}
	}()
	return ch
}

// TestSuiteS5ActiveFlows changes the route or the Policies under an active Flow. It
// follows a new route if the Policies permit the new way, and only then.
// Verifies-part: R-033, R-045, R-054
func TestSuiteS5ActiveFlows(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-act"})
	dp, err := bpf.Load(bpf.Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })

	// A second host that has the address of the service too, behind a third card.
	const (
		otherNS, otherIP = "sb-s5-act-other", "10.50.9.2"
		service          = "10.60.0.1"
	)
	_ = exec.Command("ip", "netns", "del", otherNS).Run()
	if out, err := exec.Command("ip", "netns", "add", otherNS).CombinedOutput(); err != nil {
		t.Fatalf("create %s: %v %s", otherNS, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", otherNS).Run() })
	top.Exec(t, top.FWNS, "ip", "link", "add", "fw-other", "type", "veth", "peer", "name", "oth0")
	top.Exec(t, top.FWNS, "ip", "link", "set", "oth0", "netns", otherNS)
	top.Exec(t, top.FWNS, "ip", "addr", "add", "10.50.9.1/24", "dev", "fw-other")
	top.Exec(t, top.FWNS, "ip", "link", "set", "fw-other", "up")
	top.Exec(t, otherNS, "ip", "addr", "add", otherIP+"/24", "dev", "oth0")
	top.Exec(t, otherNS, "ip", "link", "set", "oth0", "up")
	top.Exec(t, otherNS, "ip", "route", "add", "default", "via", "10.50.9.1")
	for _, ns := range []string{top.ServerNS, otherNS} {
		top.Exec(t, ns, "ip", "link", "set", "lo", "up")
		top.Exec(t, ns, "ip", "addr", "add", service+"/32", "dev", "lo")
	}
	route := func(t *testing.T, via, dev string) {
		t.Helper()
		top.Exec(t, top.FWNS, "ip", "route", "replace", service+"/32", "via", via, "dev", dev)
	}
	toWan := func(t *testing.T) { t.Helper(); route(t, netns.ServerIP, "fw-wan") }
	toOther := func(t *testing.T) { t.Helper(); route(t, otherIP, "fw-other") }
	toWan(t)

	const ifLan, ifWan, ifOther uint16 = 1, 2, 4
	attach := func(t *testing.T, dev string, lid uint16) (a *bpf.Attachment) {
		t.Helper()
		idx := top.IfIndex(t, top.FWNS, dev)
		if err := dp.RegisterInterface(uint32(idx), 0, lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
		top.WithNS(t, top.FWNS, func() {
			if a, err = dp.Attach(idx); err != nil {
				t.Fatalf("Attach(%s): %v", dev, err)
			}
			t.Cleanup(func() { _ = a.Close() })
		})
		return a
	}
	lan := attach(t, "fw-lan", ifLan)
	attach(t, "fw-wan", ifWan)

	gen := uint32(0)
	permit := func(t *testing.T, outIfs ...uint16) {
		t.Helper()
		var rs []classify.RuleSet
		for i, out := range outIfs {
			rs = append(rs, classify.RuleSet{ID: uint16(i), InIf: ifLan, OutIf: out, Rules: []classify.Rule{{Action: classify.ActionAccept}}}) // #nosec G115 -- small index
		}
		comp, err := classify.Compile(rs)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		gen++
		if err := dp.LoadGeneration(gen, comp); err != nil {
			t.Fatalf("LoadGeneration: %v", err)
		}
		if err := dp.SetActiveGen(gen); err != nil {
			t.Fatalf("SetActiveGen: %v", err)
		}
	}
	atServer := udpService(t, top.ServerNS, service+":9999", "wan")
	atOther := udpService(t, otherNS, service+":9999", "other")

	// client returns a socket with its own port, so every subtest has its own Flow.
	type socket struct{ net.Conn }
	client := func(t *testing.T) socket {
		t.Helper()
		var c net.Conn
		if nerr := netns.WithNSErr(top.ClientNS, func() { c, err = net.Dial("udp4", service+":9999") }); nerr != nil || err != nil {
			t.Fatalf("dial: %v %v", nerr, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return socket{c}
	}
	// ask sends a datagram and returns the answer, "" if there is none.
	ask := func(t *testing.T, s socket, payload string) string {
		t.Helper()
		if _, err := s.Write([]byte(payload)); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = s.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		buf := make([]byte, 256)
		n, err := s.Read(buf)
		if err != nil {
			return ""
		}
		return string(buf[:n])
	}
	want := func(t *testing.T, s socket, payload, answer string) {
		t.Helper()
		if got := ask(t, s, payload); got != answer {
			t.Errorf("sent %q, got the answer %q, want %q", payload, got, answer)
		}
	}
	// open starts a Flow through the WAN; the second packet confirms it.
	open := func(t *testing.T) socket {
		t.Helper()
		toWan(t)
		s := client(t)
		want(t, s, "1", "wan:1")
		want(t, s, "2", "wan:2")
		return s
	}

	permit(t, ifWan)
	t.Run("L2-ACT-001/to-a-card-that-is-not-in-the-configuration", func(t *testing.T) {
		s := open(t)
		toOther(t)
		_ = ask(t, s, "secret-1")
		if received(atOther, "secret-1", 200*time.Millisecond) {
			t.Errorf("the packet left through a card without Policies")
		}
		toWan(t)
		want(t, s, "back", "wan:back")
	})

	attach(t, "fw-other", ifOther)
	permit(t, ifWan, ifOther)
	t.Run("L2-ACT-002/to-a-permitted-interface-and-back", func(t *testing.T) {
		s := open(t)
		toOther(t)
		want(t, s, "3", "other:3")
		want(t, s, "4", "other:4")
		toWan(t)
		want(t, s, "5", "wan:5")
	})
	t.Run("L2-ACT-003/before-the-flow-is-confirmed", func(t *testing.T) {
		toWan(t)
		s := client(t)
		want(t, s, "1", "wan:1")
		toOther(t)
		want(t, s, "2", "other:2")
		want(t, s, "3", "other:3")
	})

	permit(t, ifWan)
	t.Run("L2-ACT-004/to-a-forbidden-interface", func(t *testing.T) {
		s := open(t)
		toOther(t)
		_ = ask(t, s, "secret-4")
		if received(atOther, "secret-4", 200*time.Millisecond) {
			t.Errorf("the packet left through an Interface that no Policy permits")
		}
	})

	t.Run("L2-ACT-005/policies-change-while-the-route-is-elsewhere", func(t *testing.T) {
		s := open(t)
		permit(t, ifOther) // the WAN is forbidden now
		toOther(t)
		want(t, s, "3", "other:3")
		toWan(t)
		_ = ask(t, s, "secret-5")
		if received(atServer, "secret-5", 200*time.Millisecond) {
			t.Errorf("the packet left through the WAN, which the new Policies forbid")
		}
	})

	permit(t, ifWan, ifOther)
	t.Run("L2-ACT-007/same-ports-again-after-the-route-has-moved", func(t *testing.T) {
		if err := dp.SetFlowTimeouts(bpf.FlowTimeouts{UDP: 300 * time.Millisecond, UDPBidirectional: 300 * time.Millisecond}); err != nil {
			t.Fatalf("SetFlowTimeouts: %v", err)
		}
		defer func() { _ = dp.SetFlowTimeouts(bpf.FlowTimeouts{}) }()
		s := open(t)
		time.Sleep(600 * time.Millisecond) // expired, but nobody has swept it
		toOther(t)
		want(t, s, "3", "other:3")
		want(t, s, "4", "other:4")
	})

	permit(t, ifWan)
	t.Run("L2-ACT-006/policies-change-while-xdp-is-missing", func(t *testing.T) {
		s := open(t)
		if err := lan.Close(); err != nil {
			t.Fatalf("detach: %v", err)
		}
		want(t, s, "3", "wan:3") // still permitted
		permit(t, ifOther)
		_ = ask(t, s, "secret-6")
		if received(atServer, "secret-6", 200*time.Millisecond) {
			t.Errorf("the packet left although the new Policies forbid it")
		}
	})
}
