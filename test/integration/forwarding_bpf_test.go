//go:build bpf

package integration

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

func readEvents(t *testing.T, rd *ringbuf.Reader) []bpf.FlowEvent {
	t.Helper()
	var out []bpf.FlowEvent
	rd.SetDeadline(time.Now().Add(50 * time.Millisecond))
	for {
		rec, err := rd.Read()
		if err != nil {
			type timeouter interface{ Timeout() bool }
			var te timeouter
			if errors.Is(err, ringbuf.ErrClosed) || (errors.As(err, &te) && te.Timeout()) {
				break
			}
			t.Fatalf("ringbuf read: %v", err)
		}
		ev, err := bpf.DecodeFlowEvent(rec.RawSample)
		if err != nil {
			t.Fatalf("DecodeFlowEvent: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

// TestSuiteS5ForwardingAndFiltering implements Test Plan §6 suite S5 (L2):
// stateful TCP/UDP/ICMP forwarding across two Interfaces + 802.1Q VLAN,
// unsolicited inbound dropped & logged, and PMTUD via ICMP RELATED.
// Verifies: R-001.2, R-026, R-033, R-045, R-045.1
func TestSuiteS5ForwardingAndFiltering(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5", VLAN: true})

	dp, err := bpf.Load(bpf.Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })

	const (
		ifLan     uint16 = 1
		ifWan     uint16 = 2
		ifLanVLAN uint16 = 3
	)

	idxLan := top.IfIndex(t, top.FWNS, "fw-lan")
	idxWan := top.IfIndex(t, top.FWNS, "fw-wan")
	idxLanVLAN := top.IfIndex(t, top.FWNS, "fw-lan.100")

	// Register physical and VLAN logical interfaces (both ingress and FIB egress keys).
	regs := []struct {
		phys uint32
		vid  uint16
		lid  uint16
	}{
		{uint32(idxLan), 0, ifLan},                // #nosec G115 -- valid ifindex
		{uint32(idxWan), 0, ifWan},                // #nosec G115 -- valid ifindex
		{uint32(idxLan), netns.VLANID, ifLanVLAN}, // #nosec G115 -- valid ifindex (ingress tagged on parent)
		{uint32(idxLanVLAN), 0, ifLanVLAN},        // #nosec G115 -- valid ifindex (FIB egress on VLAN netdev)
	}
	for _, r := range regs {
		if err := dp.RegisterInterface(r.phys, r.vid, r.lid); err != nil {
			t.Fatalf("RegisterInterface(%+v): %v", r, err)
		}
	}

	// Register firewall's own IPv4 addresses for anti-spoof & local-in.
	for _, item := range []struct {
		ip  [4]byte
		lid uint16
	}{
		{[4]byte{10, 50, 1, 1}, ifLan},
		{[4]byte{10, 50, 2, 1}, ifWan},
		{[4]byte{10, 50, 100, 1}, ifLanVLAN},
	} {
		if err := dp.RegisterLocalIPv4(item.ip, item.lid); err != nil {
			t.Fatalf("RegisterLocalIPv4: %v", err)
		}
	}

	// Policies: allow lan -> wan (TCP 8080, UDP 9090, ICMP echo) and lan.100 -> wan (ICMP echo).
	// Intentionally NO wan -> lan RuleSet (Default Deny on unsolicited inbound!).
	rulesets := []classify.RuleSet{
		{
			ID: 0, InIf: ifLan, OutIf: ifWan,
			Rules: []classify.Rule{
				{Name: "allow-tcp-8080", Services: []classify.ServiceEntry{{Proto: classify.ProtoTCP, Ports: []classify.PortRange{{Min: 8080, Max: 8080}}}}, Action: classify.ActionAccept},
				{Name: "allow-udp-9090", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 9090, Max: 9090}}}}, Action: classify.ActionAccept},
				{Name: "allow-icmp-echo", Services: []classify.ServiceEntry{{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(8)}}}, Action: classify.ActionAccept},
			},
		},
		{
			ID: 1, InIf: ifLanVLAN, OutIf: ifWan,
			Rules: []classify.Rule{
				{Name: "allow-vlan-icmp", Services: []classify.ServiceEntry{{Proto: classify.ProtoICMP, Ports: []classify.PortRange{classify.ICMPType(8)}}}, Action: classify.ActionAccept},
			},
		},
	}
	comp, err := classify.Compile(rulesets)
	if err != nil {
		t.Fatalf("classify.Compile: %v", err)
	}
	if err := dp.LoadGeneration(1, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}

	// Attach XDP to both managed physical interfaces of fw.
	var links []*bpf.Attachment
	top.WithNS(t, top.FWNS, func() {
		for _, idx := range []int{idxLan, idxWan} {
			l, err := dp.Attach(idx)
			if err != nil {
				t.Fatalf("Attach(%d): %v", idx, err)
			}
			links = append(links, l)
		}
	})
	t.Cleanup(func() {
		for _, l := range links {
			_ = l.Close()
		}
	})

	rd, err := ringbuf.NewReader(dp.EventsMap())
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })

	// L2-FWD-001: Stateful TCP forwarding across lan -> wan (reply accepted via CT without wan->lan Policy).
	t.Run("L2-FWD-001/stateful-tcp-forwarding", func(t *testing.T) {
		_ = readEvents(t, rd)
		srvReady := make(chan net.Listener, 1)
		srvErr := make(chan error, 1)
		go func() {
			err := netns.WithNSErr(top.ServerNS, func() {
				ln, lerr := net.Listen("tcp4", netns.ServerIP+":8080")
				if lerr != nil {
					srvErr <- lerr
					return
				}
				srvReady <- ln
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			})
			if err != nil {
				srvErr <- err
			}
		}()

		var ln net.Listener
		select {
		case ln = <-srvReady:
			defer func() { _ = ln.Close() }()
		case err := <-srvErr:
			t.Fatalf("TCP echo server failed: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for TCP echo server")
		}

		var reply string
		top.WithNS(t, top.ClientNS, func() {
			conn, derr := net.DialTimeout("tcp4", netns.ServerIP+":8080", 2*time.Second)
			if derr != nil {
				t.Fatalf("TCP dial failed: %v", derr)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := conn.Write([]byte("songbird-tcp")); werr != nil {
				t.Fatalf("TCP write: %v", werr)
			}
			buf := make([]byte, 32)
			n, rerr := conn.Read(buf)
			if rerr != nil {
				t.Fatalf("TCP read: %v", rerr)
			}
			reply = string(buf[:n])
		})
		if reply != "songbird-tcp" {
			t.Fatalf("TCP echo = %q, want %q", reply, "songbird-tcp")
		}

		evs := readEvents(t, rd)
		foundNew := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowNew && ev.Proto == 6 {
				foundNew = true
				break
			}
		}
		if !foundNew {
			t.Errorf("expected FLOW_NEW TCP event on ringbuf, got %+v", evs)
		}
	})

	// L2-FWD-002: Stateful UDP & ICMP forwarding.
	t.Run("L2-FWD-002/stateful-udp-and-icmp", func(t *testing.T) {
		top.Exec(t, top.ClientNS, "ping", "-c", "2", "-W", "1", netns.ServerIP)

		udpReady := make(chan net.PacketConn, 1)
		go func() {
			_ = netns.WithNSErr(top.ServerNS, func() {
				pc, perr := net.ListenPacket("udp4", netns.ServerIP+":9090")
				if perr != nil {
					return
				}
				udpReady <- pc
				buf := make([]byte, 64)
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr == nil {
					_, _ = pc.WriteTo(buf[:n], addr)
				}
			})
		}()

		var pc net.PacketConn
		select {
		case pc = <-udpReady:
			defer func() { _ = pc.Close() }()
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for UDP echo server")
		}

		var got string
		top.WithNS(t, top.ClientNS, func() {
			c, derr := net.DialTimeout("udp4", netns.ServerIP+":9090", 2*time.Second)
			if derr != nil {
				t.Fatalf("UDP dial: %v", derr)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := c.Write([]byte("songbird-udp")); werr != nil {
				t.Fatalf("UDP write: %v", werr)
			}
			buf := make([]byte, 32)
			n, rerr := c.Read(buf)
			if rerr != nil {
				t.Fatalf("UDP read: %v", rerr)
			}
			got = string(buf[:n])
		})
		if got != "songbird-udp" {
			t.Fatalf("UDP echo = %q, want %q", got, "songbird-udp")
		}
	})

	// L2-FWD-003: Unsolicited inbound (server -> client) dropped and logged (R-033, R-026, R-045).
	t.Run("L2-FWD-003/unsolicited-inbound-dropped-and-logged", func(t *testing.T) {
		_ = readEvents(t, rd)
		out, err := top.ExecAllowFail(top.ServerNS, "ping", "-c", "2", "-W", "1", netns.ClientIP)
		if err == nil {
			t.Fatalf("expected unsolicited inbound ping from server to client to fail, but succeeded:\n%s", out)
		}
		evs := readEvents(t, rd)
		foundDrop := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.InIf == ifWan {
				foundDrop = true
				break
			}
		}
		if !foundDrop {
			t.Errorf("expected FLOW_DROP event for unsolicited inbound on wan, got %+v", evs)
		}
	})

	// L2-FWD-004: 802.1Q VLAN stateful forwarding (R-001.2).
	t.Run("L2-FWD-004/vlan-stateful-forwarding", func(t *testing.T) {
		// Ensure route to server via VLAN gateway on client.
		top.Exec(t, top.ClientNS, "ip", "route", "replace", netns.ServerIP+"/32", "via", netns.FWLanVLANIP, "dev", "cli0.100")
		t.Cleanup(func() {
			_, _ = top.ExecAllowFail(top.ClientNS, "ip", "route", "del", netns.ServerIP+"/32")
		})
		_ = readEvents(t, rd)
		top.Exec(t, top.ClientNS, "ping", "-c", "2", "-W", "1", "-I", netns.ClientVLANIP, netns.ServerIP)
		// The LAN has a Policy for ping too, so check that this was VLAN traffic.
		for _, ev := range readEvents(t, rd) {
			if ev.Kind == bpf.EventKindFlowNew {
				if ev.InIf != ifLanVLAN {
					t.Errorf("FLOW_NEW with in_if %d, want %d (the VLAN)", ev.InIf, ifLanVLAN)
				}
				return
			}
		}
		t.Errorf("no FLOW_NEW event")
	})

	// L2-FWD-005: Path MTU Discovery via ICMP RELATED (R-045.1).
	t.Run("L2-FWD-005/pmtud-icmp-related", func(t *testing.T) {
		top.SetMTU(t, top.FWNS, "fw-wan", 1280)
		top.SetMTU(t, top.ServerNS, "srv0", 1280)
		t.Cleanup(func() {
			top.SetMTU(t, top.FWNS, "fw-wan", 1500)
			top.SetMTU(t, top.ServerNS, "srv0", 1500)
		})

		// First establish an ICMP flow, then send an oversized DF packet (1372 B payload + 28 B headers = 1400 B > 1280 MTU).
		top.Exec(t, top.ClientNS, "ping", "-c", "1", "-W", "1", netns.ServerIP)
		out, _ := top.ExecAllowFail(top.ClientNS, "ping", "-c", "2", "-W", "1", "-M", "do", "-s", "1372", netns.ServerIP)
		if !strings.Contains(out, "Frag needed") && !strings.Contains(out, "Message too long") && !strings.Contains(out, "mtu=1280") {
			t.Fatalf("expected PMTUD ICMP Frag Needed / mtu=1280 feedback, got:\n%s", out)
		}
		// Smaller packet within 1280 MTU succeeds.
		top.Exec(t, top.ClientNS, "ping", "-c", "2", "-W", "1", "-M", "do", "-s", "1200", netns.ServerIP)
	})
}
