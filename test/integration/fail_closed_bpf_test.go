//go:build bpf

package integration

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

const (
	dropNoRuleset     uint16 = 4
	dropUnmanagedIf   uint16 = 14
	dropNotRoutable   uint16 = 15
	unownedFirewallIP        = "10.99.0.1"
	// Second hosts for DHCP, whose source port is also a listening port.
	client2IP = "10.50.1.3"
	server2IP = "10.50.2.3"
)

// udpInbox listens on addr in ns and returns the payloads it receives.
func udpInbox(t *testing.T, ns, addr string) <-chan string {
	t.Helper()
	var pc net.PacketConn
	var err error
	if nerr := netns.WithNSErr(ns, func() { pc, err = net.ListenPacket("udp4", addr) }); nerr != nil || err != nil {
		t.Fatalf("listen %s in %s: %v %v", addr, ns, nerr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ch := make(chan string, 16)
	go func() {
		buf := make([]byte, 256)
		for {
			n, _, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			ch <- string(buf[:n])
		}
	}()
	return ch
}

// sendUDP sends one datagram from ns; srcPort 0 means any port.
func sendUDP(t *testing.T, ns, srcIP string, srcPort int, dstIP string, dstPort int, payload string) {
	t.Helper()
	var err error
	if nerr := netns.WithNSErr(ns, func() {
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0); err != nil {
			return
		}
		defer func() { _ = unix.Close(fd) }()
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
			return
		}
		src := unix.SockaddrInet4{Port: srcPort}
		copy(src.Addr[:], net.ParseIP(srcIP).To4())
		if err = unix.Bind(fd, &src); err != nil {
			return
		}
		dst := unix.SockaddrInet4{Port: dstPort}
		copy(dst.Addr[:], net.ParseIP(dstIP).To4())
		err = unix.Sendto(fd, []byte(payload), 0, &dst)
	}); nerr != nil || err != nil {
		t.Fatalf("send %s:%d -> %s:%d in %s: %v %v", srcIP, srcPort, dstIP, dstPort, ns, nerr, err)
	}
}

func received(ch <-chan string, payload string, wait time.Duration) bool {
	deadline := time.After(wait)
	for {
		select {
		case got := <-ch:
			if got == payload {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

// sendFrame puts a raw Ethernet frame on ifname.
func sendFrame(t *testing.T, top *netns.Topology, ns, ifname string, frame []byte) {
	t.Helper()
	idx := top.IfIndex(t, ns, ifname)
	var err error
	top.WithNS(t, ns, func() {
		var fd int
		if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0); err != nil {
			return
		}
		defer func() { _ = unix.Close(fd) }()
		err = unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: idx, Halen: 6})
	})
	if err != nil {
		t.Fatalf("send frame on %s: %v", ifname, err)
	}
}

func hwAddr(t *testing.T, top *netns.Topology, ns, ifname string) net.HardwareAddr {
	t.Helper()
	out := top.Exec(t, ns, "cat", "/sys/class/net/"+ifname+"/address")
	mac, err := net.ParseMAC(out[:17])
	if err != nil {
		t.Fatalf("MAC of %s: %v", ifname, err)
	}
	return mac
}

// udpFrame builds Ethernet + VLAN tags + IPv4 + UDP (UDP checksum 0 = not used).
func udpFrame(dst, src net.HardwareAddr, vids []uint16, srcIP, dstIP string, dport uint16, payload string) []byte {
	b := append(append([]byte{}, dst...), src...)
	for _, vid := range vids {
		b = binary.BigEndian.AppendUint16(b, 0x8100)
		b = binary.BigEndian.AppendUint16(b, vid)
	}
	b = binary.BigEndian.AppendUint16(b, 0x0800)
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(payload))) // #nosec G115 -- short test payload
	copy(ip[12:], net.ParseIP(srcIP).To4())
	copy(ip[16:], net.ParseIP(dstIP).To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum)) // #nosec G115 -- folded to 16 bits
	b = append(b, ip...)
	b = binary.BigEndian.AppendUint16(b, 40000)
	b = binary.BigEndian.AppendUint16(b, dport)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(payload))) // #nosec G115 -- short test payload
	b = binary.BigEndian.AppendUint16(b, 0)
	return append(b, payload...)
}

// TestSuiteS5FailClosed sends traffic that no Policy permits along the paths
// where XDP does not reach a Policy. All of it must be dropped and logged.
// Verifies-part: R-033, R-056, R-026
func TestSuiteS5FailClosed(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-fc", VLAN: true})
	dp, err := bpf.Load()
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })

	const (
		ifLan uint16 = 1
		ifWan uint16 = 2
	)
	idxLan := top.IfIndex(t, top.FWNS, "fw-lan")
	idxWan := top.IfIndex(t, top.FWNS, "fw-wan")
	// fw-lan.100 exists in the kernel, but Songbird does not know it.
	for idx, lid := range map[int]uint16{idxLan: ifLan, idxWan: ifWan} {
		if err := dp.RegisterInterface(uint32(idx), 0, lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
	}
	for ip, lid := range map[[4]byte]uint16{{10, 50, 1, 1}: ifLan, {10, 50, 2, 1}: ifWan} {
		if err := dp.RegisterLocalIPv4(ip, lid); err != nil {
			t.Fatalf("RegisterLocalIPv4: %v", err)
		}
	}
	// The only Policy: lan -> wan, UDP 9090. The LAN has a DHCP server.
	comp, err := classify.Compile([]classify.RuleSet{{
		ID: 0, InIf: ifLan, OutIf: ifWan,
		Rules: []classify.Rule{{Name: "udp-9090", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 9090, Max: 9090}}}}, Action: classify.ActionAccept}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := dp.LoadGeneration(0, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(0, 1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}
	if err := dp.SetLocalInConfig(ifLan, bpf.LocalInConfig{DHCPActive: true}); err != nil {
		t.Fatalf("SetLocalInConfig: %v", err)
	}
	top.Exec(t, top.FWNS, "ip", "addr", "add", unownedFirewallIP+"/32", "dev", "lo")
	top.Exec(t, top.ClientNS, "ip", "addr", "add", client2IP+"/24", "dev", "cli0")
	top.Exec(t, top.ServerNS, "ip", "addr", "add", server2IP+"/24", "dev", "srv0")

	top.WithNS(t, top.FWNS, func() {
		for _, idx := range []int{idxLan, idxWan} {
			var l link.Link
			if l, err = dp.AttachXDP(idx); err != nil {
				t.Fatalf("AttachXDP(%d): %v", idx, err)
			}
			t.Cleanup(func() { _ = l.Close() })
		}
	})
	rd, err := ringbuf.NewReader(dp.EventsMap())
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })

	server9090 := udpInbox(t, top.ServerNS, ":9090")
	server9999 := udpInbox(t, top.ServerNS, ":9999")
	server67 := udpInbox(t, top.ServerNS, netns.ServerIP+":67")
	client68 := udpInbox(t, top.ClientNS, netns.ClientIP+":68")
	fw9999 := udpInbox(t, top.FWNS, ":9999")
	fw67 := udpInbox(t, top.FWNS, ":67")
	fw68 := udpInbox(t, top.FWNS, ":68")

	// The Policy works, so the listeners and the routes below are fine.
	sendUDP(t, top.ClientNS, netns.ClientIP, 0, netns.ServerIP, 9090, "permitted")
	if !received(server9090, "permitted", time.Second) {
		t.Fatalf("permitted traffic did not arrive")
	}

	fwLan, cli := hwAddr(t, top, top.FWNS, "fw-lan"), hwAddr(t, top, top.ClientNS, "cli0")
	for _, c := range []struct {
		name   string
		send   func(t *testing.T, payload string)
		inbox  <-chan string
		reason uint16
	}{
		{"L2-CLOSED-001/dhcp-request-ports-through-the-firewall", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, client2IP, 68, netns.ServerIP, 67, p)
		}, server67, 5},
		{"L2-CLOSED-002/dhcp-reply-ports-through-the-firewall", func(t *testing.T, p string) {
			sendUDP(t, top.ServerNS, server2IP, 67, netns.ClientIP, 68, p)
		}, client68, dropNoRuleset},
		{"L2-CLOSED-003/vlan-that-is-not-configured", func(t *testing.T, p string) {
			sendFrame(t, top, top.ClientNS, "cli0", udpFrame(fwLan, cli, []uint16{netns.VLANID}, netns.ClientVLANIP, netns.ServerIP, 9999, p))
		}, server9999, dropUnmanagedIf},
		{"L2-CLOSED-004/vlan-hidden-behind-a-priority-tag", func(t *testing.T, p string) {
			// The kernel removes the tag with id 0 and then delivers to fw-lan.100,
			// XDP must not take the frame for untagged LAN traffic.
			sendFrame(t, top, top.ClientNS, "cli0", udpFrame(fwLan, cli, []uint16{0, netns.VLANID}, netns.ClientVLANIP, netns.ServerIP, 9090, p))
		}, server9090, dropUnmanagedIf},
		{"L2-CLOSED-005/broadcast-of-the-subnet", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, "10.50.1.255", 9999, p)
		}, fw9999, dropNotRoutable},
		{"L2-CLOSED-006/limited-broadcast", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, "255.255.255.255", 9999, p)
		}, fw9999, dropNotRoutable},
		{"L2-CLOSED-007/multicast", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, "224.0.0.1", 9999, p)
		}, fw9999, dropNotRoutable},
		{"L2-CLOSED-008/address-of-the-firewall-without-an-interface", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, unownedFirewallIP, 9999, p)
		}, fw9999, dropNotRoutable},
		{"L2-CLOSED-009/destination-without-a-route", func(t *testing.T, p string) {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, "203.0.113.1", 9999, p)
		}, nil, dropNotRoutable},
	} {
		t.Run(c.name, func(t *testing.T) {
			_ = readEvents(t, rd)
			c.send(t, c.name)
			if c.inbox != nil && received(c.inbox, c.name, 300*time.Millisecond) {
				t.Errorf("the packet arrived, although no Policy permits it")
			}
			for _, ev := range readEvents(t, rd) {
				if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == c.reason {
					return
				}
			}
			t.Errorf("no FLOW_DROP event with reason %d", c.reason)
		})
	}

	t.Run("L2-CLOSED-010/dhcp-to-the-firewall-still-works", func(t *testing.T) {
		sendUDP(t, top.ClientNS, client2IP, 68, "255.255.255.255", 67, "discover")
		if !received(fw67, "discover", time.Second) {
			t.Errorf("DHCPDISCOVER (broadcast) did not reach the DHCP server")
		}
		sendUDP(t, top.ClientNS, client2IP, 68, netns.FWLanIP, 67, "renew")
		if !received(fw67, "renew", time.Second) {
			t.Errorf("DHCP renewal (unicast) did not reach the DHCP server")
		}
		sendUDP(t, top.ServerNS, server2IP, 67, "255.255.255.255", 68, "offer")
		if !received(fw68, "offer", time.Second) {
			t.Errorf("DHCPOFFER (broadcast) did not reach the DHCP client of the firewall")
		}
	})

	t.Run("L2-CLOSED-011/a-policy-for-any-destination-does-not-open-the-firewall", func(t *testing.T) {
		// The usual "lan -> internet" setup: a default route and a Policy for any
		// destination. A broadcast seems routable, but the kernel delivers it to the
		// firewall, whose own services are only opened by allowAccess.
		top.Exec(t, top.FWNS, "ip", "route", "add", "default", "via", netns.ServerIP)
		anyDst, err := classify.Compile([]classify.RuleSet{{
			ID: 0, InIf: ifLan, OutIf: ifWan,
			Rules: []classify.Rule{{Name: "any", Action: classify.ActionAccept}},
		}})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if err := dp.LoadGeneration(1, anyDst); err != nil {
			t.Fatalf("LoadGeneration: %v", err)
		}
		if err := dp.SetActiveGen(1, 2); err != nil {
			t.Fatalf("SetActiveGen: %v", err)
		}
		sendUDP(t, top.ClientNS, netns.ClientIP, 0, netns.ServerIP, 9999, "any")
		if !received(server9999, "any", time.Second) {
			t.Fatalf("permitted traffic did not arrive")
		}
		for _, dst := range []string{"255.255.255.255", "224.0.0.1", "10.50.1.255", unownedFirewallIP} {
			sendUDP(t, top.ClientNS, netns.ClientIP, 0, dst, 9999, dst)
			if received(fw9999, dst, 300*time.Millisecond) {
				t.Errorf("a packet to %s reached a service of the firewall", dst)
			}
		}
	})

	t.Run("L2-CLOSED-012/forwarding-disabled-on-the-parent-of-a-vlan", func(t *testing.T) {
		// Now the VLAN is configured, without any Policy. bpf_fib_lookup looks at
		// the forwarding flag of the parent, the kernel at the one of the VLAN.
		const ifVLAN uint16 = 3
		idxVLAN := top.IfIndex(t, top.FWNS, "fw-lan.100")
		for _, k := range []struct {
			idx int
			vid uint16
		}{{idxLan, netns.VLANID}, {idxVLAN, 0}} {
			if err := dp.RegisterInterface(uint32(k.idx), k.vid, ifVLAN); err != nil { // #nosec G115 -- valid ifindex
				t.Fatalf("RegisterInterface: %v", err)
			}
		}
		top.Exec(t, top.FWNS, "sysctl", "-qw", "net.ipv4.conf.fw-lan.forwarding=0")
		sendFrame(t, top, top.ClientNS, "cli0", udpFrame(fwLan, cli, []uint16{netns.VLANID}, netns.ClientVLANIP, netns.ServerIP, 9999, "vlan"))
		if received(server9999, "vlan", 300*time.Millisecond) {
			t.Errorf("the packet arrived, although no Policy permits it")
		}
	})
}
