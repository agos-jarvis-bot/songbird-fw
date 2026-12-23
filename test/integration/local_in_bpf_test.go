//go:build bpf

package integration

import (
	"io"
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
	dropLocalInDenied   uint16 = 7
	dropFragmentDropped uint16 = 11
)

func sendRawIPv4Frag(t *testing.T, ns, srcIP, dstIP string, fragOff uint16) {
	t.Helper()
	src := net.ParseIP(srcIP).To4()
	dst := net.ParseIP(dstIP).To4()
	pkt := make([]byte, 20+16)
	pkt[0] = (4 << 4) | 5
	pkt[2] = 0
	pkt[3] = byte(len(pkt)) // #nosec G115 -- fixed 36-byte packet, fits in the IPv4 total-length byte
	pkt[4] = 0x12
	pkt[5] = 0x34
	pkt[6] = byte(fragOff >> 8)
	pkt[7] = byte(fragOff & 0xff)
	pkt[8] = 64
	pkt[9] = unix.IPPROTO_UDP
	copy(pkt[12:16], src)
	copy(pkt[16:20], dst)

	var sa unix.SockaddrInet4
	copy(sa.Addr[:], dst)
	var sendErr error
	if err := netns.WithNSErr(ns, func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		if err != nil {
			sendErr = err
			return
		}
		defer func() { _ = unix.Close(fd) }()
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
			sendErr = err
			return
		}
		sendErr = unix.Sendto(fd, pkt, 0, &sa)
	}); err != nil {
		t.Fatalf("WithNSErr(%s): %v", ns, err)
	}
	if sendErr != nil {
		t.Fatalf("sendRawIPv4Frag(%s -> %s): %v", srcIP, dstIP, sendErr)
	}
}

func sendUDPFromPort(ns string, localPort int, dstAddr string) error {
	var sendErr error
	_ = netns.WithNSErr(ns, func() {
		raddr, err := net.ResolveUDPAddr("udp4", dstAddr)
		if err != nil {
			sendErr = err
			return
		}
		c, err := net.DialUDP("udp4", &net.UDPAddr{Port: localPort}, raddr)
		if err != nil {
			sendErr = err
			return
		}
		defer func() { _ = c.Close() }()
		_, sendErr = c.Write([]byte("dhcp-probe"))
	})
	return sendErr
}

// startTCPEchoInNS starts a one-shot TCP echo listener inside ns on addr and
// returns the listener once bound.
func startTCPEchoInNS(t *testing.T, ns, addr string) net.Listener {
	t.Helper()
	ready := make(chan net.Listener, 1)
	errCh := make(chan error, 1)
	go func() {
		err := netns.WithNSErr(ns, func() {
			ln, lerr := net.Listen("tcp4", addr)
			if lerr != nil {
				errCh <- lerr
				return
			}
			ready <- ln
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					_, _ = io.Copy(c, c)
				}(conn)
			}
		})
		if err != nil {
			errCh <- err
		}
	}()
	select {
	case ln := <-ready:
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	case err := <-errCh:
		t.Fatalf("listen %s in %s: %v", addr, ns, err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out listening %s in %s", addr, ns)
	}
	return nil
}

func startUDPEchoInNS(t *testing.T, ns, addr string) net.PacketConn {
	t.Helper()
	ready := make(chan net.PacketConn, 1)
	errCh := make(chan error, 1)
	go func() {
		err := netns.WithNSErr(ns, func() {
			pc, perr := net.ListenPacket("udp4", addr)
			if perr != nil {
				errCh <- perr
				return
			}
			ready <- pc
			buf := make([]byte, 128)
			for {
				n, raddr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], raddr)
			}
		})
		if err != nil {
			errCh <- err
		}
	}()
	select {
	case pc := <-ready:
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	case err := <-errCh:
		t.Fatalf("listen udp %s in %s: %v", addr, ns, err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out listening udp %s in %s", addr, ns)
	}
	return nil
}

func tryTCPDial(ns, addr string) error {
	var dialErr error
	_ = netns.WithNSErr(ns, func() {
		c, err := net.DialTimeout("tcp4", addr, 400*time.Millisecond)
		if err != nil {
			dialErr = err
			return
		}
		_ = c.Close()
	})
	return dialErr
}

func tryUDPEcho(ns, addr string) error {
	var resErr error
	_ = netns.WithNSErr(ns, func() {
		c, err := net.DialTimeout("udp4", addr, 400*time.Millisecond)
		if err != nil {
			resErr = err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := c.Write([]byte("ok")); err != nil {
			resErr = err
			return
		}
		buf := make([]byte, 16)
		_, err = c.Read(buf)
		resErr = err
	})
	return resErr
}

// TestSuiteS5LocalIn verifies M2-06 local-in enforcement in suite S5:
//   - allowAccess (ping, https, ssh) per Interface (R-056, #41)
//   - strict owner rule (cross-interface local-in dropped, #19)
//   - System Services (DNS UDP/TCP 53, NTP UDP 123) admitted without a Policy (R-058)
//
// Verifies: R-056, R-058
func TestSuiteS5LocalIn(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-li"})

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

	if err := dp.RegisterInterface(uint32(idxLan), 0, ifLan); err != nil { // #nosec G115 -- valid ifindex
		t.Fatalf("RegisterInterface lan: %v", err)
	}
	if err := dp.RegisterInterface(uint32(idxWan), 0, ifWan); err != nil { // #nosec G115 -- valid ifindex
		t.Fatalf("RegisterInterface wan: %v", err)
	}
	if err := dp.RegisterLocalIPv4([4]byte{10, 50, 1, 1}, ifLan); err != nil {
		t.Fatalf("RegisterLocalIPv4 lan: %v", err)
	}
	if err := dp.RegisterLocalIPv4([4]byte{10, 50, 2, 1}, ifWan); err != nil {
		t.Fatalf("RegisterLocalIPv4 wan: %v", err)
	}

	// Zero forwarding Policies: proves System Services and allowAccess work without any Policy.
	comp, err := classify.Compile(nil)
	if err != nil {
		t.Fatalf("classify.Compile: %v", err)
	}
	if err := dp.LoadGeneration(0, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(0, 1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}

	// LAN allows ping + https + ssh + DNS + NTP + DHCP; WAN allows nothing (empty allowAccess).
	if err := dp.SetLocalInConfig(ifLan, bpf.LocalInConfig{
		AllowPing:  true,
		AllowHTTPS: true,
		AllowSSH:   true,
		DNSActive:  true,
		NTPActive:  true,
		DHCPActive: true,
	}); err != nil {
		t.Fatalf("SetLocalInConfig lan: %v", err)
	}
	if err := dp.SetLocalInConfig(ifWan, bpf.LocalInConfig{}); err != nil {
		t.Fatalf("SetLocalInConfig wan: %v", err)
	}

	// Start listeners inside fw netns for HTTPS (443), SSH (22), DNS (TCP+UDP 53), NTP (UDP 123), and an unconfigured port (TCP 8888).
	startTCPEchoInNS(t, top.FWNS, netns.FWLanIP+":443")
	startTCPEchoInNS(t, top.FWNS, netns.FWLanIP+":22")
	startTCPEchoInNS(t, top.FWNS, netns.FWLanIP+":53")
	startTCPEchoInNS(t, top.FWNS, netns.FWLanIP+":8888")
	startUDPEchoInNS(t, top.FWNS, netns.FWLanIP+":53")
	startUDPEchoInNS(t, top.FWNS, netns.FWLanIP+":123")
	startTCPEchoInNS(t, top.FWNS, netns.FWWanIP+":22")

	var links []link.Link
	top.WithNS(t, top.FWNS, func() {
		for _, idx := range []int{idxLan, idxWan} {
			l, lerr := dp.AttachXDP(idx)
			if lerr != nil {
				t.Fatalf("AttachXDP(%d): %v", idx, lerr)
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

	t.Run("L2-LOCALIN-001/allowaccess-ping-https-ssh", func(t *testing.T) {
		// Allowed on LAN: ping, HTTPS (443), SSH (22).
		top.Exec(t, top.ClientNS, "ping", "-c", "2", "-W", "1", netns.FWLanIP)
		if err := tryTCPDial(top.ClientNS, netns.FWLanIP+":443"); err != nil {
			t.Errorf("LAN HTTPS (443) failed: %v", err)
		}
		if err := tryTCPDial(top.ClientNS, netns.FWLanIP+":22"); err != nil {
			t.Errorf("LAN SSH (22) failed: %v", err)
		}

		// Denied on WAN (empty allowAccess): ping and SSH dropped + local-in-denied event.
		_ = readEvents(t, rd)
		if _, err := top.ExecAllowFail(top.ServerNS, "ping", "-c", "1", "-W", "1", netns.FWWanIP); err == nil {
			t.Errorf("WAN ping succeeded, want drop")
		}
		if err := tryTCPDial(top.ServerNS, netns.FWWanIP+":22"); err == nil {
			t.Errorf("WAN SSH succeeded, want drop")
		}
		evs := readEvents(t, rd)
		found := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropLocalInDenied && ev.InIf == ifWan {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected FLOW_DROP(local-in-denied) on wan, got %+v", evs)
		}
	})

	t.Run("L2-LOCALIN-002/strict-owner-rule-blocks-cross-interface", func(t *testing.T) {
		// Server (on WAN) targets fw-lan's IP (10.50.1.1), which allows ping/https/ssh on LAN.
		// Strict owner rule (#19) MUST drop it because ingress fw-wan does not own 10.50.1.1.
		_ = readEvents(t, rd)
		if _, err := top.ExecAllowFail(top.ServerNS, "ping", "-c", "1", "-W", "1", netns.FWLanIP); err == nil {
			t.Errorf("cross-interface WAN->LAN-IP ping succeeded, want drop (#19)")
		}
		if err := tryTCPDial(top.ServerNS, netns.FWLanIP+":22"); err == nil {
			t.Errorf("cross-interface WAN->LAN-IP SSH succeeded, want drop (#19)")
		}
		evs := readEvents(t, rd)
		found := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropLocalInDenied && ev.InIf == ifWan {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected FLOW_DROP(local-in-denied) for cross-interface access, got %+v", evs)
		}
	})

	t.Run("L2-LOCALIN-003/system-services-without-policy-and-default-deny", func(t *testing.T) {
		// DNS (TCP & UDP 53) and NTP (UDP 123) admitted on LAN without any forwarding Policy (R-058).
		if err := tryTCPDial(top.ClientNS, netns.FWLanIP+":53"); err != nil {
			t.Errorf("LAN DNS TCP 53 failed: %v", err)
		}
		if err := tryUDPEcho(top.ClientNS, netns.FWLanIP+":53"); err != nil {
			t.Errorf("LAN DNS UDP 53 failed: %v", err)
		}
		if err := tryUDPEcho(top.ClientNS, netns.FWLanIP+":123"); err != nil {
			t.Errorf("LAN NTP UDP 123 failed: %v", err)
		}
		// Unconfigured port 8888 on LAN is dropped with local-in-denied.
		_ = readEvents(t, rd)
		if err := tryTCPDial(top.ClientNS, netns.FWLanIP+":8888"); err == nil {
			t.Errorf("unconfigured LAN port 8888 succeeded, want drop")
		}
		evs := readEvents(t, rd)
		found := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropLocalInDenied && ev.InIf == ifLan {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected FLOW_DROP(local-in-denied) for port 8888, got %+v", evs)
		}
	})

	t.Run("L2-LOCALIN-004/dhcp-active-and-local-fragments", func(t *testing.T) {
		// Start a UDP/67 listener on LAN to prove DHCP request (68->67) reaches the host when dhcp_active=1.
		gotCh := make(chan string, 1)
		var pc net.PacketConn
		var lerr error
		top.WithNS(t, top.FWNS, func() {
			pc, lerr = net.ListenPacket("udp4", netns.FWLanIP+":67")
		})
		if lerr != nil {
			t.Fatalf("listen LAN udp/67: %v", lerr)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 64)
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, rerr := pc.ReadFrom(buf)
			if rerr == nil {
				gotCh <- string(buf[:n])
			}
		}()

		_ = readEvents(t, rd)
		if err := sendUDPFromPort(top.ClientNS, 68, netns.FWLanIP+":67"); err != nil {
			t.Fatalf("LAN DHCP send: %v", err)
		}
		select {
		case msg := <-gotCh:
			if msg != "dhcp-probe" {
				t.Errorf("LAN DHCP payload = %q, want dhcp-probe", msg)
			}
		case <-time.After(1 * time.Second):
			t.Errorf("LAN DHCP (68->67) did not reach listener with dhcp_active=1")
		}

		// WAN has dhcp_active=0 -> UDP 68->67 MUST be dropped with local-in-denied.
		_ = readEvents(t, rd)
		_ = sendUDPFromPort(top.ServerNS, 68, netns.FWWanIP+":67")
		evs := readEvents(t, rd)
		foundDHCPDrop := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropLocalInDenied && ev.InIf == ifWan {
				foundDHCPDrop = true
				break
			}
		}
		if !foundDHCPDrop {
			t.Errorf("expected FLOW_DROP(local-in-denied) for WAN DHCP (dhcp_active=0), got %+v", evs)
		}

		// Non-initial IPv4 fragments (ADR-0005, R-053):
		// 1) local to ingress Interface (LAN -> fw-lan IP) -> passed (no fragment-dropped event)
		_ = readEvents(t, rd)
		sendRawIPv4Frag(t, top.ClientNS, netns.ClientIP, netns.FWLanIP, 185)
		evs = readEvents(t, rd)
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropFragmentDropped && ev.InIf == ifLan {
				t.Errorf("local non-initial fragment on LAN was dropped: %+v", ev)
			}
		}

		// 2) forwarded (LAN -> server IP) -> dropped with fragment-dropped
		_ = readEvents(t, rd)
		sendRawIPv4Frag(t, top.ClientNS, netns.ClientIP, netns.ServerIP, 185)
		evs = readEvents(t, rd)
		foundFwdDrop := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropFragmentDropped && ev.InIf == ifLan {
				foundFwdDrop = true
				break
			}
		}
		if !foundFwdDrop {
			t.Errorf("expected FLOW_DROP(fragment-dropped) for forwarded fragment, got %+v", evs)
		}

		// 3) cross-interface (WAN -> fw-lan IP) -> dropped with fragment-dropped
		_ = readEvents(t, rd)
		sendRawIPv4Frag(t, top.ServerNS, netns.ServerIP, netns.FWLanIP, 185)
		evs = readEvents(t, rd)
		foundCrossDrop := false
		for _, ev := range evs {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropFragmentDropped && ev.InIf == ifWan {
				foundCrossDrop = true
				break
			}
		}
		if !foundCrossDrop {
			t.Errorf("expected FLOW_DROP(fragment-dropped) for cross-interface fragment, got %+v", evs)
		}
	})
}
