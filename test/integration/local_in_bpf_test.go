//go:build bpf

package integration

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

const dropLocalInDenied uint16 = 7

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

	// LAN allows ping + https + ssh + DNS + NTP; WAN allows nothing (empty allowAccess).
	if err := dp.SetLocalInConfig(ifLan, bpf.LocalInConfig{
		AllowPing:  true,
		AllowHTTPS: true,
		AllowSSH:   true,
		DNSActive:  true,
		NTPActive:  true,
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
}
