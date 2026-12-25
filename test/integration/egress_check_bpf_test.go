//go:build bpf

package integration

import (
	"errors"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

const dropEgressCheck uint16 = 17

// TestSuiteS5EgressCheck lets packets reach the routing of the kernel although XDP
// did not accept them for the way they take, and checks that they do not leave.
// Verifies-part: R-033, R-045, R-057
func TestSuiteS5EgressCheck(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-eg", VLAN: true})
	dp, err := bpf.Load(bpf.Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })

	// A network card that is not in the configuration, with a host behind it.
	const (
		strangerNS, strangerIP = "sb-s5-eg-stranger", "10.50.9.2"
		strangerIP6            = "fd50:9::2"
	)
	top.Exec(t, top.FWNS, "ip", "link", "add", "fw-other", "type", "veth", "peer", "name", "oth0")
	_ = exec.Command("ip", "netns", "del", strangerNS).Run()
	if out, err := exec.Command("ip", "netns", "add", strangerNS).CombinedOutput(); err != nil {
		t.Fatalf("create %s: %v %s", strangerNS, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", strangerNS).Run() })
	top.Exec(t, top.FWNS, "ip", "link", "set", "oth0", "netns", strangerNS)
	top.Exec(t, top.FWNS, "ip", "addr", "add", "10.50.9.1/24", "dev", "fw-other")
	top.Exec(t, top.FWNS, "ip", "link", "set", "fw-other", "up")
	top.Exec(t, strangerNS, "ip", "addr", "add", strangerIP+"/24", "dev", "oth0")
	top.Exec(t, strangerNS, "ip", "link", "set", "oth0", "up")
	top.Exec(t, strangerNS, "ip", "route", "add", "default", "via", "10.50.9.1")
	// IPv6 between the stranger and the server, which Songbird does not filter yet.
	top.Exec(t, top.FWNS, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	for _, a := range [][3]string{
		{top.FWNS, "fw-other", "fd50:9::1/64"}, {strangerNS, "oth0", strangerIP6 + "/64"},
		{top.FWNS, "fw-wan", "fd50:2::1/64"}, {top.ServerNS, "srv0", "fd50:2::2/64"},
	} {
		top.Exec(t, a[0], "ip", "-6", "addr", "add", a[2], "dev", a[1], "nodad")
	}
	top.Exec(t, strangerNS, "ip", "-6", "route", "add", "default", "via", "fd50:9::1")
	top.Exec(t, top.ServerNS, "ip", "-6", "route", "add", "default", "via", "fd50:2::1")
	mac := strings.TrimSpace(top.Exec(t, top.ServerNS, "cat", "/sys/class/net/srv0/address"))
	top.Exec(t, top.FWNS, "ip", "-6", "neigh", "add", "fd50:2::2", "lladdr", mac, "dev", "fw-wan")

	const (
		ifLan  uint16 = 1
		ifWan  uint16 = 2
		ifVLAN uint16 = 3
	)
	idxLan := top.IfIndex(t, top.FWNS, "fw-lan")
	idxWan := top.IfIndex(t, top.FWNS, "fw-wan")
	idxVLAN := top.IfIndex(t, top.FWNS, "fw-lan.100")
	for _, k := range []struct {
		idx int
		vid uint16
		lid uint16
	}{{idxLan, 0, ifLan}, {idxWan, 0, ifWan}, {idxLan, netns.VLANID, ifVLAN}, {idxVLAN, 0, ifVLAN}} {
		if err := dp.RegisterInterface(uint32(k.idx), k.vid, k.lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
	}
	for ip, lid := range map[[4]byte]uint16{{10, 50, 1, 1}: ifLan, {10, 50, 2, 1}: ifWan, {10, 50, 100, 1}: ifVLAN} {
		if err := dp.RegisterLocalIPv4(ip, lid); err != nil {
			t.Fatalf("RegisterLocalIPv4: %v", err)
		}
	}
	// The LAN may do everything, the VLAN only UDP 9090. A host that uses the VLAN
	// and an address of the LAN gets the Policies of the LAN if its tag is hidden.
	comp, err := classify.Compile([]classify.RuleSet{
		{ID: 0, InIf: ifLan, OutIf: ifWan, Rules: []classify.Rule{{Name: "any", Action: classify.ActionAccept}}},
		{ID: 1, InIf: ifVLAN, OutIf: ifWan, Rules: []classify.Rule{{Name: "udp-9090", Services: []classify.ServiceEntry{{Proto: classify.ProtoUDP, Ports: []classify.PortRange{{Min: 9090, Max: 9090}}}}, Action: classify.ActionAccept}}},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := dp.LoadGeneration(1, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}
	attached := map[int]interface{ Close() error }{}
	top.WithNS(t, top.FWNS, func() {
		for _, idx := range []int{idxLan, idxWan} {
			a, err := dp.Attach(idx)
			if err != nil {
				t.Fatalf("Attach(%d): %v", idx, err)
			}
			t.Cleanup(func() { _ = a.Close() })
			attached[idx] = a
		}
	})
	rd, err := ringbuf.NewReader(dp.EventsMap())
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })
	server9999 := udpInbox(t, top.ServerNS, ":9999")
	server9090 := udpInbox(t, top.ServerNS, ":9090")
	client := udpInbox(t, top.ClientNS, netns.ClientIP+":9999")

	wantDropped := func(t *testing.T, inbox <-chan string, payload string) {
		t.Helper()
		if received(inbox, payload, 300*time.Millisecond) {
			t.Errorf("the packet left the firewall, although no Policy permits it")
		}
		for _, ev := range readEvents(t, rd) {
			if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropEgressCheck {
				return
			}
		}
		t.Errorf("no FLOW_DROP event with reason %d", dropEgressCheck)
	}

	// Ordinary traffic, first.
	t.Run("L2-EGR-001/ordinary-traffic", func(t *testing.T) {
		sendUDP(t, top.ClientNS, netns.ClientIP, 0, netns.ServerIP, 9999, "lan")
		if !received(server9999, "lan", time.Second) {
			t.Errorf("LAN -> WAN did not arrive")
		}
		fwLan, cli := hwAddr(t, top, top.FWNS, "fw-lan"), hwAddr(t, top, top.ClientNS, "cli0")
		sendFrame(t, top, top.ClientNS, "cli0", udpFrame(fwLan, cli, []uint16{netns.VLANID}, netns.ClientVLANIP, netns.ServerIP, 9090, "vlan"))
		if !received(server9090, "vlan", time.Second) {
			t.Errorf("VLAN -> WAN did not arrive")
		}
	})
	t.Run("L2-EGR-002/packet-that-the-kernel-splits", func(t *testing.T) {
		top.SetMTU(t, top.FWNS, "fw-wan", 1300)
		defer top.SetMTU(t, top.FWNS, "fw-wan", 1500)
		top.Exec(t, top.ClientNS, "sysctl", "-qw", "net.ipv4.ip_no_pmtu_disc=1") // no DF bit
		big := strings.Repeat("x", 240)                                          // udpInbox reads up to 256 bytes
		payload := big + strings.Repeat("y", 1160)
		sendUDP(t, top.ClientNS, netns.ClientIP, 0, netns.ServerIP, 9999, payload)
		deadline := time.After(time.Second)
		for {
			select {
			case got := <-server9999:
				if strings.HasPrefix(got, big) {
					return
				}
			case <-deadline:
				t.Fatalf("the fragments did not arrive; events: %+v", readEvents(t, rd))
			}
		}
	})
	t.Run("L2-EGR-003/sent-by-the-firewall", func(t *testing.T) {
		sendUDP(t, top.FWNS, netns.FWWanIP, 0, netns.ServerIP, 9999, "local-out")
		if !received(server9999, "local-out", time.Second) {
			t.Errorf("a packet of the firewall itself did not leave")
		}
	})

	t.Run("L2-EGR-004/icmp-error-of-the-server", func(t *testing.T) {
		// Nobody listens on this port: the server answers "port unreachable".
		var c net.Conn
		if nerr := netns.WithNSErr(top.ClientNS, func() { c, err = net.Dial("udp4", netns.ServerIP+":7777") }); nerr != nil || err != nil {
			t.Fatalf("dial: %v %v", nerr, err)
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Write([]byte("anybody?")); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, unix.ECONNREFUSED) {
			t.Errorf("got %v, want connection refused", err)
		}
	})

	t.Run("L2-EGR-010/tag-hidden-from-xdp", func(t *testing.T) {
		top.Exec(t, top.ClientNS, "ethtool", "-K", "cli0", "txvlan", "on")
		defer top.Exec(t, top.ClientNS, "ethtool", "-K", "cli0", "txvlan", "off")
		// A guest on the VLAN takes an address of the LAN.
		top.Exec(t, top.ClientNS, "ip", "addr", "add", "10.50.1.66/32", "dev", "cli0.100")
		top.Exec(t, top.ClientNS, "ip", "route", "replace", netns.ServerIP+"/32", "via", netns.FWLanVLANIP, "dev", "cli0.100")
		defer top.Exec(t, top.ClientNS, "ip", "route", "del", netns.ServerIP+"/32", "dev", "cli0.100")
		_ = readEvents(t, rd)
		sendUDP(t, top.ClientNS, "10.50.1.66", 0, netns.ServerIP, 9999, "guest")
		wantDropped(t, server9999, "guest")
	})
	t.Run("L2-EGR-011/from-an-unmanaged-card-to-the-wan", func(t *testing.T) {
		_ = readEvents(t, rd)
		sendUDP(t, strangerNS, strangerIP, 0, netns.ServerIP, 9999, "stranger")
		wantDropped(t, server9999, "stranger")
	})
	t.Run("L2-EGR-012/from-an-unmanaged-card-to-the-lan", func(t *testing.T) {
		_ = readEvents(t, rd)
		sendUDP(t, strangerNS, strangerIP, 0, netns.ClientIP, 9999, "stranger")
		wantDropped(t, client, "stranger")
	})
	t.Run("L2-EGR-013/ipv6-from-an-unmanaged-card", func(t *testing.T) {
		rx := func() string {
			return top.Exec(t, top.ServerNS, "sh", "-c", "grep Icmp6InEchos /proc/net/snmp6 | awk '{print $2}'")
		}
		before := rx()
		_, _ = top.ExecAllowFail(strangerNS, "ping", "-6", "-c", "1", "-W", "1", "fd50:2::2")
		if after := rx(); after != before {
			t.Errorf("an IPv6 packet crossed the firewall")
		}
	})
	t.Run("L2-EGR-014/xdp-is-missing-on-one-card", func(t *testing.T) {
		if err := attached[idxLan].Close(); err != nil {
			t.Fatalf("detach: %v", err)
		}
		_ = readEvents(t, rd)
		sendUDP(t, top.ClientNS, netns.ClientIP, 0, netns.ServerIP, 9999, "no-xdp")
		wantDropped(t, server9999, "no-xdp")
	})
}
