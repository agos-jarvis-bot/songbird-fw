//go:build bpf

package integration

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

const dropSpoofedSource uint16 = 16

// asLastFragment turns an untagged frame of udpFrame into the last fragment of a
// bigger packet.
func asLastFragment(frame []byte) []byte {
	const offset = 185 // in units of 8 bytes
	ip := frame[14:34]
	binary.BigEndian.PutUint16(ip[6:], offset)
	sum := uint32(^binary.BigEndian.Uint16(ip[10:])) + offset
	sum = sum&0xffff + sum>>16
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum)) // #nosec G115 -- folded to 16 bits
	return frame
}

// TestSuiteS5SourceCheck sends packets whose source address belongs behind
// another Interface. The Policies permit everything, so only the source check
// can stop them.
// Verifies: R-060
func TestSuiteS5SourceCheck(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-src", VLAN: true})
	dp, err := bpf.Load()
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })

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
	var sets []classify.RuleSet
	for _, pair := range [][2]uint16{{ifLan, ifWan}, {ifWan, ifLan}, {ifVLAN, ifWan}, {ifLan, ifVLAN}} {
		sets = append(sets, classify.RuleSet{
			ID: uint16(len(sets)), InIf: pair[0], OutIf: pair[1], // #nosec G115 -- 4 RuleSets
			Rules: []classify.Rule{{Name: "any", Action: classify.ActionAccept}},
		})
	}
	comp, err := classify.Compile(sets)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := dp.LoadGeneration(0, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(0, 1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}
	if err := dp.SetLocalInConfig(ifLan, bpf.LocalInConfig{DNSActive: true}); err != nil {
		t.Fatalf("SetLocalInConfig: %v", err)
	}
	// Internet behind the WAN, and a second network behind a router in the LAN.
	top.Exec(t, top.FWNS, "ip", "route", "add", "default", "via", netns.ServerIP)
	top.Exec(t, top.FWNS, "ip", "route", "add", "10.60.0.0/16", "via", netns.ClientIP)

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

	// The receiving hosts must not judge the source themselves.
	for ns, dev := range map[string]string{top.ServerNS: "srv0", top.ClientNS: "cli0"} {
		top.Exec(t, ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf."+dev+".rp_filter=0")
	}
	server := udpInbox(t, top.ServerNS, ":9999")
	client := udpInbox(t, top.ClientNS, ":9999")
	firewall := udpInbox(t, top.FWNS, netns.FWLanIP+":53")

	fwLan, cli := hwAddr(t, top, top.FWNS, "fw-lan"), hwAddr(t, top, top.ClientNS, "cli0")
	fwWan, srv := hwAddr(t, top, top.FWNS, "fw-wan"), hwAddr(t, top, top.ServerNS, "srv0")
	fromLan := func(t *testing.T, vids []uint16, src, dst string, dport uint16, p string) {
		sendFrame(t, top, top.ClientNS, "cli0", udpFrame(fwLan, cli, vids, src, dst, dport, p))
	}
	fromWan := func(t *testing.T, src, dst string, dport uint16, p string) {
		sendFrame(t, top, top.ServerNS, "srv0", udpFrame(fwWan, srv, nil, src, dst, dport, p))
	}
	vlan := []uint16{netns.VLANID}

	for _, c := range []struct {
		name  string
		send  func(t *testing.T, p string)
		inbox <-chan string
		pass  bool
	}{
		{"L2-SRC-001/lan-host", func(t *testing.T, p string) { fromLan(t, nil, netns.ClientIP, netns.ServerIP, 9999, p) }, server, true},
		{"L2-SRC-002/vlan-host", func(t *testing.T, p string) { fromLan(t, vlan, netns.ClientVLANIP, netns.ServerIP, 9999, p) }, server, true},
		{"L2-SRC-003/network-behind-a-router-in-the-lan", func(t *testing.T, p string) { fromLan(t, nil, "10.60.0.5", netns.ServerIP, 9999, p) }, server, true},
		{"L2-SRC-004/internet-host-from-the-wan", func(t *testing.T, p string) { fromWan(t, "198.51.100.7", netns.ClientIP, 9999, p) }, client, true},
		{"L2-SRC-005/lan-host-asks-the-dns-server", func(t *testing.T, p string) { fromLan(t, nil, netns.ClientIP, netns.FWLanIP, 53, p) }, firewall, true},

		{"L2-SRC-010/vlan-host-with-a-lan-address", func(t *testing.T, p string) { fromLan(t, vlan, "10.50.1.77", netns.ServerIP, 9999, p) }, server, false},
		{"L2-SRC-011/lan-host-with-a-vlan-address", func(t *testing.T, p string) { fromLan(t, nil, "10.50.100.77", netns.ServerIP, 9999, p) }, server, false},
		{"L2-SRC-012/lan-host-with-an-internet-address", func(t *testing.T, p string) { fromLan(t, nil, "198.51.100.7", netns.ServerIP, 9999, p) }, server, false},
		{"L2-SRC-013/internet-host-with-a-lan-address", func(t *testing.T, p string) { fromWan(t, "10.50.1.77", netns.ClientIP, 9999, p) }, client, false},
		{"L2-SRC-014/broadcast-of-the-lan-as-source", func(t *testing.T, p string) { fromLan(t, nil, "10.50.1.255", netns.ServerIP, 9999, p) }, server, false},
		{"L2-SRC-015/address-of-the-firewall-as-source", func(t *testing.T, p string) { fromLan(t, nil, netns.FWLanIP, netns.ServerIP, 9999, p) }, server, false},
		{"L2-SRC-016/lan-host-with-an-internet-address-asks-the-dns-server", func(t *testing.T, p string) { fromLan(t, nil, "198.51.100.7", netns.FWLanIP, 53, p) }, firewall, false},
		{"L2-SRC-017/zero-network-as-source", func(t *testing.T, p string) { fromWan(t, "0.0.0.1", netns.ClientIP, 9999, p) }, client, false},
		{"L2-SRC-018/loopback-as-source", func(t *testing.T, p string) { fromWan(t, "127.0.0.1", netns.ClientIP, 9999, p) }, client, false},
		{"L2-SRC-019/multicast-as-source", func(t *testing.T, p string) { fromWan(t, "224.0.0.9", netns.ClientIP, 9999, p) }, client, false},
		{"L2-SRC-020/fragment-to-the-firewall-with-a-lan-address", func(t *testing.T, p string) {
			sendFrame(t, top, top.ServerNS, "srv0", asLastFragment(udpFrame(fwWan, srv, nil, "10.50.1.77", netns.FWWanIP, 9999, p)))
		}, nil, false},
		{"L2-SRC-021/fragment-to-the-firewall-with-its-own-address", func(t *testing.T, p string) {
			sendFrame(t, top, top.ServerNS, "srv0", asLastFragment(udpFrame(fwWan, srv, nil, netns.FWWanIP, netns.FWWanIP, 9999, p)))
		}, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_ = readEvents(t, rd)
			c.send(t, c.name)
			if c.pass {
				if !received(c.inbox, c.name, time.Second) {
					t.Errorf("the packet did not arrive; events: %+v", readEvents(t, rd))
				}
				return
			}
			if received(c.inbox, c.name, 300*time.Millisecond) {
				t.Errorf("the packet arrived, although its source is not behind this Interface")
			}
			for _, ev := range readEvents(t, rd) {
				if ev.Kind == bpf.EventKindFlowDrop && ev.Reason == dropSpoofedSource {
					return
				}
			}
			t.Errorf("no FLOW_DROP event with reason %d", dropSpoofedSource)
		})
	}
}
