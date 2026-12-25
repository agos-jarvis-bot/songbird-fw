//go:build bpf

package integration

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

// ipSocket opens a raw socket of one IP protocol in namespace ns.
func ipSocket(t *testing.T, ns string, proto int, addr string) net.PacketConn {
	t.Helper()
	var pc net.PacketConn
	var err error
	if nerr := netns.WithNSErr(ns, func() { pc, err = net.ListenPacket(fmt.Sprintf("ip4:%d", proto), addr) }); nerr != nil || err != nil {
		t.Fatalf("protocol %d in %s: %v %v", proto, ns, nerr, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// TestSuiteS5EveryProtocol sends packets of protocols other than TCP, UDP and ICMP
// echo through the firewall. The last rule accepts everything, so a drop rule that
// the tables lose would show.
// Verifies-part: R-010, R-014.4
func TestSuiteS5EveryProtocol(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-proto"})
	dp, err := bpf.Load(bpf.Options{MaxFlows: 4096})
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	const ifLan, ifWan uint16 = 1, 2
	port := func(p uint16) []classify.PortRange { return []classify.PortRange{{Min: p, Max: p}} }
	comp, err := classify.Compile([]classify.RuleSet{{
		ID: 0, InIf: ifLan, OutIf: ifWan,
		Rules: []classify.Rule{
			{Name: "no-gre", Services: []classify.ServiceEntry{{Proto: 47}}, Action: classify.ActionDrop},
			{Name: "no-sctp-5060", Services: []classify.ServiceEntry{{Proto: classify.ProtoSCTP, Ports: port(5060)}}, Action: classify.ActionDrop},
			{Name: "no-icmp-13-1", Services: []classify.ServiceEntry{{Proto: classify.ProtoICMP, Ports: port(classify.ICMPPort(13, 1))}}, Action: classify.ActionDrop},
			{Name: "any", Action: classify.ActionAccept},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := dp.LoadGeneration(1, comp); err != nil {
		t.Fatalf("LoadGeneration: %v", err)
	}
	if err := dp.SetActiveGen(1); err != nil {
		t.Fatalf("SetActiveGen: %v", err)
	}
	for name, lid := range map[string]uint16{"fw-lan": ifLan, "fw-wan": ifWan} {
		idx := top.IfIndex(t, top.FWNS, name)
		if err := dp.RegisterInterface(uint32(idx), 0, lid); err != nil { // #nosec G115 -- valid ifindex
			t.Fatalf("RegisterInterface: %v", err)
		}
		top.WithNS(t, top.FWNS, func() {
			l, aerr := dp.Attach(idx)
			if aerr != nil {
				t.Fatalf("Attach(%s): %v", name, aerr)
			}
			t.Cleanup(func() { _ = l.Close() })
		})
	}

	sctp := func(dport uint16) []byte {
		return append([]byte{0x13, 0x88, byte(dport >> 8), byte(dport)}, make([]byte, 8)...) // #nosec G115 -- explicit byte extraction
	}
	for _, c := range []struct {
		name    string
		proto   int
		payload []byte
		pass    bool
	}{
		{"L2-FWD-010/esp-is-accepted", 50, make([]byte, 16), true},
		{"L2-FWD-011/gre-is-dropped", 47, make([]byte, 16), false},
		{"L2-FWD-012/sctp-5061-is-accepted", 132, sctp(5061), true},
		{"L2-FWD-013/sctp-5060-is-dropped", 132, sctp(5060), false},
		{"L2-FWD-014/icmp-13-0-is-accepted", 1, append([]byte{13, 0}, make([]byte, 18)...), true},
		{"L2-FWD-015/icmp-13-1-is-dropped", 1, append([]byte{13, 1}, make([]byte, 18)...), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := ipSocket(t, top.ServerNS, c.proto, netns.ServerIP)
			client := ipSocket(t, top.ClientNS, c.proto, netns.ClientIP)
			if _, err := client.WriteTo(c.payload, &net.IPAddr{IP: net.ParseIP(netns.ServerIP)}); err != nil {
				t.Fatalf("send: %v", err)
			}
			_ = server.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			buf := make([]byte, 256)
			n, _, err := server.ReadFrom(buf)
			if got := err == nil && string(buf[:n]) == string(c.payload); got != c.pass {
				t.Errorf("the server received it: %v (%v), want %v", got, err, c.pass)
			}
		})
	}
}
