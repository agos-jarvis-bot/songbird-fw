//go:build bpf

package bpf

import (
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/compile/classify"
)

// TestSuiteS4EveryProtocol tracks Flows of protocols other than TCP and UDP.
// Verifies-part: R-010, R-045
func TestSuiteS4EveryProtocol(t *testing.T) {
	port := func(p uint16) []classify.PortRange { return []classify.PortRange{{Min: p, Max: p}} }
	comp, err := classify.Compile([]classify.RuleSet{{
		ID: 0, InIf: 1, OutIf: 2,
		Rules: []classify.Rule{{Action: classify.ActionAccept, Services: []classify.ServiceEntry{
			{Proto: classify.ProtoSCTP, Ports: port(5060)},
			{Proto: 47},
			{Proto: classify.ProtoICMP, Ports: port(classify.ICMPPort(8, 0))},
		}}},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	b := newCTBench(t)
	b.activate(2, comp)
	sctp := func(sport, dport uint16) []byte {
		return append([]byte{byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport)}, make([]byte, 8)...) // #nosec G115 -- explicit byte extraction
	}

	t.Run("L1-CT-100/sctp-flows-differ-by-port", func(_ *testing.T) {
		b.want("port 5060", b.out(benchClient, 132, sctp(40000, 5060)), xdpPass)
		b.want("answer", b.in(benchClient, 132, sctp(5060, 40000)), xdpPass)
		b.want("port 22, same hosts", b.out(benchClient, 132, sctp(40000, 22)), xdpDrop)
		b.want("answer to another port", b.in(benchClient, 132, sctp(5060, 40001)), xdpDrop)
		b.want("from port 22 of the server", b.in(benchClient, 132, sctp(22, 40000)), xdpDrop)
	})

	t.Run("L1-CT-101/error-about-an-sctp-flow", func(t *testing.T) {
		about := func(dport uint16) []byte {
			return buildICMPError(benchRouter, benchClient, 3, 4, buildIPv4(benchClient, benchServer, 132, 5, 0, sctp(40000, dport)))
		}
		b.want("about the Flow", runCT(t, &b.objs, 2, 1, about(5060)), xdpPass)
		b.want("about another port", runCT(t, &b.objs, 2, 1, about(22)), xdpDrop)
	})

	t.Run("L1-CT-102/protocol-without-ports", func(_ *testing.T) {
		b.want("GRE", b.out(benchClient, 47, make([]byte, 8)), xdpPass)
		b.want("answer", b.in(benchClient, 47, make([]byte, 8)), xdpPass)
		b.want("ESP, same hosts", b.out(benchClient, 50, make([]byte, 8)), xdpDrop)
		b.want("answer to another host", b.in(benchRouter, 47, make([]byte, 8)), xdpDrop)
	})

	t.Run("L1-CT-103/echo-with-another-code", func(_ *testing.T) {
		b.want("echo request", b.out(benchClient, 1, buildICMPEcho(8, 0, 7)), xdpPass)
		b.want("echo reply", b.in(benchClient, 1, buildICMPEcho(0, 0, 7)), xdpPass)
		b.want("echo request with code 9", b.out(benchClient, 1, buildICMPEcho(8, 9, 7)), xdpDrop)
	})

	t.Run("L1-CT-104/timeouts", func(t *testing.T) {
		// Two minutes after the last packet: less than for UDP both ways, more than
		// for ICMP. The clock starts at boot, so the timeouts are made shorter instead.
		tmo := ctharnessCtTimeoutsVal{TcpEstNs: 1, TcpHsNs: 1, TcpCloseNs: 1, UdpNs: 1, UdpBiNs: 1 << 40, IcmpNs: 1}
		if err := b.objs.CtTimeouts.Put(uint32(0), tmo); err != nil {
			t.Fatalf("put ct_timeouts: %v", err)
		}
		b.want("GRE answer", b.in(benchClient, 47, make([]byte, 8)), xdpPass)
		b.want("SCTP answer", b.in(benchClient, 132, sctp(5060, 40000)), xdpPass)
		b.want("echo reply", b.in(benchClient, 1, buildICMPEcho(0, 0, 7)), xdpDrop)
	})
}
