//go:build bpf

package bpf

import (
	"encoding/binary"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func runIP(t *testing.T, args ...string) string {
	t.Helper()
	// #nosec G204 -- constant "ip" binary with test-controlled netns args.
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func runInNS(t *testing.T, ns string, cmd string, args ...string) string {
	t.Helper()
	all := append([]string{"netns", "exec", ns, cmd}, args...)
	// #nosec G204 -- test netns helper.
	out, err := exec.Command("ip", all...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip netns exec %s %s %v failed: %v\n%s", ns, cmd, args, err, string(out))
	}
	return string(out)
}

func ifindexInNS(t *testing.T, ns, ifname string) int {
	t.Helper()
	out := strings.TrimSpace(runInNS(t, ns, "cat", "/sys/class/net/"+ifname+"/ifindex"))
	idx, err := strconv.Atoi(out)
	if err != nil {
		t.Fatalf("parse ifindex %q for %s/%s: %v", out, ns, ifname, err)
	}
	return idx
}

func withNetNS(t *testing.T, ns string, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origFD, err := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open orig netns: %v", err)
	}
	defer func() {
		_ = unix.Setns(origFD, unix.CLONE_NEWNET)
		_ = unix.Close(origFD)
	}()

	targetFD, err := unix.Open("/var/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open netns %s: %v", ns, err)
	}
	defer func() { _ = unix.Close(targetFD) }()

	if err := unix.Setns(targetFD, unix.CLONE_NEWNET); err != nil {
		t.Fatalf("setns %s: %v", ns, err)
	}
	fn()
}

func readStat(t *testing.T, m *ebpf.Map, idx uint32) uint64 {
	t.Helper()
	var v uint64
	if err := m.Lookup(idx, &v); err != nil {
		t.Fatalf("lookup stat[%d]: %v", idx, err)
	}
	return v
}

func resetStats(t *testing.T, m *ebpf.Map, n uint32) {
	t.Helper()
	var zero uint64
	for i := range n {
		if err := m.Put(i, zero); err != nil {
			t.Fatalf("reset stat[%d]: %v", i, err)
		}
	}
}

// TestSpike21XDPMetadataHandoff measures bpf_xdp_adjust_meta survival from XDP
// to TCX ingress on plain veth (native & generic XDP) and 802.1Q VLAN (parent
// and child devices), verifying issue #21.
func TestSpike21XDPMetadataHandoff(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	var objs invharnessObjects
	if err := loadInvharnessObjects(&objs, nil); err != nil {
		t.Fatalf("loadInvharnessObjects: %v", err)
	}
	defer func() { _ = objs.Close() }()

	nsA, nsB := "sb-s21-a", "sb-s21-b"
	_ = exec.Command("ip", "netns", "del", nsA).Run()
	_ = exec.Command("ip", "netns", "del", nsB).Run()
	runIP(t, "netns", "add", nsA)
	runIP(t, "netns", "add", nsB)
	defer func() {
		_ = exec.Command("ip", "netns", "del", nsA).Run()
		_ = exec.Command("ip", "netns", "del", nsB).Run()
	}()

	runIP(t, "link", "add", "veth-a", "type", "veth", "peer", "name", "veth-b")
	runIP(t, "link", "set", "veth-a", "netns", nsA)
	runIP(t, "link", "set", "veth-b", "netns", nsB)

	runInNS(t, nsA, "ip", "addr", "add", "10.21.0.1/24", "dev", "veth-a")
	runInNS(t, nsA, "ip", "link", "set", "veth-a", "up")
	runInNS(t, nsB, "ip", "addr", "add", "10.21.0.2/24", "dev", "veth-b")
	runInNS(t, nsB, "ip", "link", "set", "veth-b", "up")

	// Also create 802.1Q VLAN 100 on both sides.
	runInNS(t, nsA, "ip", "link", "add", "link", "veth-a", "name", "veth-a.100", "type", "vlan", "id", "100")
	runInNS(t, nsA, "ip", "addr", "add", "10.21.100.1/24", "dev", "veth-a.100")
	runInNS(t, nsA, "ip", "link", "set", "veth-a.100", "up")
	runInNS(t, nsB, "ip", "link", "add", "link", "veth-b", "name", "veth-b.100", "type", "vlan", "id", "100")
	runInNS(t, nsB, "ip", "addr", "add", "10.21.100.2/24", "dev", "veth-b.100")
	runInNS(t, nsB, "ip", "link", "set", "veth-b.100", "up")

	// Disable TX/RX VLAN hardware offload on veth so 802.1Q tags stay inline.
	ifIdxB := ifindexInNS(t, nsB, "veth-b")
	ifIdxBVlan := ifindexInNS(t, nsB, "veth-b.100")

	// 1. Plain veth, native XDP -> TCX ingress on veth-b.
	t.Run("plain-veth-native-xdp", func(t *testing.T) {
		resetStats(t, objs.MetaStats, 4)
		var xdpL, tcL link.Link
		withNetNS(t, nsB, func() {
			var err error
			xdpL, err = link.AttachXDP(link.XDPOptions{Program: objs.SbMetaXdp, Interface: ifIdxB, Flags: link.XDPDriverMode})
			if err != nil {
				t.Fatalf("attach native XDP on veth-b: %v", err)
			}
			tcL, err = link.AttachTCX(link.TCXOptions{Program: objs.SbMetaTcIn, Attach: ebpf.AttachTCXIngress, Interface: ifIdxB})
			if err != nil {
				t.Fatalf("attach TCX ingress on veth-b: %v", err)
			}
		})
		defer func() { _ = xdpL.Close(); _ = tcL.Close() }()

		runInNS(t, nsA, "ping", "-c", "2", "-W", "1", "10.21.0.2")
		ok := readStat(t, objs.MetaStats, 0)
		errC := readStat(t, objs.MetaStats, 1)
		seen := readStat(t, objs.MetaStats, 2)
		miss := readStat(t, objs.MetaStats, 3)
		t.Logf("plain-veth native XDP: xdp_ok=%d xdp_err=%d tc_seen=%d tc_missing=%d", ok, errC, seen, miss)
		if ok == 0 || seen == 0 || miss != 0 {
			t.Errorf("expected data_meta preserved on plain veth native XDP, got ok=%d err=%d seen=%d miss=%d", ok, errC, seen, miss)
		}
	})

	// 2. 802.1Q VLAN: native XDP on parent veth-b -> TCX ingress on parent veth-b.
	t.Run("vlan-parent-tcx", func(t *testing.T) {
		resetStats(t, objs.MetaStats, 4)
		var xdpL, tcL link.Link
		withNetNS(t, nsB, func() {
			var err error
			xdpL, err = link.AttachXDP(link.XDPOptions{Program: objs.SbMetaXdp, Interface: ifIdxB, Flags: link.XDPDriverMode})
			if err != nil {
				t.Fatalf("attach native XDP on veth-b: %v", err)
			}
			tcL, err = link.AttachTCX(link.TCXOptions{Program: objs.SbMetaTcIn, Attach: ebpf.AttachTCXIngress, Interface: ifIdxB})
			if err != nil {
				t.Fatalf("attach TCX ingress on veth-b: %v", err)
			}
		})
		defer func() { _ = xdpL.Close(); _ = tcL.Close() }()

		runInNS(t, nsA, "ping", "-c", "2", "-W", "1", "10.21.100.2")
		ok := readStat(t, objs.MetaStats, 0)
		errC := readStat(t, objs.MetaStats, 1)
		seen := readStat(t, objs.MetaStats, 2)
		miss := readStat(t, objs.MetaStats, 3)
		t.Logf("vlan parent TCX: xdp_ok=%d xdp_err=%d tc_seen=%d tc_missing=%d", ok, errC, seen, miss)
		if ok == 0 || seen == 0 {
			t.Errorf("expected data_meta preserved on parent TCX for VLAN frame, got ok=%d err=%d seen=%d miss=%d", ok, errC, seen, miss)
		}
	})

	// 3. 802.1Q VLAN: native XDP on parent veth-b -> TCX ingress on child veth-b.100.
	t.Run("vlan-child-tcx", func(t *testing.T) {
		resetStats(t, objs.MetaStats, 4)
		var xdpL, tcL link.Link
		withNetNS(t, nsB, func() {
			var err error
			xdpL, err = link.AttachXDP(link.XDPOptions{Program: objs.SbMetaXdp, Interface: ifIdxB, Flags: link.XDPDriverMode})
			if err != nil {
				t.Fatalf("attach native XDP on veth-b: %v", err)
			}
			tcL, err = link.AttachTCX(link.TCXOptions{Program: objs.SbMetaTcIn, Attach: ebpf.AttachTCXIngress, Interface: ifIdxBVlan})
			if err != nil {
				t.Fatalf("attach TCX ingress on veth-b.100: %v", err)
			}
		})
		defer func() { _ = xdpL.Close(); _ = tcL.Close() }()

		runInNS(t, nsA, "ping", "-c", "2", "-W", "1", "10.21.100.2")
		ok := readStat(t, objs.MetaStats, 0)
		errC := readStat(t, objs.MetaStats, 1)
		seen := readStat(t, objs.MetaStats, 2)
		miss := readStat(t, objs.MetaStats, 3)
		t.Logf("vlan child (veth-b.100) TCX: xdp_ok=%d xdp_err=%d tc_seen=%d tc_missing=%d", ok, errC, seen, miss)
	})

	// 4. Generic XDP mode on veth-b -> TCX ingress on veth-b (measures fallback need).
	t.Run("plain-veth-generic-xdp", func(t *testing.T) {
		resetStats(t, objs.MetaStats, 4)
		var xdpL, tcL link.Link
		withNetNS(t, nsB, func() {
			var err error
			xdpL, err = link.AttachXDP(link.XDPOptions{Program: objs.SbMetaXdp, Interface: ifIdxB, Flags: link.XDPGenericMode})
			if err != nil {
				t.Fatalf("attach generic XDP on veth-b: %v", err)
			}
			tcL, err = link.AttachTCX(link.TCXOptions{Program: objs.SbMetaTcIn, Attach: ebpf.AttachTCXIngress, Interface: ifIdxB})
			if err != nil {
				t.Fatalf("attach TCX ingress on veth-b: %v", err)
			}
		})
		defer func() { _ = xdpL.Close(); _ = tcL.Close() }()

		runInNS(t, nsA, "ping", "-c", "2", "-W", "1", "10.21.0.2")
		ok := readStat(t, objs.MetaStats, 0)
		errC := readStat(t, objs.MetaStats, 1)
		seen := readStat(t, objs.MetaStats, 2)
		miss := readStat(t, objs.MetaStats, 3)
		t.Logf("plain-veth generic XDP: xdp_ok=%d xdp_err=%d tc_seen=%d tc_missing=%d", ok, errC, seen, miss)
	})
}

// TestSpike22LocalOutAndAntiSpoof verifies issue #22 in a real 3-netns topology
// (client -- fw -- server):
//   - Genuine local-out from fw is detected in TCX egress (src in local_ips).
//   - A forwarded packet from client with a spoofed local source IP (fw's wan0 IP)
//     is dropped by XDP ingress on lan0 BEFORE ip_forward can ever reach TCX egress.
func TestSpike22LocalOutAndAntiSpoof(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	var objs invharnessObjects
	if err := loadInvharnessObjects(&objs, nil); err != nil {
		t.Fatalf("loadInvharnessObjects: %v", err)
	}
	defer func() { _ = objs.Close() }()

	nsCli, nsFW, nsSrv := "sb-s22-cli", "sb-s22-fw", "sb-s22-srv"
	for _, ns := range []string{nsCli, nsFW, nsSrv} {
		_ = exec.Command("ip", "netns", "del", ns).Run() // #nosec G204 -- test netns cleanup
		runIP(t, "netns", "add", ns)
	}
	defer func() {
		for _, ns := range []string{nsCli, nsFW, nsSrv} {
			_ = exec.Command("ip", "netns", "del", ns).Run() // #nosec G204 -- test netns cleanup
		}
	}()

	runIP(t, "link", "add", "cli0", "type", "veth", "peer", "name", "fw-lan")
	runIP(t, "link", "add", "fw-wan", "type", "veth", "peer", "name", "srv0")
	runIP(t, "link", "set", "cli0", "netns", nsCli)
	runIP(t, "link", "set", "fw-lan", "netns", nsFW)
	runIP(t, "link", "set", "fw-wan", "netns", nsFW)
	runIP(t, "link", "set", "srv0", "netns", nsSrv)

	runInNS(t, nsCli, "ip", "addr", "add", "10.22.1.2/24", "dev", "cli0")
	runInNS(t, nsCli, "ip", "link", "set", "cli0", "up")
	runInNS(t, nsCli, "ip", "route", "add", "default", "via", "10.22.1.1")

	runInNS(t, nsFW, "ip", "addr", "add", "10.22.1.1/24", "dev", "fw-lan")
	runInNS(t, nsFW, "ip", "addr", "add", "10.22.2.1/24", "dev", "fw-wan")
	runInNS(t, nsFW, "ip", "link", "set", "fw-lan", "up")
	runInNS(t, nsFW, "ip", "link", "set", "fw-wan", "up")
	runInNS(t, nsFW, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	// Disable rp_filter to prove XDP (not kernel rp_filter) stops the spoofed packet.
	runInNS(t, nsFW, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.fw-lan.rp_filter=0")

	runInNS(t, nsSrv, "ip", "addr", "add", "10.22.2.2/24", "dev", "srv0")
	runInNS(t, nsSrv, "ip", "link", "set", "srv0", "up")
	runInNS(t, nsSrv, "ip", "route", "add", "default", "via", "10.22.2.1")

	// Populate local_ips with both of fw's own addresses (10.22.1.1 and 10.22.2.1).
	for _, ipStr := range []string{"10.22.1.1", "10.22.2.1"} {
		ip4 := net.ParseIP(ipStr).To4()
		key := binary.LittleEndian.Uint32(ip4) // network-byte-order bytes stored in __be32
		if err := objs.LocalIps.Put(key, uint8(1)); err != nil {
			t.Fatalf("put local_ips %s: %v", ipStr, err)
		}
	}

	ifLan := ifindexInNS(t, nsFW, "fw-lan")
	ifWan := ifindexInNS(t, nsFW, "fw-wan")

	var xdpL, tcL link.Link
	withNetNS(t, nsFW, func() {
		var err error
		xdpL, err = link.AttachXDP(link.XDPOptions{Program: objs.SbAntispoofXdp, Interface: ifLan, Flags: link.XDPDriverMode})
		if err != nil {
			t.Fatalf("attach antispoof XDP on fw-lan: %v", err)
		}
		tcL, err = link.AttachTCX(link.TCXOptions{Program: objs.SbLocalOutTcEgress, Attach: ebpf.AttachTCXEgress, Interface: ifWan})
		if err != nil {
			t.Fatalf("attach local-out TCX egress on fw-wan: %v", err)
		}
	})
	defer func() { _ = xdpL.Close(); _ = tcL.Close() }()

	// Case A: Genuine local-out from fw to srv (src = 10.22.2.1) -> seen in TCX egress.
	resetStats(t, objs.LocalOutStats, 4)
	runInNS(t, nsFW, "ping", "-c", "2", "-W", "1", "10.22.2.2")
	loSeen := readStat(t, objs.LocalOutStats, 1)
	if loSeen < 2 {
		t.Fatalf("Case A (genuine local-out): tc_egress_local_out_seen=%d, want >= 2", loSeen)
	}
	t.Logf("Case A (genuine local-out): tc_egress_local_out_seen=%d", loSeen)

	// Case B: Spoofed forwarded packet from client using fw's wan0 IP (10.22.2.1) as src!
	// Warm up ARP for gateway 10.22.1.1 first so cli0 transmits the spoofed IPv4 frame directly.
	runInNS(t, nsCli, "ping", "-c", "1", "-W", "1", "10.22.1.1")
	runInNS(t, nsCli, "ip", "addr", "add", "10.22.2.1/32", "dev", "cli0")
	resetStats(t, objs.LocalOutStats, 4)
	// Expect ping to fail (dropped at XDP ingress on fw-lan).
	_ = exec.Command("ip", "netns", "exec", nsCli, "ping", "-c", "2", "-W", "1", "-I", "10.22.2.1", "10.22.2.2").Run()

	spoofDropped := readStat(t, objs.LocalOutStats, 0)
	leakedToTC := readStat(t, objs.LocalOutStats, 1)
	t.Logf("Case B (spoofed local src): xdp_spoof_dropped=%d, tc_egress_local_out_leaked=%d", spoofDropped, leakedToTC)
	if spoofDropped < 2 {
		t.Errorf("expected XDP anti-spoof to drop >= 2 spoofed packets, got %d", spoofDropped)
	}
	if leakedToTC != 0 {
		t.Errorf("spoofed packet leaked to TCX egress: count=%d (want 0)", leakedToTC)
	}

	// Case C: Asymmetric genuine local-out (fw sends from lan IP 10.22.1.1 out wan0).
	resetStats(t, objs.LocalOutStats, 4)
	runInNS(t, nsFW, "ping", "-c", "2", "-W", "1", "-I", "10.22.1.1", "10.22.2.2")
	asymSeen := readStat(t, objs.LocalOutStats, 1)
	t.Logf("Case C (asymmetric local-out src=lan0 out wan0): tc_egress_local_out_seen=%d", asymSeen)
	if asymSeen < 2 {
		t.Errorf("Case C (asymmetric local-out): tc_egress_local_out_seen=%d, want >= 2", asymSeen)
	}
}
