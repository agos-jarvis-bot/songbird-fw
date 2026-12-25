// Package netns provides reusable Linux network-namespace topologies for
// Songbird L2 integration suites (M2-05, Test Plan §6 S5–S7).
package netns

import (
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Options configures a 3-namespace forwarding topology (client -- fw -- server).
type Options struct {
	Prefix string // unique namespace name prefix (e.g. "sb-s5")
	VLAN   bool   // also create 802.1Q VLAN 100 on the LAN side (cli0.100 <-> fw-lan.100)
}

// Topology holds the namespace names and addresses of a `client -- fw -- server` lab.
type Topology struct {
	ClientNS string
	FWNS     string
	ServerNS string
	HasVLAN  bool
}

// Standard addresses assigned by NewForwardingTopology.
const (
	ClientIP     = "10.50.1.2"
	FWLanIP      = "10.50.1.1"
	FWWanIP      = "10.50.2.1"
	ServerIP     = "10.50.2.2"
	ClientVLANIP = "10.50.100.2"
	FWLanVLANIP  = "10.50.100.1"
	VLANID       = 100
)

// NewForwardingTopology creates three isolated network namespaces wired as:
//
//	client (cli0 10.50.1.2/24) <---> (fw-lan 10.50.1.1/24) fw (fw-wan 10.50.2.1/24) <---> (srv0 10.50.2.2/24) server
//
// When opts.VLAN is true, it also adds 802.1Q VLAN 100 (cli0.100 10.50.100.2/24 <-> fw-lan.100 10.50.100.1/24).
// All namespaces are torn down automatically via t.Cleanup.
func NewForwardingTopology(t *testing.T, opts Options) *Topology {
	t.Helper()
	pfx := opts.Prefix
	if pfx == "" {
		pfx = "sb-s5"
	}
	top := &Topology{
		ClientNS: pfx + "-cli",
		FWNS:     pfx + "-fw",
		ServerNS: pfx + "-srv",
		HasVLAN:  opts.VLAN,
	}

	for _, ns := range []string{top.ClientNS, top.FWNS, top.ServerNS} {
		_ = exec.Command("ip", "netns", "del", ns).Run() // #nosec G204 -- test netns cleanup
		runIP(t, "netns", "add", ns)
	}
	t.Cleanup(func() {
		for _, ns := range []string{top.ClientNS, top.FWNS, top.ServerNS} {
			_ = exec.Command("ip", "netns", "del", ns).Run() // #nosec G204 -- test netns cleanup
		}
	})

	// Create veth pairs inside top.FWNS so parallel or back-to-back suites never
	// collide on fixed interface names in the root namespace during async teardown.
	top.Exec(t, top.FWNS, "ip", "link", "add", "cli0", "type", "veth", "peer", "name", "fw-lan")
	top.Exec(t, top.FWNS, "ip", "link", "add", "fw-wan", "type", "veth", "peer", "name", "srv0")
	top.Exec(t, top.FWNS, "ip", "link", "set", "cli0", "netns", top.ClientNS)
	top.Exec(t, top.FWNS, "ip", "link", "set", "srv0", "netns", top.ServerNS)

	top.Exec(t, top.ClientNS, "ip", "link", "set", "lo", "up")
	top.Exec(t, top.ClientNS, "ip", "addr", "add", ClientIP+"/24", "dev", "cli0")
	top.Exec(t, top.ClientNS, "ip", "link", "set", "cli0", "up")
	top.Exec(t, top.ClientNS, "ip", "route", "add", "default", "via", FWLanIP)

	top.Exec(t, top.FWNS, "ip", "link", "set", "lo", "up")
	top.Exec(t, top.FWNS, "ip", "addr", "add", FWLanIP+"/24", "dev", "fw-lan")
	top.Exec(t, top.FWNS, "ip", "addr", "add", FWWanIP+"/24", "dev", "fw-wan")
	top.Exec(t, top.FWNS, "ip", "link", "set", "fw-lan", "up")
	top.Exec(t, top.FWNS, "ip", "link", "set", "fw-wan", "up")
	top.Exec(t, top.FWNS, "sysctl", "-qw",
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.rp_filter=0",
		"net.ipv4.conf.fw-lan.rp_filter=0",
		"net.ipv4.conf.fw-wan.rp_filter=0",
	)

	top.Exec(t, top.ServerNS, "ip", "link", "set", "lo", "up")
	top.Exec(t, top.ServerNS, "ip", "addr", "add", ServerIP+"/24", "dev", "srv0")
	top.Exec(t, top.ServerNS, "ip", "link", "set", "srv0", "up")
	top.Exec(t, top.ServerNS, "ip", "route", "add", "default", "via", FWWanIP)

	if opts.VLAN {
		vid := strconv.Itoa(VLANID)
		// veth keeps the tag beside the packet instead of in it, so XDP on fw-lan
		// would take VLAN traffic for LAN traffic. A real cable carries the tag.
		top.Exec(t, top.ClientNS, "ethtool", "-K", "cli0", "txvlan", "off")
		top.Exec(t, top.ClientNS, "ip", "link", "add", "link", "cli0", "name", "cli0."+vid, "type", "vlan", "id", vid)
		top.Exec(t, top.ClientNS, "ip", "addr", "add", ClientVLANIP+"/24", "dev", "cli0."+vid)
		top.Exec(t, top.ClientNS, "ip", "link", "set", "cli0."+vid, "up")

		top.Exec(t, top.FWNS, "ip", "link", "add", "link", "fw-lan", "name", "fw-lan."+vid, "type", "vlan", "id", vid)
		top.Exec(t, top.FWNS, "ip", "addr", "add", FWLanVLANIP+"/24", "dev", "fw-lan."+vid)
		top.Exec(t, top.FWNS, "ip", "link", "set", "fw-lan."+vid, "up")
		top.Exec(t, top.FWNS, "sysctl", "-qw", "net.ipv4.conf.fw-lan/"+vid+".rp_filter=0")
	}

	return top
}

// Exec runs a command inside namespace ns and fails the test on non-zero exit.
func (top *Topology) Exec(t *testing.T, ns, cmd string, args ...string) string {
	t.Helper()
	out, err := top.ExecAllowFail(ns, cmd, args...)
	if err != nil {
		t.Fatalf("netns %s: %s %v failed: %v\n%s", ns, cmd, args, err, out)
	}
	return out
}

// ExecAllowFail runs a command inside namespace ns and returns its combined output and error.
func (top *Topology) ExecAllowFail(ns, cmd string, args ...string) (string, error) {
	all := append([]string{"netns", "exec", ns, cmd}, args...)
	// #nosec G204 -- test netns helper.
	out, err := exec.Command("ip", all...).CombinedOutput()
	return string(out), err
}

// IfIndex returns the numeric Linux ifindex of ifname inside namespace ns.
func (top *Topology) IfIndex(t *testing.T, ns, ifname string) int {
	t.Helper()
	out := strings.TrimSpace(top.Exec(t, ns, "cat", "/sys/class/net/"+ifname+"/ifindex"))
	idx, err := strconv.Atoi(out)
	if err != nil {
		t.Fatalf("parse ifindex %q for %s/%s: %v", out, ns, ifname, err)
	}
	return idx
}

// SetMTU changes the MTU of ifname inside namespace ns.
func (top *Topology) SetMTU(t *testing.T, ns, ifname string, mtu int) {
	t.Helper()
	top.Exec(t, ns, "ip", "link", "set", "dev", ifname, "mtu", strconv.Itoa(mtu))
}

// WithNS runs fn on a locked OS thread switched into network namespace ns.
func (top *Topology) WithNS(t *testing.T, ns string, fn func()) {
	t.Helper()
	if err := WithNSErr(ns, fn); err != nil {
		t.Fatalf("WithNS(%s): %v", ns, err)
	}
}

// WithNSErr switches the current OS thread into namespace ns, executes fn, and restores the original namespace.
func WithNSErr(ns string, fn func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origFD, err := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open orig netns: %w", err)
	}
	defer func() {
		_ = unix.Setns(origFD, unix.CLONE_NEWNET)
		_ = unix.Close(origFD)
	}()

	targetFD, err := unix.Open("/var/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open netns %s: %w", ns, err)
	}
	defer func() { _ = unix.Close(targetFD) }()

	if err := unix.Setns(targetFD, unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("setns %s: %w", ns, err)
	}
	fn()
	return nil
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	// #nosec G204 -- constant "ip" binary with test-controlled args.
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v failed: %v\n%s", args, err, string(out))
	}
}
