//go:build bpf

package integration

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"

	"github.com/songbird-fw/songbird-fw/bpf"
	"github.com/songbird-fw/songbird-fw/test/netns"
)

// TestSuiteS5VisibleVLANTags checks that a network card cannot hide VLAN tags from
// XDP. A hidden tag makes VLAN traffic look like traffic of the parent Interface,
// which then gets the Policies of the parent.
// Verifies-part: R-001.2, R-033
func TestSuiteS5VisibleVLANTags(t *testing.T) {
	top := netns.NewForwardingTopology(t, netns.Options{Prefix: "sb-s5-tag"})
	dp, err := bpf.Load()
	if err != nil {
		t.Fatalf("bpf.Load: %v", err)
	}
	t.Cleanup(func() { _ = dp.Close() })
	top.Exec(t, top.FWNS, "ip", "link", "add", "plain0", "type", "dummy")
	top.Exec(t, top.FWNS, "ip", "link", "set", "plain0", "up")

	for _, c := range []struct {
		name, dev string
		before    string // state of the offload before attaching
	}{
		{"L2-TAG-001/offload-is-switched-off", "fw-lan", "on"},
		{"L2-TAG-002/device-without-the-offload", "plain0", "off [fixed]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			offloads := func() map[string]string {
				t.Helper()
				got := map[string]string{}
				for _, line := range strings.Split(top.Exec(t, top.FWNS, "ethtool", "-k", c.dev), "\n") {
					if name, state, ok := strings.Cut(strings.TrimSpace(line), ": "); ok {
						got[name] = state
					}
				}
				return got
			}
			// ethtool prints the first one under its old name.
			tagOffloads := []string{"rx-vlan-offload", "rx-vlan-stag-hw-parse"}
			before := offloads()
			for _, name := range tagOffloads {
				if before[name] != c.before {
					t.Fatalf("%s is %q before attaching, the test needs %q", name, before[name], c.before)
				}
			}
			idx := top.IfIndex(t, top.FWNS, c.dev)
			top.WithNS(t, top.FWNS, func() {
				var l link.Link
				if l, err = dp.AttachXDP(idx); err != nil {
					t.Fatalf("AttachXDP: %v", err)
				}
				t.Cleanup(func() { _ = l.Close() })
			})
			after := offloads()
			for _, name := range tagOffloads {
				if !strings.HasPrefix(after[name], "off") {
					t.Errorf("%s is %q after attaching, want off", name, after[name])
				}
			}
			for name, state := range before {
				if name != tagOffloads[0] && name != tagOffloads[1] && after[name] != state {
					t.Errorf("attaching also changed %s: %q -> %q", name, state, after[name])
				}
			}
		})
	}
}
