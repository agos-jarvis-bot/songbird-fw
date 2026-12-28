package validate_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// issuesFor loads and validates one small configuration.
func issuesFor(t *testing.T, files map[string]string) []diag.Issue {
	t.Helper()
	docs, loadIssues, err := config.LoadDocuments(toMapFS(files))
	if err != nil || len(loadIssues) != 0 {
		t.Fatalf("loading: %v %v", err, loadIssues)
	}
	return runDocuments(t, docs)
}

func runRuleTable(t *testing.T, tests []struct {
	name  string
	files map[string]string
	want  []string
}) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rulesOf(issuesFor(t, tt.files)); !slices.Equal(got, tt.want) {
				t.Errorf("rules %v, want %v\n%v", got, tt.want, issuesFor(t, tt.files))
			}
		})
	}
}

func iface(name, device, ipv4 string) string {
	return obj("Interface", name, `{type: physical, device: `+device+`, ipv4: `+ipv4+`}`)
}

// Verifies: R-020.4
func TestSubnetOverlap(t *testing.T) {
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"a /25 inside another Interface's /24",
			with(base(), map[string]string{
				"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.1.128/25"]}`),
			}),
			[]string{"subnet-overlap"}},
		{"the same address on two Interfaces",
			with(base(), map[string]string{
				"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.1.1/24"]}`),
			}),
			[]string{"subnet-overlap"}},
		{"two addresses of one Interface may share a subnet",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24", "192.168.1.2/24"]}`),
			}),
			nil},
		{"two addresses of one Interface may overlap",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.0/24", "192.168.1.128/25"]}`),
			}),
			nil},
		{"a disabled later Interface still counts",
			with(base(), map[string]string{
				"z-dmz.yaml": obj("Interface", "dmz", `{type: physical, device: eth2, enabled: false, ipv4: {mode: static, addresses: ["192.168.1.128/25"]}}`),
			}),
			[]string{"subnet-overlap"}},
		{"adjacent subnets do not overlap",
			with(base(), map[string]string{
				"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.2.1/24"]}`),
			}),
			nil},
		{"one finding per address of the later Interface, not per pair of addresses",
			with(base(), map[string]string{
				"lan.yaml":   iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24", "192.168.1.2/24"]}`),
				"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.1.10/24", "192.168.1.11/24"]}`),
			}),
			[]string{"subnet-overlap", "subnet-overlap"}},
		{"IPv6 addresses are ignored",
			with(base(), map[string]string{
				"z-dmz.yaml": obj("Interface", "dmz", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.2.1/24"]}, ipv6: {mode: static, addresses: ["2001:db8::1/64"]}}`),
			}),
			nil},
	})
}

// The finding is at the later Interface and names the other one and its subnet.
func TestSubnetOverlapLocation(t *testing.T) {
	files := with(base(), map[string]string{
		"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.2.1/24", "192.168.1.128/25"]}`),
	})
	var found []diag.Issue
	for _, is := range issuesFor(t, files) {
		if is.Rule == "subnet-overlap" {
			found = append(found, is)
		}
	}
	if len(found) != 1 {
		t.Fatalf("findings %v, want one", found)
	}
	if found[0].Name != "dmz" || found[0].Path != "/spec/ipv4/addresses/1" {
		t.Errorf("reported at %s %s, want dmz /spec/ipv4/addresses/1", found[0].Name, found[0].Path)
	}
	if !strings.Contains(found[0].Message, "lan") || !strings.Contains(found[0].Message, "192.168.1.0/24") {
		t.Errorf("message %q, want the other Interface and its subnet", found[0].Message)
	}
}

// Verifies: R-020.4
func TestGatewaySubnet(t *testing.T) {
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"gateway inside the subnet",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24"], gateway: "192.168.1.254"}`),
			}),
			nil},
		{"gateway in a second subnet of the same Interface",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24", "10.0.0.1/24"], gateway: "10.0.0.254"}`),
			}),
			nil},
		{"gateway outside every subnet",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24"], gateway: "10.0.0.1"}`),
			}),
			[]string{"gateway-subnet"}},
		{"gateway equal to one of the Interface's own addresses",
			with(base(), map[string]string{
				"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24"], gateway: "192.168.1.1"}`),
			}),
			[]string{"gateway-subnet"}},
	})
}

// The two gateway failures carry different messages.
func TestGatewaySubnetMessages(t *testing.T) {
	outside := issuesFor(t, with(base(), map[string]string{
		"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24"], gateway: "10.0.0.1"}`),
	}))
	own := issuesFor(t, with(base(), map[string]string{
		"lan.yaml": iface("lan", "eth1", `{mode: static, addresses: ["192.168.1.1/24"], gateway: "192.168.1.1"}`),
	}))
	if len(outside) != 1 || len(own) != 1 {
		t.Fatalf("findings %v and %v, want one each", outside, own)
	}
	if outside[0].Message == own[0].Message {
		t.Errorf("both messages are %q, want different messages", outside[0].Message)
	}
	for _, is := range []diag.Issue{outside[0], own[0]} {
		if is.Path != "/spec/ipv4/gateway" || is.Name != "lan" {
			t.Errorf("reported at %s %s, want lan /spec/ipv4/gateway", is.Name, is.Path)
		}
	}
}

// The rule is for static mode only. The schema forbids a gateway otherwise, so
// the semantic layer is checked without it.
func TestGatewaySubnetOnlyStatic(t *testing.T) {
	files := with(base(), map[string]string{
		"lan.yaml": obj("Interface", "lan", `{type: physical, device: eth1, ipv4: {mode: dhcp, gateway: "10.0.0.1"}}`),
	})
	docs, _, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	tree, _ := config.BuildTree(docs)
	if got := rulesOf(validate.Semantic(tree)); slices.Contains(got, "gateway-subnet") {
		t.Errorf("rules %v, want no gateway-subnet for mode dhcp", got)
	}
}

// Verifies: R-020.2
func TestGroupInterface(t *testing.T) {
	bound := func(name, i, subnet string) string {
		return obj("Address", name, `{interface: `+i+`, subnet: "`+subnet+`/32"}`)
	}
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"all members bound to the group's Interface",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "lan", "192.168.1.10"),
				"b.yaml": bound("h2", "lan", "192.168.1.11"),
				"g.yaml": obj("AddressGroup", "g", `{interface: lan, members: [h1, h2]}`),
			}),
			nil},
		{"no member bound and no group Interface",
			with(base(), map[string]string{
				"g.yaml": obj("AddressGroup", "g", `{members: [host, pub]}`),
			}),
			nil},
		{"members bound to different Interfaces",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "lan", "192.168.1.10"),
				"b.yaml": bound("h2", "wan", "203.0.113.10"),
				"g.yaml": obj("AddressGroup", "g", `{members: [h1, h2]}`),
			}),
			[]string{"group-interface"}},
		{"some members bound and others not",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "lan", "192.168.1.10"),
				"g.yaml": obj("AddressGroup", "g", `{members: [h1, pub]}`),
			}),
			[]string{"group-interface"}},
		{"members bound but the group is not",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "lan", "192.168.1.10"),
				"g.yaml": obj("AddressGroup", "g", `{members: [h1]}`),
			}),
			[]string{"group-interface"}},
		{"group bound but the members are not",
			with(base(), map[string]string{
				"g.yaml": obj("AddressGroup", "g", `{interface: lan, members: [host]}`),
			}),
			[]string{"group-interface"}},
		{"group bound to another Interface than its members",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "wan", "203.0.113.10"),
				"g.yaml": obj("AddressGroup", "g", `{interface: lan, members: [h1]}`),
			}),
			[]string{"group-interface"}},
		{"one finding per group although three members disagree",
			with(base(), map[string]string{
				"a.yaml": bound("h1", "lan", "192.168.1.10"),
				"b.yaml": bound("h2", "wan", "203.0.113.10"),
				"g.yaml": obj("AddressGroup", "g", `{members: [h1, h2, host]}`),
			}),
			[]string{"group-interface"}},
		{"predefined any and any6 are unbound",
			with(base(), map[string]string{
				"g1.yaml": obj("AddressGroup", "g1", `{members: [any, any6]}`),
				"g2.yaml": obj("AddressGroup", "g2", `{members: [any6]}`),
			}),
			nil},
		{"a group bound to an Interface may not contain any",
			with(base(), map[string]string{
				"g.yaml": obj("AddressGroup", "g", `{interface: lan, members: [any]}`),
			}),
			[]string{"group-interface"}},
		{"a member whose Interface does not exist is only a dangling reference",
			with(base(), map[string]string{
				"a.yaml": obj("Address", "h1", `{interface: nope, subnet: "192.168.1.10/32"}`),
				"g.yaml": obj("AddressGroup", "g", `{members: [h1]}`),
			}),
			[]string{"dangling-ref"}},
	})
}

func TestGroupInterfacePointerAndMessage(t *testing.T) {
	const (
		lan  = `{interface: lan, subnet: "192.168.1.10/32"}`
		wan  = `{interface: wan, subnet: "203.0.113.10/32"}`
		free = `{subnet: "192.168.1.10/32"}`
	)
	for _, tt := range []struct{ name, h1, h2, group, path, message string }{
		{"members of two Interfaces", lan, wan, `{members: [h1, h2]}`, "/spec/members",
			"members 'h1' and 'h2' are bound to different Interfaces, 'lan' and 'wan': split the group, or remove 'interface' from its members (DM-16)"},
		{"members of two Interfaces, bound group", lan, wan, `{interface: lan, members: [h1, h2]}`, "/spec/interface",
			"members 'h1' and 'h2' are bound to different Interfaces, 'lan' and 'wan': split the group, or remove 'interface' from its members (DM-16)"},
		{"one member is not bound", lan, free, `{interface: lan, members: [h1, h2]}`, "/spec/interface",
			"member 'h1' is bound to Interface 'lan' but member 'h2' is not bound (DM-16)"},
		{"the group is not bound", lan, lan, `{members: [h1, h2]}`, "/spec/members",
			"all members are bound to Interface 'lan': the group needs 'interface: lan' (DM-16)"},
		{"the group is bound to another Interface", lan, lan, `{interface: wan, members: [h1, h2]}`, "/spec/interface",
			"the group is bound to Interface 'wan' but its members to 'lan' (DM-16)"},
		{"only the group is bound", free, free, `{interface: wan, members: [h1, h2]}`, "/spec/interface",
			"the group is bound to Interface 'wan' but its members are not bound (DM-16)"},
	} {
		issues := issuesFor(t, with(base(), map[string]string{
			"a.yaml": obj("Address", "h1", tt.h1), "b.yaml": obj("Address", "h2", tt.h2), "g.yaml": obj("AddressGroup", "g", tt.group),
		}))
		if len(issues) != 1 || issues[0].Path != tt.path || issues[0].Message != tt.message {
			t.Errorf("%s: got %v\nwant %s (%s)", tt.name, issues, tt.message, tt.path)
		}
	}
}

// Verifies: R-020.2
func TestDuplicateProtocol(t *testing.T) {
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"the same tcp entry twice",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}, {protocol: tcp, port: 443}]}`),
			}),
			[]string{"duplicate-protocol"}},
		{"port 80 and the range 80-80 are equal",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 80}, {protocol: tcp, port: "80-80"}]}`),
			}),
			[]string{"duplicate-protocol"}},
		{"overlapping but different port ranges are allowed",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: "80-90"}, {protocol: tcp, port: "85-95"}]}`),
			}),
			nil},
		{"the same port on different protocols",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}, {protocol: udp, port: 443}]}`),
			}),
			nil},
		{"the same protocol with different ports",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 80}, {protocol: tcp, port: 443}]}`),
			}),
			nil},
		{"the same ICMP type and code twice",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: icmp, icmpType: 8, icmpCode: 0}, {protocol: icmp, icmpType: 8, icmpCode: 0}]}`),
			}),
			[]string{"duplicate-protocol"}},
		{"ICMP entries with a different code",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: icmp, icmpType: 8, icmpCode: 0}, {protocol: icmp, icmpType: 8, icmpCode: 1}]}`),
			}),
			nil},
		{"the same raw protocol number twice",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: ip, protocolNumber: 47}, {protocol: ip, protocolNumber: 47}]}`),
			}),
			[]string{"duplicate-protocol"}},
		{"the third entry repeats the first",
			with(base(), map[string]string{
				"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}, {protocol: udp, port: 53}, {protocol: tcp, port: 443}]}`),
			}),
			[]string{"duplicate-protocol"}},
	})
}

func TestDuplicateProtocolPointer(t *testing.T) {
	issues := issuesFor(t, with(base(), map[string]string{
		"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}, {protocol: udp, port: 53}, {protocol: tcp, port: 443}]}`),
	}))
	if len(issues) != 1 || issues[0].Path != "/spec/protocols/2" {
		t.Errorf("findings %v, want one at /spec/protocols/2", issues)
	}
}

// Verifies: R-020.2
func TestDHCPGatewayInRange(t *testing.T) {
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"gateway inside the range",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.150", dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			[]string{"dhcp-gateway-in-range"}},
		{"gateway equal to the start of the range",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.100", dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-gateway-in-range"}},
		{"gateway equal to the end of the range",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.200", dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-gateway-in-range"}},
		{"gateway outside the range in the same subnet",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.50", dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			nil},
		{"gateway equal to the Interface address is normal",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.1", dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			nil},
		{"gateway equal to the Interface address inside the range: only the existing rule reports",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.1", end: "192.168.1.50"}, gateway: "192.168.1.1", dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			[]string{"dhcp-range-own-address"}},
		{"omitted gateway and a range with the Interface address: only the existing rule reports",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.1", end: "192.168.1.50"}, dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			[]string{"dhcp-range-own-address"}},
		{"gateway outside the subnet is only the existing rule",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "10.0.0.1", dnsServers: ["1.1.1.1"]}`, "lan"),
			}),
			[]string{"dhcp-gateway-subnet"}},
	})
}

// Verifies: R-020.2
func TestDHCPReservationOwnAddress(t *testing.T) {
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"reservation of the Interface's own address",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.1"}]}`, "lan"),
			}),
			[]string{"dhcp-reservation-own-address"}},
		{"reservation of the pool's gateway",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.50", dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.50"}]}`, "lan"),
			}),
			[]string{"dhcp-reservation-own-address"}},
		{"a gateway equal to the Interface address is reported once",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.1", dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.1"}]}`, "lan"),
			}),
			[]string{"dhcp-reservation-own-address"}},
		{"a reservation outside the range that is neither own nor gateway",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.50"}]}`, "lan"),
			}),
			nil},
		{"two reservations of own or gateway addresses",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "192.168.1.50", dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.1"}, {mac: "aa:bb:cc:dd:ee:02", address: "192.168.1.50"}]}`, "lan"),
			}),
			[]string{"dhcp-reservation-own-address", "dhcp-reservation-own-address"}},
		{"omitted gateway and a reservation of the Interface address",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.1"}]}`, "lan"),
			}),
			[]string{"dhcp-reservation-own-address"}},
		{"own address also inside the range: both rules report",
			with(base(), map[string]string{
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.1", end: "192.168.1.50"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.1"}]}`, "lan"),
			}),
			[]string{"dhcp-range-own-address", "dhcp-reservation-own-address"}},
	})
}

// Verifies: R-058
func TestListenOnTwice(t *testing.T) {
	zone := obj("Zone", "internal", `{interfaces: [lan]}`)
	dnsNTP := func(dns, ntp string) string {
		return obj("System", "system", `{hostname: fw01, systemServices: {`+
			`dns: {mode: forwarder, upstreams: ["1.1.1.1"], listenOn: [`+dns+`]}, `+
			`ntp: {enabled: true, listenOn: [`+ntp+`]}}}`)
	}
	runRuleTable(t, []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"Interface in listenOn next to its Zone",
			with(base(), map[string]string{
				"z.yaml":   zone,
				"sys.yaml": dnsNTP("internal, lan", ""),
			}),
			[]string{"listen-on-twice"}},
		{"Zone in listenOn next to its Interface: order does not matter",
			with(base(), map[string]string{
				"z.yaml":   zone,
				"sys.yaml": dnsNTP("lan, internal", ""),
			}),
			[]string{"listen-on-twice"}},
		{"two different Interfaces directly",
			with(base(), map[string]string{
				"sys.yaml": dnsNTP("lan, wan", ""),
			}),
			nil},
		{"the same Zone entry only once",
			with(base(), map[string]string{
				"z.yaml":   zone,
				"sys.yaml": dnsNTP("internal", "internal"),
			}),
			nil},
		{"NTP has the duplicate, DNS is independent",
			with(base(), map[string]string{
				"z.yaml":   zone,
				"sys.yaml": dnsNTP("internal", "lan, internal"),
			}),
			[]string{"listen-on-twice"}},
		{"DNS and NTP each have their own duplicate",
			with(base(), map[string]string{
				"z.yaml":   zone,
				"sys.yaml": dnsNTP("internal, lan", "internal, lan"),
			}),
			[]string{"listen-on-twice", "listen-on-twice"}},
		{"an unknown listenOn name is only a dangling reference",
			with(base(), map[string]string{
				"sys.yaml": dnsNTP("nope, lan", ""),
			}),
			[]string{"dangling-ref"}},
		{"a member of a two-Interface Zone listed again",
			with(base(), map[string]string{
				"z-dmz.yaml": iface("dmz", "eth2", `{mode: static, addresses: ["192.168.30.1/24"]}`),
				"z.yaml":     obj("Zone", "internal", `{interfaces: [lan, dmz]}`),
				"sys.yaml":   dnsNTP("internal, dmz", ""),
			}),
			[]string{"listen-on-twice"}},
	})
}

// The finding names the later listenOn entry of the service that repeats.
func TestListenOnTwicePointer(t *testing.T) {
	files := with(base(), map[string]string{
		"z.yaml":   obj("Zone", "internal", `{interfaces: [lan]}`),
		"sys.yaml": obj("System", "system", `{hostname: fw01, systemServices: {dns: {mode: forwarder, upstreams: ["1.1.1.1"], listenOn: [internal, lan]}, ntp: {enabled: true, listenOn: [lan, internal]}}}`),
	})
	issues := issuesFor(t, files)
	if len(issues) != 2 {
		t.Fatalf("findings %v, want two", issues)
	}
	wantPaths := []string{"/spec/systemServices/dns/listenOn/1", "/spec/systemServices/ntp/listenOn/1"}
	var got []string
	for _, is := range issues {
		if is.Rule != "listen-on-twice" || is.Name != "system" {
			t.Errorf("finding %+v, want listen-on-twice on System/system", is)
		}
		got = append(got, is.Path)
	}
	slices.Sort(got)
	if !slices.Equal(got, wantPaths) {
		t.Errorf("paths %v, want %v", got, wantPaths)
	}
}

// The third Interface overlaps the second, not the first.
func TestSubnetOverlapWithAnyEarlierInterface(t *testing.T) {
	issues := issuesFor(t, with(base(), map[string]string{
		"x1.yaml": obj("Interface", "x1", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.9.0.1/24"]}}`),
		"x2.yaml": obj("Interface", "x2", `{type: physical, device: eth3, ipv4: {mode: static, addresses: ["10.9.0.129/25"]}}`),
	}))
	if len(issues) != 1 || issues[0].Name != "x2" || !strings.Contains(issues[0].Message, "'x1'") {
		t.Errorf("findings %v, want one on x2 that names x1", issues)
	}
}

func TestDifferentProtocolNumbers(t *testing.T) {
	issues := issuesFor(t, with(base(), map[string]string{
		"vpn.yaml": obj("Service", "vpn", `{protocols: [{protocol: ip, protocolNumber: 50}, {protocol: ip, protocolNumber: 51}]}`),
	}))
	if len(issues) != 0 {
		t.Errorf("findings %v, want none", issues)
	}
}
