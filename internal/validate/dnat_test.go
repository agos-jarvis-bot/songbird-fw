package validate_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// Helpers for the DNAT conflict scenarios (DM-35, DM-40, DM-41).

func flow(name, source, destination, service, nat string) string {
	return fmt.Sprintf(`{name: %s, source: [%s], destination: [%s], service: [%s], action: accept%s}`,
		name, source, destination, service, nat)
}

func rs(name, from, to string, rules ...string) string {
	return obj("RuleSet", name, fmt.Sprintf(`{from: %s, to: %s, rules: [%s]}`, from, to, strings.Join(rules, ", ")))
}

func svc(name, protocols string) string {
	return obj("Service", name, `{protocols: [`+protocols+`]}`)
}

func runFiles(t *testing.T, files map[string]string) []diag.Issue {
	t.Helper()
	docs, loadIssues, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	if len(loadIssues) != 0 {
		t.Fatalf("loading: %v", loadIssues)
	}
	return runDocuments(t, docs)
}

// The exact behaviour of dnat-overlap, dnat-management-port and dnat-foreign-address:
// what is rejected, and the closest thing that is still accepted.
func TestDNATConflicts(t *testing.T) {
	staticWan2 := obj("Interface", "wan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["198.51.100.2/24"]}}`)
	dmz := obj("Interface", "dmz", `{type: physical, device: eth3, ipv4: {mode: static, addresses: ["192.168.30.1/24"]}}`)
	host2 := obj("Address", "host2", `{subnet: "192.168.1.11/32"}`)
	wanIP := obj("Address", "wanip", `{subnet: "203.0.113.2/32"}`)
	wanIP2 := obj("Address", "wanip2", `{subnet: "203.0.113.3/32"}`)
	wan2IP := obj("Address", "wan2ip", `{subnet: "198.51.100.2/32"}`)
	pub2 := obj("Address", "pub2", `{subnet: "203.0.113.11/32"}`)
	dhcpWan := obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: dhcp}}`)
	wanHTTPS := obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`)
	wanSSH := obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [ssh], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`)
	wanPing := obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [ping], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`)
	wanHTTPSandSSH := obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https, ssh], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`)
	wanTwoAddresses := obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24", "203.0.113.3/24"]}}`)
	udp443 := svc("udp443", `{protocol: udp, port: 443}`)
	ssh22 := svc("ssh22", `{protocol: tcp, port: 22}`)
	rangeA := svc("rangea", `{protocol: tcp, port: "8000-8010"}`)
	p8005 := svc("p8005", `{protocol: tcp, port: 8005}`)
	p8011 := svc("p8011", `{protocol: tcp, port: 8011}`)
	range443 := svc("range443", `{protocol: tcp, port: "440-450"}`)
	bothPorts := svc("bothports", `{protocol: tcp, port: 22}, {protocol: tcp, port: 443}`)
	icmpAny := svc("icmpany", `{protocol: icmp}`)
	icmp8 := svc("icmp8", `{protocol: icmp, icmpType: 8}`)
	icmp0 := svc("icmp0", `{protocol: icmp, icmpType: 0}`)
	icmp8c0 := svc("icmp8c0", `{protocol: icmp, icmpType: 8, icmpCode: 0}`)
	icmpv6 := svc("ping6", `{protocol: icmpv6, icmpType: 128}`)
	gre := svc("gre", `{protocol: ip, protocolNumber: 47}`)
	esp := svc("esp", `{protocol: ip, protocolNumber: 50}`)
	fqdn := obj("Address", "fqdn", `{fqdn: "example.org"}`)
	mac := obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:01"}`)
	v6 := obj("Address", "v6", `{subnet: "2001:db8::/32"}`)
	groupOwn := obj("AddressGroup", "pubs", `{members: [wanip]}`)
	groupMixed := obj("AddressGroup", "pubs", `{members: [wanip, pub]}`)
	net24 := obj("Address", "net24", `{subnet: "203.0.113.0/24"}`)
	rangeOwn := obj("Address", "rangeown", `{range: {start: "203.0.113.2", end: "203.0.113.3"}}`)
	system8443 := obj("System", "system", `{hostname: fw01, admin: {httpsPort: 8443}}`)
	zoneWan := obj("Zone", "outside", `{interfaces: [wan]}`)
	zoneWan2 := obj("Zone", "outside", `{interfaces: [wan, wan2]}`)
	zoneWan2DHCP := obj("Zone", "outside", `{interfaces: [wan, wan2]}`)

	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		// dnat-overlap: DM-41
		{"two forwards of tcp 443 from wan to two servers",
			with(base(), map[string]string{
				"host2.yaml": host2,
				"rs.yaml":    rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host2", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"overlap in two RuleSets with the same incoming Interface",
			with(base(), map[string]string{
				"dmz.yaml": dmz,
				"rs1.yaml": rs("rs1", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}")),
				"rs2.yaml": rs("rs2", "wan", "dmz", flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"different incoming Interfaces do not overlap",
			with(base(), map[string]string{
				"wan2.yaml": staticWan2,
				"rs1.yaml":  rs("rs1", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}")),
				"rs2.yaml":  rs("rs2", "wan2", "lan", flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"overlap through a Zone that contains the Interface",
			with(base(), map[string]string{
				"z.yaml":   zoneWan,
				"rs1.yaml": rs("rs1", "outside", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}")),
				"rs2.yaml": rs("rs2", "wan", "lan", flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"one finding per pair even when two Interfaces are shared",
			with(base(), map[string]string{
				"wan2.yaml": staticWan2,
				"dmz.yaml":  dmz,
				"z.yaml":    zoneWan2,
				"rs1.yaml":  rs("rs1", "outside", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}")),
				"rs2.yaml":  rs("rs2", "outside", "dmz", flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"overlap through port ranges",
			with(base(), map[string]string{
				"rangeA.yaml": rangeA,
				"p8005.yaml":  p8005,
				"rs.yaml":     rs("rs", "wan", "lan", flow("one", "any", "host", "rangea", ", nat: {type: dnat}"), flow("two", "any", "host", "p8005", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"adjacent port ranges do not overlap",
			with(base(), map[string]string{
				"rangeA.yaml": rangeA,
				"p8011.yaml":  p8011,
				"rs.yaml":     rs("rs", "wan", "lan", flow("one", "any", "host", "rangea", ", nat: {type: dnat}"), flow("two", "any", "host", "p8011", ", nat: {type: dnat}"))}),
			nil},
		{"different protocols do not overlap",
			with(base(), map[string]string{
				"udp443.yaml": udp443,
				"rs.yaml":     rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "udp443", ", nat: {type: dnat}"))}),
			nil},
		{"different sources still overlap",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "pub", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"original service uses translateServiceFrom",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "alt", ", nat: {type: dnat, translateServiceFrom: https}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"a disabled rule is ignored",
			with(base(), map[string]string{
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: one, enabled: false, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}}, {name: two, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}}]}`)}),
			nil},
		{"any as original destination overlaps the own address",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [any]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"different own addresses do not overlap",
			with(base(), map[string]string{
				"wan.yaml":    wanTwoAddresses,
				"wanip.yaml":  wanIP,
				"wanip2.yaml": wanIP2,
				"rs.yaml":     rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [wanip]}"), flow("two", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [wanip2]}"))}),
			nil},
		{"a destination range containing the own address overlaps the omitted one",
			with(base(), map[string]string{
				"wan.yaml":      wanTwoAddresses,
				"rangeown.yaml": rangeOwn,
				"rs.yaml":       rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [rangeown]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"two rules with a DHCP Interface overlap on its unknown address",
			with(base(), map[string]string{
				"wan.yaml": dhcpWan,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"any overlaps the unknown address of a DHCP Interface",
			with(base(), map[string]string{
				"wan.yaml": dhcpWan,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [any]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"a narrow range against the unknown address of a DHCP Interface is not a finding",
			with(base(), map[string]string{
				"wan.yaml": dhcpWan,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pub]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"two narrow ranges overlap on a DHCP Interface",
			with(base(), map[string]string{
				"wan.yaml": dhcpWan,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pub]}"), flow("two", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			[]string{"dnat-overlap"}},
		{"any6 as original destination is IPv6 and is ignored",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [any6]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"an IPv6 Address as original destination is ignored",
			with(base(), map[string]string{
				"v6.yaml": v6,
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [v6]}"))}),
			nil},
		{"icmp without type covers every type",
			with(base(), map[string]string{
				"icmpany.yaml": icmpAny,
				"icmp8.yaml":   icmp8,
				"rs.yaml":      rs("rs", "wan", "lan", flow("one", "any", "host", "icmpany", ", nat: {type: dnat}"), flow("two", "any", "host", "icmp8", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"icmp types differ",
			with(base(), map[string]string{
				"icmp8.yaml": icmp8,
				"icmp0.yaml": icmp0,
				"rs.yaml":    rs("rs", "wan", "lan", flow("one", "any", "host", "icmp8", ", nat: {type: dnat}"), flow("two", "any", "host", "icmp0", ", nat: {type: dnat}"))}),
			nil},
		{"icmp without code covers every code",
			with(base(), map[string]string{
				"icmp8.yaml":   icmp8,
				"icmp8c0.yaml": icmp8c0,
				"rs.yaml":      rs("rs", "wan", "lan", flow("one", "any", "host", "icmp8", ", nat: {type: dnat}"), flow("two", "any", "host", "icmp8c0", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"icmpv6 entries compare type and code",
			with(base(), map[string]string{
				"ping6.yaml": icmpv6,
				"rs.yaml":    rs("rs", "wan", "lan", flow("one", "any", "host", "ping6", ", nat: {type: dnat}"), flow("two", "any", "host", "ping6", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"ip entries compare the protocol number",
			with(base(), map[string]string{
				"gre.yaml": gre,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "gre", ", nat: {type: dnat}"), flow("two", "any", "host", "gre", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"different ip protocol numbers do not overlap",
			with(base(), map[string]string{
				"gre.yaml": gre,
				"esp.yaml": esp,
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "gre", ", nat: {type: dnat}"), flow("two", "any", "host", "esp", ", nat: {type: dnat}"))}),
			nil},
		{"the Service any covers every protocol and port",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "any", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"both is a dnat type too",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: both}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"snat does not translate the destination",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: snat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"a disabled Interface is not an incoming Interface",
			with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, enabled: false, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
				"rs.yaml":  rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"a VLAN whose parent is disabled is not an incoming Interface",
			with(base(), map[string]string{
				"wan.yaml":  obj("Interface", "wan", `{type: physical, device: eth0, enabled: false, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
				"vlan.yaml": obj("Interface", "v", `{type: vlan, parent: wan, vlanId: 10, ipv4: {mode: static, addresses: ["10.0.0.1/24"]}}`),
				"rs.yaml":   rs("rs", "v", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"a VLAN whose parent is enabled is an incoming Interface",
			with(base(), map[string]string{
				"vlan.yaml": obj("Interface", "v", `{type: vlan, parent: wan, vlanId: 10, ipv4: {mode: static, addresses: ["10.0.0.1/24"]}}`),
				"rs.yaml":   rs("rs", "v", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"a group in translateDestinationFrom overlaps the omitted destination",
			with(base(), map[string]string{
				"wanip.yaml": wanIP,
				"group.yaml": groupOwn,
				"rs.yaml":    rs("rs", "wan", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pubs]}"), flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-overlap"}},
		{"a dangling from is skipped",
			with(base(), map[string]string{
				"rs1.yaml": rs("rs1", "nope", "lan", flow("one", "any", "host", "https", ", nat: {type: dnat}")),
				"rs2.yaml": rs("rs2", "wan", "lan", flow("two", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dangling-ref"}},

		// dnat-management-port: DM-35
		{"https forward on an Interface with allowAccess https",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"https management port in translateServiceFrom",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateServiceFrom: https}"))}),
			[]string{"dnat-management-port"}},
		{"custom https port is the management port",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"sys.yaml": system8443,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"with a custom https port, tcp 443 is free",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"sys.yaml": system8443,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"ssh forward on an Interface with allowAccess ssh",
			with(base(), map[string]string{
				"wan.yaml":   wanSSH,
				"ssh22.yaml": ssh22,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "ssh22", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"ping is not covered",
			with(base(), map[string]string{
				"wan.yaml": wanPing,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"https on another Interface is not the incoming one",
			with(base(), map[string]string{
				"wan.yaml":  wanHTTPS,
				"wan2.yaml": staticWan2,
				"rs.yaml":   rs("rs", "wan2", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			nil},
		{"omitted destination on a DHCP Interface includes its address",
			with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https], ipv4: {mode: dhcp}}`),
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"a narrow range against the unknown DHCP address is not a finding",
			with(base(), map[string]string{
				"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https], ipv4: {mode: dhcp}}`),
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			nil},
		{"a port range containing 443",
			with(base(), map[string]string{
				"wan.yaml":      wanHTTPS,
				"range443.yaml": range443,
				"rs.yaml":       rs("rs", "wan", "lan", flow("r", "any", "host", "range443", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"udp 443 is not the https management port",
			with(base(), map[string]string{
				"wan.yaml":    wanHTTPS,
				"udp443.yaml": udp443,
				"rs.yaml":     rs("rs", "wan", "lan", flow("r", "any", "host", "udp443", ", nat: {type: dnat}"))}),
			nil},
		{"both is covered too",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: both}"))}),
			[]string{"dnat-management-port"}},
		{"one finding per rule and management service",
			with(base(), map[string]string{
				"wan.yaml":       wanHTTPSandSSH,
				"bothports.yaml": bothPorts,
				"rs.yaml":        rs("rs", "wan", "lan", flow("r", "any", "host", "bothports", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port", "dnat-management-port"}},
		{"one finding when a Zone has two Interfaces with https",
			with(base(), map[string]string{
				"wan.yaml":  wanHTTPS,
				"wan2.yaml": obj("Interface", "wan2", `{type: physical, device: eth2, allowAccess: [https], ipv4: {mode: static, addresses: ["198.51.100.2/24"]}}`),
				"z.yaml":    zoneWan2,
				"rs.yaml":   rs("rs", "outside", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"a disabled rule does not take the management port",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, enabled: false, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}}]}`)}),
			nil},
		{"the Service any includes tcp 443",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "any", ", nat: {type: dnat}"))}),
			[]string{"dnat-management-port"}},
		{"an explicit own address is included",
			with(base(), map[string]string{
				"wan.yaml":   wanHTTPS,
				"wanip.yaml": wanIP,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [wanip]}"))}),
			[]string{"dnat-management-port"}},
		{"an explicit foreign address is not an address of the Interface",
			with(base(), map[string]string{
				"wan.yaml": wanHTTPS,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			[]string{"dnat-foreign-address"}},

		// dnat-foreign-address: DM-40 (warning)
		{"an explicit own address is not foreign",
			with(base(), map[string]string{
				"wanip.yaml": wanIP,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [wanip]}"))}),
			nil},
		{"an explicit foreign address warns",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			[]string{"dnat-foreign-address"}},
		{"a group with one foreign address is one warning",
			with(base(), map[string]string{
				"wanip.yaml": wanIP,
				"group.yaml": groupMixed,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pubs]}"))}),
			[]string{"dnat-foreign-address"}},
		{"a group of own addresses does not warn",
			with(base(), map[string]string{
				"wanip.yaml": wanIP,
				"group.yaml": groupOwn,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pubs]}"))}),
			nil},
		{"two foreign entries are two warnings",
			with(base(), map[string]string{
				"pub2.yaml": pub2,
				"rs.yaml":   rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub, pub2]}"))}),
			[]string{"dnat-foreign-address", "dnat-foreign-address"}},
		{"any and any6 are skipped",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat, translateDestinationFrom: [any, any6]}"))}),
			nil},
		{"a foreign entry on a DHCP Interface does not warn",
			with(base(), map[string]string{
				"wan.yaml": dhcpWan,
				"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			nil},
		{"a disabled rule does not warn",
			with(base(), map[string]string{
				"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, enabled: false, source: [any], destination: [host], service: [alt], action: accept, nat: {type: dnat, translateDestinationFrom: [pub]}}]}`)}),
			nil},
		{"a Zone with a DHCP member does not warn",
			with(base(), map[string]string{
				"wan2.yaml": dhcpWan2,
				"z.yaml":    zoneWan2DHCP,
				"rs.yaml":   rs("rs", "outside", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			nil},
		{"an address of a Zone member is fine",
			with(base(), map[string]string{
				"wan2.yaml":   staticWan2,
				"wan2ip.yaml": wan2IP,
				"z.yaml":      zoneWan2,
				"rs.yaml":     rs("rs", "outside", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [wan2ip]}"))}),
			nil},
		{"a foreign address on a Zone warns",
			with(base(), map[string]string{
				"wan2.yaml": staticWan2,
				"z.yaml":    zoneWan2,
				"rs.yaml":   rs("rs", "outside", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			[]string{"dnat-foreign-address"}},
		{"a subnet that only contains the own address and others warns",
			with(base(), map[string]string{
				"net24.yaml": net24,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [net24]}"))}),
			[]string{"dnat-foreign-address"}},
		{"one own and one foreign entry warns once",
			with(base(), map[string]string{
				"wanip.yaml": wanIP,
				"rs.yaml":    rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [wanip, pub]}"))}),
			[]string{"dnat-foreign-address"}},
		{"a dangling from skips the foreign check",
			with(base(), map[string]string{
				"rs.yaml": rs("rs", "nope", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub]}"))}),
			[]string{"dangling-ref"}},
		{"FQDN and MAC entries have no IPv4 address",
			with(base(), map[string]string{
				"fqdn.yaml": fqdn,
				"mac.yaml":  mac,
				"rs.yaml":   rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [fqdn, m]}"))}),
			[]string{"mac-as-destination", "unsupported-address-kind", "unsupported-address-kind"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rulesOf(runFiles(t, tt.files))
			if !slices.Equal(got, tt.want) {
				t.Errorf("rules %v, want %v", got, tt.want)
			}
		})
	}
}

// The dhcpWan2 helper is only used by the Zone-with-DHCP scenario.
var dhcpWan2 = obj("Interface", "wan2", `{type: physical, device: eth2, ipv4: {mode: dhcp}}`)

// Paths, severities and messages of the three rules.
func TestDNATFindingDetails(t *testing.T) {
	t.Run("dnat-overlap is reported at the later rule and names the other one", func(t *testing.T) {
		files := with(base(), map[string]string{
			"rs.yaml": rs("rs", "wan", "lan",
				flow("one", "any", "host", "https", ", nat: {type: dnat}"),
				flow("two", "any", "host", "https", ", nat: {type: dnat}")),
		})
		issues := runFiles(t, files)
		if len(issues) != 1 {
			t.Fatalf("findings %v, want one", issues)
		}
		is := issues[0]
		if is.Rule != "dnat-overlap" || is.Path != "/spec/rules/1/nat" || is.Severity != diag.Error {
			t.Errorf("got %s at %s (%v), want dnat-overlap at /spec/rules/1/nat (error)", is.Rule, is.Path, is.Severity)
		}
		for _, want := range []string{"wan", "one", "rs", "rs.yaml:"} {
			if !strings.Contains(is.Message, want) {
				t.Errorf("message %q does not contain %q", is.Message, want)
			}
		}
	})

	t.Run("dnat-management-port names the Interface and what to do", func(t *testing.T) {
		files := with(base(), map[string]string{
			"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
			"rs.yaml":  rs("rs", "wan", "lan", flow("r", "any", "host", "https", ", nat: {type: dnat}")),
		})
		issues := runFiles(t, files)
		if len(issues) != 1 {
			t.Fatalf("findings %v, want one", issues)
		}
		is := issues[0]
		if is.Rule != "dnat-management-port" || is.Path != "/spec/rules/0/nat" || is.Severity != diag.Error {
			t.Errorf("got %s at %s (%v), want dnat-management-port at /spec/rules/0/nat (error)", is.Rule, is.Path, is.Severity)
		}
		for _, want := range []string{"wan", "translateServiceFrom", "allowAccess"} {
			if !strings.Contains(is.Message, want) {
				t.Errorf("message %q does not contain %q", is.Message, want)
			}
		}
	})

	t.Run("dnat-foreign-address is a warning at the entry", func(t *testing.T) {
		files := with(base(), map[string]string{
			"pub2.yaml": obj("Address", "pub2", `{subnet: "203.0.113.11/32"}`),
			"rs.yaml":   rs("rs", "wan", "lan", flow("r", "any", "host", "alt", ", nat: {type: dnat, translateDestinationFrom: [pub, pub2]}")),
		})
		issues := runFiles(t, files)
		if len(issues) != 2 {
			t.Fatalf("findings %v, want two", issues)
		}
		for i, wantPath := range []string{"/spec/rules/0/nat/translateDestinationFrom/0", "/spec/rules/0/nat/translateDestinationFrom/1"} {
			is := issues[i]
			if is.Rule != "dnat-foreign-address" || is.Path != wantPath || is.Severity != diag.Warning {
				t.Errorf("finding %d: got %s at %s (%v), want dnat-foreign-address at %s (warning)", i, is.Rule, is.Path, is.Severity, wantPath)
			}
			if !strings.Contains(is.Message, "pub") {
				t.Errorf("message %q does not name the entry", is.Message)
			}
		}
		if diag.HasErrors(issues) {
			t.Error("a warning must not block validation")
		}
	})
}

// The Data Plane translates IPv4 only: a rule that publishes an IPv6 server translates no
// IPv4 packet, so it is not in conflict with the rule for the IPv4 server.
func TestDNATToIPv6(t *testing.T) {
	files := with(base(), map[string]string{
		"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [ssh], ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
		"h6.yaml":  obj("Address", "host6", `{subnet: "2001:db8::10/128"}`),
		"ssh.yaml": obj("Service", "ssh", `{protocols: [{protocol: tcp, port: 22}]}`),
		"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [
			{name: v4, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}},
			{name: v6, source: [any6], destination: [host6], service: [https], action: accept, nat: {type: dnat}},
			{name: v6-ssh, source: [any6], destination: [host6], service: [ssh], action: accept, nat: {type: dnat}}]}`),
	})
	if issues := issuesFor(t, files); len(issues) != 0 {
		t.Errorf("findings %v, want none", issues)
	}
}

// Nothing arrives on an Interface that is down, so there is nothing to warn about.
func TestNoWarningWithoutIncomingInterface(t *testing.T) {
	files := with(base(), map[string]string{
		"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, enabled: false, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
		"rs.yaml":  obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat, translateDestinationFrom: [pub]")),
	})
	if issues := issuesFor(t, files); len(issues) != 0 {
		t.Errorf("findings %v, want none", issues)
	}
}

// An omitted original destination stands for the addresses of all members of the Zone, on
// every one of them (dataplane.md §7.4): the address of wan, given by DHCP, is published for
// packets that arrive on lan2 too.
func TestDNATAddressOfAnotherMember(t *testing.T) {
	files := with(base(), map[string]string{
		"wan.yaml":  obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: dhcp}}`),
		"lan2.yaml": obj("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: none}}`),
		"z.yaml":    obj("Zone", "outside", `{interfaces: [wan, lan2]}`),
		"r1.yaml":   obj("RuleSet", "r1", `{from: outside, to: lan, rules: [{name: own, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}}]}`),
		"r2.yaml":   obj("RuleSet", "r2", `{from: lan2, to: lan, rules: [{name: every, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat, translateDestinationFrom: [any]}}]}`),
	})
	issues := issuesFor(t, files)
	if len(issues) != 1 || issues[0].Rule != validate.RuleDNATOverlap || !strings.Contains(issues[0].Message, "'lan2'") {
		t.Errorf("findings %v, want one dnat-overlap on lan2", issues)
	}
}

// DM-35 on an Interface whose address is not known: "any" contains it all the same.
func TestDNATManagementPortWithDHCP(t *testing.T) {
	for original, want := range map[string]int{
		"":                                  1,
		", translateDestinationFrom: [any]": 1,
		", translateDestinationFrom: [pub]": 0, // it could be the address, but nobody knows
	} {
		issues := issuesFor(t, with(base(), map[string]string{
			"wan.yaml": obj("Interface", "wan", `{type: physical, device: eth0, allowAccess: [https], ipv4: {mode: dhcp}}`),
			"rs.yaml":  obj("RuleSet", "rs", dnatRule("host", "https", "type: dnat"+original)),
		}))
		if len(issues) != want || (want == 1 && issues[0].Rule != validate.RuleDNATManagementPort) {
			t.Errorf("type: dnat%s: findings %v, want %d dnat-management-port", original, issues, want)
		}
	}
}

// The same translation on two Interfaces that no RuleSet has in common is no conflict.
func TestDNATOnDifferentInterfaces(t *testing.T) {
	const every = `rules: [{name: every, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat, translateDestinationFrom: [any]}}]}`
	files := with(base(), map[string]string{
		"dmz.yaml": obj("Interface", "dmz", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["192.168.30.1/24"]}}`),
		"r1.yaml":  obj("RuleSet", "r1", `{from: wan, to: lan, `+every),
		"r2.yaml":  obj("RuleSet", "r2", `{from: dmz, to: lan, `+every),
	})
	if issues := issuesFor(t, files); len(issues) != 0 {
		t.Errorf("findings %v, want none", issues)
	}
}

func TestDNATServiceGroup(t *testing.T) {
	files := with(base(), map[string]string{
		"sg.yaml": obj("ServiceGroup", "sg", `{members: [alt, https]}`),
		"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [
			{name: group, source: [any], destination: [host], service: [sg], action: accept, nat: {type: dnat}},
			{name: one, source: [any], destination: [host], service: [https], action: accept, nat: {type: dnat}}]}`),
	})
	if issues := issuesFor(t, files); len(issues) != 1 || issues[0].Rule != validate.RuleDNATOverlap {
		t.Errorf("findings %v, want one dnat-overlap", issues)
	}
}
