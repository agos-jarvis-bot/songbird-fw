package validate_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

// rulesOf returns the sorted rule IDs of issues.
func rulesOf(issues []diag.Issue) []string {
	var out []string
	for _, is := range issues {
		out = append(out, is.Rule)
	}
	sort.Strings(out)
	return out
}

func runDocuments(t *testing.T, docs []*config.Document) []diag.Issue {
	t.Helper()
	_, issues, err := validate.Documents(docs)
	if err != nil {
		t.Fatal(err)
	}
	return issues
}

func TestValidCorpusPassesBothLayers(t *testing.T) {
	docs, _ := loadDir(t, filepath.Join(corpus, "valid"))
	for _, is := range runDocuments(t, docs) {
		t.Errorf("unexpected: %s", is)
	}
}

// semanticCases lists the rules each semantic case of the invalid corpus must
// trigger, and nothing else. They are the rules validate.py reports for the
// case; the whole corpus was compared with validate.py when this layer was
// ported (issue #64).
var semanticCases = map[string][]string{
	"03-range-inverted":                {"range-order"},
	"07-nested-group":                  {"wrong-kind"},
	"08-dangling-ref":                  {"dangling-ref", "dangling-ref", "dangling-ref"},
	"09-ruleset-wildcard-interface":    {"dangling-ref", "dangling-ref"},
	"11-duplicate-pair":                {"duplicate-pair"},
	"14-zone-overlap":                  {"zone-overlap"},
	"16-dnat-any-destination":          {"dnat-any-destination"},
	"20-dup-name-across-ns":            {"unique-name"},
	"21-color-dangling":                {"dangling-ref"},
	"23-color-duplicate-hex":           {"duplicate-hex"},
	"24-color-repaint-predefined":      {"predefined-hex"},
	"25-color-shadow-predefined":       {"predefined-shadow"},
	"29-dnat-translate-to-subnet":      {"dnat-single-host"},
	"30-dnat-service-shape":            {"dnat-service-shape"},
	"31-dnat-protocol-mismatch":        {"dnat-protocol-mismatch"},
	"33-system-duplicate":              {"system-singleton", "unique-name"},
	"35-system-dns64-without-nat64":    {"dns64-without-nat64"},
	"40-predefined-any-modified":       {"predefined-immutable"},
	"41-any-protocol-user-service":     {"any-protocol"},
	"42-fqdn-in-enabled-rule":          {"unsupported-address-kind"},
	"46-dhcp-range-outside-subnet":     {"dhcp-range-subnet"},
	"47-dhcp-advertises-silent-dns":    {"dhcp-advertises-silent-service"},
	"48-dhcp-on-dhcp-client-interface": {"dhcp-needs-static"},
	"49-dhcp-unknown-interface":        {"dangling-ref"},
	"50-derived-name-taken":            {"derived-name-reserved"},
}

func TestSemanticCorpus(t *testing.T) {
	cases, err := os.ReadDir(filepath.Join(corpus, "invalid"))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range cases {
		want, ok := semanticCases[c.Name()]
		if !ok {
			continue // a structural case, covered by TestInvalidCorpus
		}
		seen++
		t.Run(c.Name(), func(t *testing.T) {
			docs, _ := loadDir(t, filepath.Join(corpus, "invalid", c.Name()))
			issues := runDocuments(t, docs)
			if got := rulesOf(issues); !slices.Equal(got, want) {
				t.Errorf("rules %v, want %v\n%v", got, want, issues)
			}
			for _, is := range issues {
				if is.Origin.File == "" || is.Origin.Line == 0 || is.Path == "" && is.Rule != "system-singleton" {
					t.Errorf("finding without a place: %+v", is)
				}
				if !strings.Contains(is.String(), is.Rule) {
					t.Errorf("the rule ID is not in the message: %s", is)
				}
			}
		})
	}
	if seen != len(semanticCases) {
		t.Errorf("%d semantic cases found in the corpus, the table lists %d", seen, len(semanticCases))
	}
}

// TestRulesMatchReadme keeps the list of rules in the code and the table in
// schema/README.md ("Semantic rules") equal.
func TestRulesMatchReadme(t *testing.T) {
	raw, err := os.ReadFile("../../schema/README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "## Semantic rules")
	end := strings.Index(text, "## Usage")
	if start < 0 || end < start {
		t.Fatal("the rules table is not where the test expects it")
	}
	idPattern := regexp.MustCompile("`([a-z0-9]+(?:-[a-z0-9]+)*)`")
	inReadme := map[string]bool{}
	for _, row := range strings.Split(text[start:end], "\n") {
		if !strings.HasPrefix(row, "|") {
			continue
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(row, "|"), "|")
		for _, m := range idPattern.FindAllStringSubmatch(first, -1) {
			inReadme[m[1]] = true
		}
	}
	inCode := map[string]bool{}
	for _, r := range validate.Rules {
		inCode[r] = true
	}
	for r := range inReadme {
		if !inCode[r] {
			t.Errorf("rule %q is in the README table but not in validate.Rules", r)
		}
	}
	for r := range inCode {
		if !inReadme[r] {
			t.Errorf("rule %q is in validate.Rules but not in the README table", r)
		}
	}
}

// --- rules without a case in the corpus, and the behaviours around them

func obj(kind, name, spec string) string {
	return fmt.Sprintf("apiVersion: config.songbird-fw.com/v1alpha1\nkind: %s\nmetadata: {name: %s}\nspec: %s\n", kind, name, spec)
}

// A small valid network: two Interfaces, a Zone-free policy, two hosts and a service.
func base() map[string]string {
	return map[string]string{
		"wan.yaml":   obj("Interface", "wan", `{type: physical, device: eth0, ipv4: {mode: static, addresses: ["203.0.113.2/24"]}}`),
		"lan.yaml":   obj("Interface", "lan", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["192.168.1.1/24"]}}`),
		"pub.yaml":   obj("Address", "pub", `{subnet: "203.0.113.10/32"}`),
		"host.yaml":  obj("Address", "host", `{subnet: "192.168.1.10/32"}`),
		"https.yaml": obj("Service", "https", `{protocols: [{protocol: tcp, port: 443}]}`),
		"alt.yaml":   obj("Service", "alt", `{protocols: [{protocol: tcp, port: 8443}]}`),
	}
}

func with(files map[string]string, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range files {
		out[k] = v
	}
	for k, v := range extra {
		if v == "" {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func dnatRule(extra string) string {
	return `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [pub], service: [https], action: accept, nat: {type: dnat, ` + extra + `}}]}`
}

func systemWithDHCP(pool string, listen string) string {
	return obj("System", "system", `{hostname: fw01, systemServices: {dns: {mode: forwarder, upstreams: ["1.1.1.1"], listenOn: [`+listen+`]}, dhcp: {lan: `+pool+`}}}`)
}

func TestSemanticRules(t *testing.T) {
	const okPool = `{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"]}`
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"the small network is valid", base(), nil},
		{"shipped objects are added when the files lack them",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: all, source: [any], destination: [any6], service: [any], action: accept}]}`)}),
			nil},
		{"vlan parent is a vlan",
			with(base(), map[string]string{
				"v1.yaml": obj("Interface", "v1", `{type: vlan, parent: lan, vlanId: 10}`),
				"v2.yaml": obj("Interface", "v2", `{type: vlan, parent: v1, vlanId: 20}`)}),
			[]string{"vlan-parent"}},
		{"vlan parent is a zone: wrong kind, and not a physical Interface",
			with(base(), map[string]string{
				"z.yaml": obj("Zone", "z", `{interfaces: [lan]}`),
				"v.yaml": obj("Interface", "v", `{type: vlan, parent: z, vlanId: 10}`)}),
			[]string{"vlan-parent", "wrong-kind"}},
		{"same vlan twice on one parent",
			with(base(), map[string]string{
				"a.yaml": obj("Interface", "va", `{type: vlan, parent: lan, vlanId: 10}`),
				"b.yaml": obj("Interface", "vb", `{type: vlan, parent: lan, vlanId: 10}`)}),
			[]string{"duplicate-vlan"}},
		{"same device twice",
			with(base(), map[string]string{"dup.yaml": obj("Interface", "other", `{type: physical, device: eth1}`)}),
			[]string{"duplicate-device"}},
		{"prefix delegation from an interface that is not dhcpv6-pd",
			with(base(), map[string]string{"lan.yaml": obj("Interface", "lan", `{type: physical, device: eth1, ipv6: {mode: slaac, routerAdvertisement: {enabled: true, delegatedPrefixFrom: wan}}}`)}),
			[]string{"pd-source"}},
		{"range across IP families",
			with(base(), map[string]string{"r.yaml": obj("Address", "r", `{range: {start: "10.0.0.1", end: "::1"}}`)}),
			[]string{"range-family"}},
		{"subnet that the schema pattern lets through but is not a prefix",
			with(base(), map[string]string{"s.yaml": obj("Address", "s", `{subnet: "1:2:3/64"}`)}),
			[]string{"cidr"}},
		{"ruleset from an interface to itself",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: lan, rules: []}`)}),
			[]string{"same-interface"}},
		{"ruleset from a zone to itself is allowed",
			with(base(), map[string]string{
				"z.yaml":  obj("Zone", "z", `{interfaces: [lan]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: z, to: z, rules: []}`)}),
			nil},
		{"rule name repeated",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [pub], service: [https], action: accept}, {name: x, source: [host], destination: [pub], service: [https], action: drop}]}`)}),
			[]string{"duplicate-rule"}},
		{"mac address as destination of an enabled rule",
			with(base(), map[string]string{
				"mac.yaml": obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:01"}`),
				"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [m], service: [https], action: accept}]}`)}),
			[]string{"mac-as-destination", "unsupported-address-kind"}},
		{"mac address as source of a disabled rule",
			with(base(), map[string]string{
				"mac.yaml": obj("Address", "m", `{mac: "aa:bb:cc:dd:ee:01"}`),
				"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, enabled: false, source: [m], destination: [pub], service: [https], action: accept}]}`)}),
			nil},
		{"fqdn address inside a group used by an enabled rule",
			with(base(), map[string]string{
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"g.yaml":  obj("AddressGroup", "g", `{members: [f]}`),
				"rs.yaml": obj("RuleSet", "rs", `{from: lan, to: wan, rules: [{name: x, source: [host], destination: [g], service: [https], action: accept}]}`)}),
			[]string{"unsupported-address-kind"}},
		{"translateIpTo is an fqdn address",
			with(base(), map[string]string{
				"f.yaml":  obj("Address", "f", `{fqdn: "example.org"}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule(`translateIpTo: f`))}),
			[]string{"nat-address-kind"}},
		{"dnat to a range is a single host enough",
			with(base(), map[string]string{
				"rg.yaml": obj("Address", "rg", `{range: {start: "192.168.1.10", end: "192.168.1.20"}}`),
				"rs.yaml": obj("RuleSet", "rs", dnatRule(`translateIpTo: rg`))}),
			nil},
		{"port translation with the any service",
			with(base(), map[string]string{"rs.yaml": obj("RuleSet", "rs", `{from: wan, to: lan, rules: [{name: r, source: [any], destination: [pub], service: [any], action: accept, nat: {type: dnat, translateIpTo: host, translateServiceTo: alt}}]}`)}),
			[]string{"dnat-any-service"}},
		{"dhcp range reversed",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.200", end: "192.168.1.100"}, dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-range-order"}},
		{"dhcp range starts at the firewall address",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.1", end: "192.168.1.50"}, dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-range-own-address"}},
		{"dhcp gateway outside the subnet",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, gateway: "10.0.0.1", dnsServers: ["1.1.1.1"]}`, "lan")}),
			[]string{"dhcp-gateway-subnet"}},
		{"dhcp reservations: outside the subnet, same MAC, same address",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], reservations: [{mac: "aa:bb:cc:dd:ee:01", address: "192.168.1.50"}, {mac: "AA:BB:CC:DD:EE:01", address: "192.168.1.50"}, {mac: "aa:bb:cc:dd:ee:02", address: "10.9.9.9"}]}`, "lan")}),
			[]string{"dhcp-reservation-dup", "dhcp-reservation-dup", "dhcp-reservation-subnet"}},
		{"dhcp advertises the firewall as dns but dns listens on the zone of the interface",
			with(base(), map[string]string{
				"z.yaml":   obj("Zone", "internal", `{interfaces: [lan]}`),
				"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}}`, "internal")}),
			nil},
		{"dhcp pool without dnsServers needs dns on the interface",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}}`, "wan")}),
			[]string{"dhcp-advertises-silent-service"}},
		{"dhcp pool is fine with an explicit upstream",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(okPool, "wan")}),
			nil},
		{"dhcp pool advertises the firewall as ntp server",
			with(base(), map[string]string{"sys.yaml": systemWithDHCP(`{range: {start: "192.168.1.100", end: "192.168.1.200"}, dnsServers: ["1.1.1.1"], ntpServers: ["192.168.1.1"]}`, "lan")}),
			[]string{"dhcp-advertises-silent-service"}},
		{"recursive dns with upstreams",
			with(base(), map[string]string{"sys.yaml": obj("System", "system", `{hostname: fw01, systemServices: {dns: {mode: recursive, upstreams: ["1.1.1.1"]}}}`)}),
			[]string{"recursive-upstreams"}},
		{"predefined flag on objects that do not ship",
			with(base(), map[string]string{
				"p.yaml":  obj("Address", "mine", `{subnet: "10.0.0.0/8", predefined: true}`),
				"ps.yaml": obj("Service", "mysvc", `{protocols: [{protocol: udp, port: 53}], predefined: true}`),
				"pc.yaml": obj("Color", "mycolor", `{hex: "#112233", predefined: true}`)}),
			[]string{"predefined-unknown", "predefined-unknown", "predefined-unknown"}},
		{"reference to a color that is an address",
			with(base(), map[string]string{"x.yaml": "apiVersion: config.songbird-fw.com/v1alpha1\nkind: Zone\nmetadata: {name: z, color: host}\nspec: {interfaces: [lan]}\n"}),
			[]string{"dangling-ref"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			docs, loadIssues, err := config.LoadDocuments(toMapFS(tt.files))
			if err != nil || len(loadIssues) != 0 {
				t.Fatalf("loading: %v %v", err, loadIssues)
			}
			issues := runDocuments(t, docs)
			if got := rulesOf(issues); !slices.Equal(got, tt.want) {
				t.Errorf("rules %v, want %v\n%v", got, tt.want, issues)
			}
		})
	}
}

// A value that is not an IP address is stopped by the schema formats first, so
// the rule is a second line of defence: it is exercised without the schema.
func TestIPAddressRuleWithoutSchema(t *testing.T) {
	files := with(base(), map[string]string{"r.yaml": obj("Address", "r", `{range: {start: "1:2", end: "::1"}}`)})
	docs, _, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	tree, _ := config.BuildTree(docs)
	got := rulesOf(validate.Semantic(tree))
	if want := []string{"ip-address"}; !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
	// With the schema in front, the same document is rejected there.
	if got := rulesOf(runDocuments(t, docs)); !slices.Equal(got, []string{"schema:anyOf"}) {
		t.Errorf("with the schema: rules %v, want [schema:anyOf]", got)
	}
}

func toMapFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for k, v := range files {
		out[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return out
}

// Findings in a document that passed the schema must not be hidden by one that
// did not, and the other way round.
func TestSchemaAndSemanticFindingsTogether(t *testing.T) {
	files := with(base(), map[string]string{
		"bad.yaml": obj("Address", "bad", `{subnet: "10.0.0.0/8", fqdn: "example.org"}`), // schema: two forms
		"rs.yaml":  obj("RuleSet", "rs", `{from: lan, to: nowhere, rules: []}`),          // semantic: dangling
	})
	docs, _, err := config.LoadDocuments(toMapFS(files))
	if err != nil {
		t.Fatal(err)
	}
	got := rulesOf(runDocuments(t, docs))
	want := []string{"dangling-ref", "schema:oneOf"}
	if !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
}

func TestSemanticIsPureAndRepeatable(t *testing.T) {
	docs, _ := loadDir(t, filepath.Join(corpus, "invalid", "08-dangling-ref"))
	first := runDocuments(t, docs)
	second := runDocuments(t, docs)
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("runs differ: %d and %d findings", len(first), len(second))
	}
	for i := range first {
		if first[i].String() != second[i].String() {
			t.Errorf("finding %d differs between runs:\n%s\n%s", i, first[i], second[i])
		}
	}
}
