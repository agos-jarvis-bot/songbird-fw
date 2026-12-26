package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runExplain(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Run(append([]string{"explain"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// Verifies-part: R-061
func TestExplainOutput(t *testing.T) {
	valid := filepath.Join(corpus, "valid")
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{
			"a rule decides", []string{valid, "--src", "192.168.0.50", "--dst", "1.1.1.1", "--service", "tcp/443", "--to", "wan"},
			`192.168.0.50 -> 1.1.1.1 tcp/443, arrives on lan1, leaves through wan

RuleSet internal-to-untrusted (internal -> untrusted)
   block-printers-internet  drop    source is not printers
=> lan-web-dns              accept  matches

ACCEPTED by lan-web-dns (rulesets/internal-to-untrusted.yaml:18)
The source address is replaced with the one of wan.
`,
		},
		{
			"no rule matches", []string{"--service=udp/123", "--src=192.168.0.50", "--dst=1.1.1.1", "--to=wan", valid},
			`192.168.0.50 -> 1.1.1.1 udp/123, arrives on lan1, leaves through wan

RuleSet internal-to-untrusted (internal -> untrusted)
   block-printers-internet  drop    source is not printers
   lan-web-dns              accept  service is not web, dns, ping
   block-google-fqdn        drop    disabled
   k8s-egress-fixed-ip      accept  source is not k8s-api

DROPPED (default-deny): no rule matches
`,
		},
		{
			"published server", []string{"--from", "wan", valid, "--src", "8.8.8.8", "--dst", "wan", "--service", "tcp/443"},
			`8.8.8.8 -> wan tcp/443, arrives on wan, leaves through dmz
publish-nginx translates it to 192.168.30.20 tcp/8443 (rulesets/untrusted-to-dmz.yaml:11)

RuleSet untrusted-to-dmz (untrusted -> dmz-zone)
=> publish-nginx  accept  matches

ACCEPTED by publish-nginx (rulesets/untrusted-to-dmz.yaml:11)
Note: 8.8.8.8 can be behind wan or wan2. The firewall drops this packet if its route to that address does not lead through wan.
`,
		},
		{
			"the firewall itself", []string{valid, "--src", "192.168.0.50", "--dst", "192.168.0.1", "--service", "ping"},
			`192.168.0.50 -> 192.168.0.1 icmp/8/0, arrives on lan1

ACCEPTED by the firewall itself: ping on lan1 (interfaces/lan1.yaml:12)
`,
		},
		{
			"source on the wrong side", []string{valid, "--from", "wan", "--src", "192.168.0.50", "--dst", "192.168.30.20", "--service", "icmp/3/4"},
			`192.168.0.50 -> 192.168.30.20 icmp/3/4, arrives on wan

DROPPED (spoofed-source): 192.168.0.50 does not belong behind wan
`,
		},
		{
			"snat to a fixed address", []string{valid, "--src", "192.168.0.25", "--dst", "1.1.1.1", "--service", "ip/47", "--to", "wan"},
			`192.168.0.25 -> 1.1.1.1 ip/47, arrives on lan1, leaves through wan

RuleSet internal-to-untrusted (internal -> untrusted)
   block-printers-internet  drop    source is not printers
   lan-web-dns              accept  service is not web, dns, ping
   block-google-fqdn        drop    disabled
=> k8s-egress-fixed-ip      accept  matches

ACCEPTED by k8s-egress-fixed-ip (rulesets/internal-to-untrusted.yaml:35)
The source address is replaced with wan-ip.
`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, errb := runExplain(c.args...)
			if code != ExitOK || errb != "" {
				t.Fatalf("exit %d, stderr %q", code, errb)
			}
			if out != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", out, c.want)
			}
		})
	}
}

// Verifies-part: R-046.3
func TestExplainListsRuleSetsInOrder(t *testing.T) {
	dir := t.TempDir()
	doc := func(kind, name, spec string) string {
		return "---\napiVersion: config.songbird-fw.com/v1alpha1\nkind: " + kind + "\nmetadata: {name: " + name + "}\nspec: " + spec + "\n"
	}
	config := doc("Interface", "lan1", "{type: physical, device: eth1}") +
		doc("Interface", "lan2", "{type: physical, device: eth2}") +
		doc("Interface", "wan1", "{type: physical, device: eth3}") +
		doc("Zone", "internal", "{interfaces: [lan1, lan2], intraZoneTraffic: allow}") +
		doc("RuleSet", "internal-wan1", "{from: internal, to: wan1, rules: [{name: all, source: [any], destination: [any], service: [any], action: accept}]}") +
		doc("RuleSet", "lan1-wan1", "{from: lan1, to: wan1, rules: [{name: off, enabled: false, source: [any], destination: [any], service: [any], action: drop}]}")
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, `lan1 -> lan2
  otherwise accepted: Zone internal allows traffic between its Interfaces
lan1 -> wan1
  1. lan1-wan1      lan1 -> wan1      all.yaml:29
  2. internal-wan1  internal -> wan1  all.yaml:24
  otherwise dropped
lan2 -> lan1
  otherwise accepted: Zone internal allows traffic between its Interfaces
lan2 -> wan1
  1. internal-wan1  internal -> wan1  all.yaml:24
  otherwise dropped
2 other pairs of Interfaces have no RuleSet: their traffic is dropped
`},
		{[]string{"--from", "lan1", "--to", "wan1"}, `lan1 -> wan1
  1. lan1-wan1  lan1 -> wan1  all.yaml:29
       off  drop  any -> any  any  disabled
  2. internal-wan1  internal -> wan1  all.yaml:24
       all  accept  any -> any  any
  otherwise dropped
`},
		{[]string{"--from", "wan1", "--to", "lan1"}, "wan1 -> lan1\n  otherwise dropped\n"},
	} {
		code, out, errb := runExplain(append([]string{dir}, c.args...)...)
		if code != ExitOK || errb != "" || out != c.want {
			t.Errorf("%v: exit %d, stderr %q, got:\n%s\nwant:\n%s", c.args, code, errb, out, c.want)
		}
	}
}

func TestExplainTranslatedInsideTheZone(t *testing.T) {
	dir := t.TempDir()
	doc := func(kind, name, spec string) string {
		return "---\napiVersion: config.songbird-fw.com/v1alpha1\nkind: " + kind + "\nmetadata: {name: " + name + "}\nspec: " + spec + "\n"
	}
	config := doc("Interface", "lan1", `{type: physical, device: eth1, ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`) +
		doc("Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`) +
		doc("Zone", "internal", "{interfaces: [lan1, lan2], intraZoneTraffic: allow}") +
		doc("Address", "host-a", "{subnet: 10.0.1.10/32}") +
		doc("Address", "server", "{subnet: 10.0.2.20/32}") +
		doc("Service", "web", "{protocols: [{protocol: tcp, port: 80}]}") +
		doc("RuleSet", "rs", "{from: lan1, to: lan2, rules: [{name: pub, source: [host-a], destination: [server], service: [web], action: accept, nat: {type: dnat}}]}")
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	const want = `10.0.1.11 -> lan1 tcp/80, arrives on lan1, leaves through lan2
pub translates it to 10.0.2.20 tcp/80 (all.yaml:35)

RuleSet rs (lan1 -> lan2)
   pub  accept  source is not host-a

DROPPED (dnat-shadowed): the rule that translates the packet does not match it. The Zone internal accepts everything else between its Interfaces, but not translated packets
`
	code, out, errb := runExplain(dir, "--src", "10.0.1.11", "--dst", "lan1", "--service", "tcp/80")
	if code != ExitOK || errb != "" || out != want {
		t.Errorf("exit %d, stderr %q, got:\n%s\nwant:\n%s", code, errb, out, want)
	}
}

func TestExplainUsage(t *testing.T) {
	valid := filepath.Join(corpus, "valid")
	packet := func(src, dst, service string) []string {
		return []string{valid, "--src", src, "--dst", dst, "--service", service}
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no directory", nil, "one configuration directory"},
		{"two directories", []string{valid, valid}, "one configuration directory"},
		{"not a directory", []string{filepath.Join(valid, "system.yaml")}, "not a readable directory"},
		{"unknown flag", []string{valid, "--port", "80"}, "port"},
		{"half a packet", []string{valid, "--src", "192.168.0.50"}, "--src, --dst and --service"},
		{"IPv6", packet("2001:db8::1", "1.1.1.1", "tcp/80"), "R-057"},
		{"IPv6 destination", packet("192.168.0.50", "2001:db8::1", "tcp/80"), "R-057"},
		{"half an address", packet("192.168.0.50", "1.1.1", "tcp/80"), "not an IPv4 address"},
		{"a subnet", packet("192.168.0.50", "10.0.0.0/8", "tcp/80"), "not an IPv4 address"},
		{"no port", packet("192.168.0.50", "1.1.1.1", "tcp"), "not a service"},
		{"port 0", packet("192.168.0.50", "1.1.1.1", "tcp/0"), "1 to 65535"},
		{"big port", packet("192.168.0.50", "1.1.1.1", "udp/70000"), "1 to 65535"},
		{"a port range", packet("192.168.0.50", "1.1.1.1", "tcp/80-90"), "1 to 65535"},
		{"icmp without a type", packet("192.168.0.50", "1.1.1.1", "icmp"), "not a service"},
		{"icmp code", packet("192.168.0.50", "1.1.1.1", "icmp/3/256"), "0 to 255"},
		{"tcp by number", packet("192.168.0.50", "1.1.1.1", "ip/6"), "tcp/<port>"},
		{"icmp by number", packet("192.168.0.50", "1.1.1.1", "ip/1"), "icmp/<type>"},
		{"protocol 256", packet("192.168.0.50", "1.1.1.1", "ip/256"), "0 to 255"},
		{"unknown service", packet("192.168.0.50", "1.1.1.1", "https"), "not a service"},
		{"two ways out", packet("192.168.0.50", "1.1.1.1", "tcp/80"), "wan or wan2; choose with --to"},
		{"two ways in", packet("8.8.8.8", "192.168.0.50", "tcp/80"), "wan or wan2; choose with --from"},
		{"unknown interface", append(packet("192.168.0.50", "1.1.1.1", "tcp/80"), "--to", "lan7"), "no interface lan7"},
		{"unknown interface in the list", []string{valid, "--from", "internal"}, "no interface internal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, errb := runExplain(c.args...)
			if code != ExitUsage || out != "" || !strings.Contains(errb, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and %q", code, out, errb, ExitUsage, c.want)
			}
		})
	}
	if code, out, errb := runExplain("--help"); code != ExitOK || !strings.HasPrefix(out, "usage: songbird explain") || errb != "" {
		t.Errorf("--help: exit %d, stderr %q", code, errb)
	}
}

func TestExplainInvalidConfiguration(t *testing.T) {
	code, out, errb := runExplain(filepath.Join(corpus, "invalid", "14-zone-overlap"))
	if code != ExitInvalid || !strings.Contains(out, "zone-overlap") || !strings.Contains(errb, "is not valid") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errb)
	}
}
