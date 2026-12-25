package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runDiff(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Run(append([]string{"diff"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// object is one YAML document of four lines; spec is flow-style YAML.
func object(kind, name, spec string) string {
	return "apiVersion: config.songbird-fw.com/v1alpha1\nkind: " + kind + "\nmetadata: {name: " + name + "}\nspec: " + spec + "\n"
}

func writeConfig(t *testing.T, objects ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(strings.Join(objects, "---\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// office is the configuration before every change of TestDiffOutput.
func office(change func(name, spec string) string, extra ...string) []string {
	rule := func(name, source, destination, service, rest string) string {
		return `{name: ` + name + `, source: [` + source + `], destination: [` + destination + `], service: [` + service + `], action: ` + rest + `}`
	}
	var out []string
	for _, x := range [][3]string{
		{"Interface", "lan1", `{type: physical, device: eth1, allowAccess: [ping], ipv4: {mode: static, addresses: ["10.0.1.1/24"]}}`},
		{"Interface", "lan2", `{type: physical, device: eth2, ipv4: {mode: static, addresses: ["10.0.2.1/24"]}}`},
		{"Interface", "dmz", `{type: physical, device: eth3, ipv4: {mode: static, addresses: ["10.0.3.1/24"]}}`},
		{"Interface", "wan", `{type: physical, device: eth4, ipv4: {mode: dhcp}}`},
		{"Zone", "internal", `{interfaces: [lan1, lan2]}`},
		{"Address", "host-a", `{subnet: 10.0.1.10/32}`},
		{"Address", "host-b", `{subnet: 10.0.1.11/32}`},
		{"Address", "server", `{subnet: 10.0.3.20/32}`},
		{"Address", "server2", `{subnet: 10.0.3.21/32}`},
		{"Service", "web", `{protocols: [{protocol: tcp, port: 80}, {protocol: tcp, port: 443}]}`},
		{"Service", "ssh", `{protocols: [{protocol: tcp, port: 22}]}`},
		{"Service", "alt", `{protocols: [{protocol: tcp, port: 8080}]}`},
		{"Service", "http", `{protocols: [{protocol: tcp, port: 80}]}`},
		{"RuleSet", "out", `{from: internal, to: wan, rules: [` + rule("web", "any", "any", "web", "accept, nat: {type: snat}") + `]}`},
		{"RuleSet", "in", `{from: wan, to: dmz, rules: [` + rule("publish", "any", "server", "alt", "accept, nat: {type: dnat, translateServiceFrom: http}") + `]}`},
	} {
		spec := x[2]
		if change != nil {
			spec = change(x[1], spec)
		}
		if spec != "" {
			out = append(out, object(x[0], x[1], spec))
		}
	}
	return append(out, extra...)
}

func replace(t *testing.T, target, old, next string) func(string, string) string {
	return func(name, spec string) string {
		if name != target {
			return spec
		}
		if !strings.Contains(spec, old) {
			t.Fatalf("%s has no %q", target, old)
		}
		return strings.Replace(spec, old, next, 1)
	}
}

// Verifies: R-062
func TestDiffOutput(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(name, spec string) string
		extra  []string
		want   string
	}{
		{"nothing", nil, nil, "No difference: both configurations treat all new connections in the same way.\n"},
		{
			"a rule that never matches is no difference",
			replace(t, "out", "rules: [", "rules: [{name: spoofed, source: [server], destination: [any], service: [any], action: accept}, "), nil,
			"No difference: both configurations treat all new connections in the same way.\n",
		},
		{
			"one more service for a zone",
			replace(t, "out", "service: [web]", "service: [web, ssh]"), nil,
			`OPENS
  lan1, lan2 -> wan
    from any to any: tcp/22
    before: no rule matches; now: accepted by web (all.yaml:69), source becomes the address of wan

1 opened, 0 closed, 0 translated differently
`,
		},
		{
			"an exception",
			replace(t, "out", "rules: [", "rules: [{name: not-a, source: [host-a, host-b], destination: [any], service: [any], action: drop}, "), nil,
			`CLOSES
  lan1 -> wan
    from host-a (10.0.1.10), host-b (10.0.1.11) to any: tcp/80, tcp/443
    before: accepted by web (all.yaml:69); now: dropped by not-a (all.yaml:69)

0 opened, 1 closed, 0 translated differently
`,
		},
		{
			"everyone but one",
			replace(t, "out", "rules: [", "rules: [{name: first, source: [host-a], destination: [any], service: [web], action: accept, nat: {type: snat}}, {name: rest, source: [any], destination: [any], service: [any], action: drop}, "), nil,
			`CLOSES
  lan1 -> wan
    from any except host-a (10.0.1.10) to any: tcp/80, tcp/443
    before: accepted by web (all.yaml:69); now: dropped by rest (all.yaml:69)

  lan2 -> wan
    from any to any: tcp/80, tcp/443
    before: accepted by web (all.yaml:69); now: dropped by rest (all.yaml:69)

0 opened, 2 closed, 0 translated differently
`,
		},
		{
			"another server behind the same port",
			replace(t, "in", "destination: [server]", "destination: [server2]"), nil,
			`TRANSLATES DIFFERENTLY
  wan -> a published address
    from any to the address of wan: tcp/80
    before: accepted by publish (all.yaml:74), goes to 10.0.3.20 tcp/8080; now: accepted by publish (all.yaml:74), goes to 10.0.3.21 tcp/8080

0 opened, 0 closed, 1 translated differently
`,
		},
		{
			"no published server",
			replace(t, "in", "action: accept, nat", "enabled: false, action: accept, nat"), nil,
			`CLOSES
  wan -> a published address
    from any to the address of wan: tcp/80
    before: accepted by publish (all.yaml:74), goes to 10.0.3.20 tcp/8080; now: no rule matches

0 opened, 1 closed, 0 translated differently
`,
		},
		{
			"the firewall itself",
			replace(t, "lan1", "allowAccess: [ping]", "allowAccess: [ssh]"), nil,
			`OPENS
  lan1 -> the firewall itself
    from any to 10.0.1.1: tcp/22
    before: no rule matches; now: accepted, ssh (all.yaml:4)

CLOSES
  lan1 -> the firewall itself
    from any to 10.0.1.1: icmp/8
    before: accepted, ping (all.yaml:4); now: no rule matches

1 opened, 1 closed, 0 translated differently
`,
		},
		{
			"traffic inside a zone",
			replace(t, "internal", "interfaces: [lan1, lan2]", "interfaces: [lan1, lan2], intraZoneTraffic: allow"), nil,
			`OPENS
  lan1 -> lan2
  lan2 -> lan1
    from any to any: any
    before: no rule matches; now: accepted inside the Zone

1 opened, 0 closed, 0 translated differently
`,
		},
		{
			"everything but one service",
			nil, []string{object("RuleSet", "dmz-out", `{from: dmz, to: wan, rules: [
				{name: no-ssh, source: [any], destination: [any], service: [ssh], action: drop},
				{name: all, source: [any], destination: [any], service: [any], action: accept}]}`)},
			`OPENS
  dmz -> wan
    from any to any: any except tcp/22
    before: no rule matches; now: accepted by all (all.yaml:81)

1 opened, 0 closed, 0 translated differently
`,
		},
		{
			"an interface with another subnet",
			replace(t, "dmz", "10.0.3.1/24", "10.0.4.1/24"), nil,
			`INTERFACES
  dmz: 10.0.3.1/24 -> 10.0.4.1/24

OPENS
  lan1, lan2 -> wan
    from any to 10.0.3.0/24: tcp/80, tcp/443
    before: no rule matches; now: accepted by web (all.yaml:69), source becomes the address of wan

CLOSES
  lan1, lan2 -> wan
    from any to 10.0.4.0/24: tcp/80, tcp/443
    before: accepted by web (all.yaml:69); now: no rule matches

  wan -> a published address
    from any to the address of wan: tcp/80
    before: accepted by publish (all.yaml:74), goes to 10.0.3.20 tcp/8080; now: no rule matches

1 opened, 2 closed, 0 translated differently
`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, errb := runDiff(writeConfig(t, office(nil)...), writeConfig(t, office(c.change, c.extra...)...))
			if code != ExitOK || errb != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errb)
			}
			if out != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", out, c.want)
			}
		})
	}
}

func TestDiffUsage(t *testing.T) {
	valid := filepath.Join(corpus, "valid")
	for name, args := range map[string][]string{
		"no directory": nil, "one directory": {valid}, "three directories": {valid, valid, valid},
		"unknown flag": {valid, valid, "--brief"}, "missing directory": {valid, filepath.Join(valid, "nothing")},
	} {
		if code, out, errb := runDiff(args...); code != ExitUsage || out != "" || !strings.HasPrefix(errb, "songbird diff: ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errb)
		}
	}
	if code, out, _ := runDiff("--help"); code != ExitOK || !strings.HasPrefix(out, "usage: songbird diff") {
		t.Errorf("--help: exit %d, %q", code, out)
	}
	bad := filepath.Join(corpus, "invalid", "14-zone-overlap")
	for _, args := range [][]string{{bad, valid}, {valid, bad}} {
		if code, out, errb := runDiff(args...); code != ExitInvalid || !strings.Contains(out, "zone-overlap") || !strings.Contains(errb, "14-zone-overlap is not valid") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errb)
		}
	}
}
