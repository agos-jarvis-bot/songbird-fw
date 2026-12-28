# Songbird

![Songbird: a firewall you review like code](docs/assets/brand/readme-hero.svg)

Songbird is an open-source network firewall for Linux. The policy is YAML in a Git repository, the data plane is eBPF on the NIC, and a change goes live the way code does: validated, reviewed, merged. It keeps the model that makes FortiGate easy to run (zones, named objects, first match wins) and puts it in files you can diff and revert.

**There is no release yet, and nothing here can protect a network today.** The [status table](#status) says what exists.

## A rule change is a diff

Let the office reach the web, DNS and ping, and nothing else:

```diff
   from: "internal"
   to: "untrusted"
   rules:
     - name: "block-printers-internet"
       source: ["printers"]
       destination: ["any"]
       service: ["any"]
       action: "drop"
 
+    - name: "lan-web-dns"
+      comment: "Only web, DNS and ping allowed out; masquerade to the WAN address"
+      source: ["grp-lan"]
+      destination: ["any"]
+      service: ["web", "dns", "ping"]
+      action: "accept"
+      nat:
+        type: "snat"              # translateSourceTo omitted => outgoing interface address
```

This is [`internal-to-untrusted.yaml`](schema/examples/valid/rulesets/internal-to-untrusted.yaml) from the example configuration. There is one RuleSet per pair of zones, and traffic that no rule accepts is dropped.

## Try the validator

It needs Go (the version is in [`go.mod`](go.mod)) and no privileges:

```bash
git clone https://github.com/songbird-fw/songbird-fw && cd songbird-fw
go run ./cmd/songbird validate schema/examples/valid
```

It also checks what a schema cannot, such as an interface that two zones claim:

```console
$ go run ./cmd/songbird validate schema/examples/invalid/14-zone-overlap
zone-z2.yaml:4: zone-overlap: Zone/z2: Interface 'lan' already belongs to Zone 'z1' (/spec/interfaces/0)
3 objects, 1 errors
```

Ask it what happens to a connection, and which rule decides:

```console
$ go run ./cmd/songbird explain schema/examples/valid --src 192.168.0.50 --dst 1.1.1.1 --service tcp/443 --to wan
192.168.0.50 -> 1.1.1.1 tcp/443, arrives on lan1, leaves through wan

RuleSet internal-to-untrusted (internal -> untrusted)
   block-printers-internet  drop    source is not printers
=> lan-web-dns              accept  matches

ACCEPTED by lan-web-dns (rulesets/internal-to-untrusted.yaml:18)
The source address is replaced with the one of wan.
```

The tests ask `explain` and the eBPF classifier about the same random packets, and they must agree.

Before you merge a change, ask what it opens and closes. `diff` compares what two configurations do, for every address and every service, not their text (`songbird diff <old dir> <new dir>`):

```text
CLOSES
  lan1 -> wan
    from any except k8s-api (192.168.0.25) to any: icmp/8
    before: accepted by lan-web-dns (rulesets/internal-to-untrusted.yaml:18); now: no rule matches
```

The other commands and the full rule list are in the [schema README](schema/README.md).

## Where the packet goes

![NIC, then XDP: parse, prefilter, conntrack, policy. Accepted packets continue to TC for DNAT, the kernel for routing, TC for SNAT and the outgoing NIC. Dropped packets stop in XDP and produce an event.](docs/assets/brand/readme-datapath.svg)

XDP decides, the kernel routes, TC rewrites addresses. Connection tracking is Songbird's own, in BPF maps, so when a policy changes it can also cut the connections that are already open. The [data-plane design](docs/architecture/dataplane.md) has the details.

## Status

| Part | State | Code |
|---|---|---|
| Configuration schema, validator, formatter, `explain`, `diff` | Working | [`schema/`](schema/), [`cmd/songbird/`](cmd/songbird/), [`internal/`](internal/) |
| eBPF filtering: parser, classifier, connection tracking, events | Working in tests, on every pull request; nothing loads it on a real machine yet | [`bpf/`](bpf/), [`test/`](test/) |
| Policy tool: `test`, `lint`, OPNsense import, GitHub Action, preview 0.0.1 | Next (M2b) | |
| Daemon that applies a configuration, with rollback | Then (M3) | |
| NAT | Then (M4) | |
| Benchmark, packaging, release 0.1 | Then (M5) | |
| DHCP, DNS, web UI, appliance image | After 0.1 | |

The [project plan](docs/project-plan.md) defines each milestone and its exit test. IPv6 comes after 1.0; until then Songbird drops it and counts it.

## Read the design

Songbird writes the design down before the code, so most of the project is readable today, on [docs.songbird-fw.org](https://docs.songbird-fw.org/) or here:

| Document | Answers |
|---|---|
| [Requirements Analysis](docs/requirements-analysis.md) | What must it do, and how is each requirement verified? |
| [Project Plan](docs/project-plan.md) | What ships in which release, and what is left out? |
| [Architecture](docs/architecture/README.md) | Which parts exist, and how do they talk to each other? |
| [Decision records](adr/README.md) | Why this way, and what was rejected? |
| [Detailed design: control plane](docs/detailed-design/control-plane.md), [data plane](docs/detailed-design/data-plane.md) | What exactly does the code implement? |
| [Test Plan](docs/test-plan.md) | Which test proves which requirement? |
| [Go primer](docs/guides/go-primer.md) | How do I read this code if I don't know Go? |
| [Story & Timeline](https://docs.songbird-fw.org/story/) | What happened so far, and which docs drove each change? |

## Contributing

The most useful things right now are a configuration the validator gets wrong, a report on how your NIC handles XDP, and an argument against a decision. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to send each one, and how to build and test.

Security problems go to [contact@songbird-fw.org](mailto:contact@songbird-fw.org), not to a public issue.

## Related repositories

- [`songbird-prototypes`](https://github.com/songbird-fw/songbird-prototypes): experiments, each answering one question. Not part of the product.
- [`songbird-site`](https://github.com/songbird-fw/songbird-site): the source of [songbird-fw.org](https://songbird-fw.org/).
- `songbird-requirements-analysis`, `songbird-architecture` and `songbird-yaml-schema` are archived. Their content and history moved here ([ADR-0011](adr/0011-monorepo.md)).

## License

[AGPL-3.0](LICENSE). The logo files and how to use them are in [`docs/assets/brand/`](https://github.com/songbird-fw/songbird-fw/tree/main/docs/assets/brand).
