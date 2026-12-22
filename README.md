# Songbird

![Songbird: a firewall you review like code](docs/assets/brand/readme-hero.svg)

Songbird is an open-source network firewall for Linux. The policy is YAML in a Git repository, the data plane is eBPF on the NIC, and a change goes live the way code does: validated, reviewed, merged. It keeps the model that makes FortiGate easy to run (zones, named objects, first match wins) and puts it in files you can diff and revert.

**There is no release yet, and nothing here can protect a network today.** The [status table](#status) says what exists.

## A rule change is a diff

Let the office out to the web, and nothing else:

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

It checks what a schema cannot. In this case the DHCP server tells clients to use the firewall for DNS, on an interface where DNS is not listening:

```console
$ go run ./cmd/songbird validate schema/examples/invalid/47-dhcp-advertises-silent-dns
system.yaml:8: dhcp-advertises-silent-service: System/system: the pool advertises the firewall as DNS server but 'lan' (or its Zone) is not in systemServices.dns.listenOn (R-017.6) (/spec/systemServices/dhcp/lan/dnsServers)
2 objects, 1 errors
```

The other commands and the full rule list are in the [schema README](schema/README.md).

## Where the packet goes

![NIC, then XDP: parse, prefilter, conntrack, policy. Accepted packets continue to TC for DNAT, the kernel for routing, TC for SNAT and the outgoing NIC. Dropped packets stop in XDP and produce an event.](docs/assets/brand/readme-datapath.svg)

XDP decides, the kernel routes, TC rewrites addresses. Connection tracking is Songbird's own, in BPF maps, so when a policy changes it can also cut the connections that are already open. The [data-plane design](docs/architecture/dataplane.md) has the details.

## Status

| Part | State | Code |
|---|---|---|
| Configuration schema, validator, formatter | Working | [`schema/`](schema/), [`cmd/songbird/`](cmd/songbird/), [`internal/`](internal/) |
| eBPF filtering: parser, classifier, connection tracking, events | Working in tests, on every pull request; nothing loads it on a real machine yet | [`bpf/`](bpf/), [`test/`](test/) |
| Daemon that applies a configuration, with rollback | Next (M3) | |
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

## Contributing

The most useful things right now are a configuration the validator gets wrong, a report on how your NIC handles XDP, and an argument against a decision. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to send each one, and how to build and test.

Security problems go to [contact@songbird-fw.com](mailto:contact@songbird-fw.com), not to a public issue.

## Related repositories

- [`songbird-prototypes`](https://github.com/songbird-fw/songbird-prototypes): experiments, each answering one question. Not part of the product.
- [`songbird-site`](https://github.com/songbird-fw/songbird-site): the source of [songbird-fw.org](https://songbird-fw.org/).
- `songbird-requirements-analysis`, `songbird-architecture` and `songbird-yaml-schema` are archived. Their content and history moved here ([ADR-0011](adr/0011-monorepo.md)).

## License

[AGPL-3.0](LICENSE). The logo files and how to use them are in [`docs/assets/brand/`](https://github.com/songbird-fw/songbird-fw/tree/main/docs/assets/brand).
