# Data Plane — Songbird (eBPF)

| | |
|---|---|
| Version | 3.20-draft |
| Status | Draft for team review |
| Supersedes | `dataplane.md` v2 (Italian, exploratory, RGFM-style identifiers) |
| Inputs | [Requirements Analysis](../requirements-analysis.md), [domain-model.md](domain-model.md), [components.md](components.md), [reconciliation.md](reconciliation.md) |
| Decisions | [ADR-0002](../../adr/0002-forwarding-model.md) … [ADR-0007](../../adr/0007-reference-platform.md), [ADR-0021](../../adr/0021-dnat-matched-after-translation.md), [ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md) |

This document describes the internal design of the **Data Plane**: the eBPF programs and maps that parse, filter, track, translate and forward packets. The Control Plane side (compiling the configuration into maps, applying it, collecting events) is described in `components.md`; the objects being enforced are defined in `domain-model.md`; how and when maps are applied is in `reconciliation.md`.

## Requirements covered

| Area | Requirements |
|---|---|
| Forwarding | R-001, R-001.1, R-001.2 |
| NAT | R-002, R-003 |
| Policies | R-014, R-014.1–R-014.4, R-033, R-046, R-046.1, R-046.2 (Zones and evaluation order) |
| Local-in | R-056 (Management Services), R-058 (System Services) |
| Stateful filtering | R-045, R-045.1, R-045.2 |
| Apply and lifecycle | R-020.6, R-033.1, R-036, R-036.1, R-054 |
| Events | R-026, R-026.1 |
| Security | R-039 (enforcement), R-053 |
| Performance | R-047, R-048, R-049 (proposed, deferred until the benchmark) |
| Constraint | C-001 |
| **Deferred** (IPv6) | R-001.3, R-001.4, R-005, R-006, R-006.1, R-006.2 |

## Changes since v2

- **3.20**: Policies for SCTP, for ICMP codes and for every other IP protocol are enforced; before, a rule for them never matched (§7.2).
- **3.19**: the sweep also ends lone entries, and shortens the timeouts when the table fills up (§9).
- **3.18**: a full connection table does not break connections; it has room for 1 048 576 Flows, before for half of them ([ADR-0023](../../adr/0023-full-table-does-not-break-connections.md), §9).
- **3.17**: TC egress lets a forwarded packet leave only if XDP accepted its Flow for the Interfaces it really uses (§6.4); reason `egress-check`. A Flow whose route changes is classified again (§9).
- **3.16**: a RST or FIN with a guessed number does not end a Flow (§9).
- **3.15**: attaching XDP switches off the offloads that hide VLAN tags and fails if the network card does not allow it (§5).
- **3.14**: the active generation is one number, `gen_seq`; its lowest bit selects the slot (§8).
- **3.13**: ports used again after a close start a new Flow (§9).
- **3.12**: source check for new Flows (R-060, §6.3); reason `spoofed-source`, which also replaces `blocklist` for the addresses of the firewall (§6.2).
- **3.11**: XDP never passes a packet it cannot decide about: unknown Interface or VLAN, no route, broadcast and multicast are dropped (§5, §6); DHCP is exempt from Policies only when it is addressed to the firewall.
- **3.10**: a packet belongs to a Flow only if it arrives on the Interface of its direction (§9, `ct_entry.in_if`).
- **3.9**: every new Flow starts in `ct_pending` and moves to `ct_main` when its originator confirms it ([ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md), §9); a Flow lives as long as either side sends.
- **3.8**: RELATED (§9): an ICMP error must be addressed to the sender of the embedded packet, and does not refresh the Flow.
- **3.7**: post-audit alignment with `bpf/c/*.h` and DD-DP 0.1.6-draft: synced `gen_header` (40 B, §8), `lpm_policy` key (§7.2), `flow_event` (§11), `ssh_port` (§6.1), `snat-exhausted` and SNAT pool status (§10); removed phantom `LOCAL_OUT` flag (§6.2) and `nat.mode = interface` (§10); noted `local-in` does not yet create CT / `FLOW_NEW` (§6.1), anti-spoof reuses `blocklist` (§6.2, §11), and ICMP RELATED looks up the embedded (non-inverted) tuple (§9).
- **3.6**: post-M2 audit alignment with `bpf/c/types.h` and `bpf/c/maps.h`: `local_in_cfg` widened with `https_port`/`ssh_port`/`pad[2]` (12 B, §6.1), note that `local_in_map` is currently non-generational in M2 (§8), `ct_entry` field order aligned with DD §3 (§9), and drop-reason names aligned with DD §10 (§11).
- **3.5**: strict owner rule for `local-in` (#19) and `ssh` in `allowAccess` (#41); empirical verification of XDP → TCX metadata handoff (#21) and `local-out` / anti-spoof invariants (#22).
- **3.4**: DNAT is matched after translation ([ADR-0021](../../adr/0021-dnat-matched-after-translation.md), superseding ADR-0010): the classifier runs on the translated tuple, and the `dnat` Policies of a RuleSet are masked out for packets they did not translate (§7.4). Candidate keys come from `translateDestinationFrom` / `translateServiceFrom`, with wildcard keys for `any` and for an unchanged port; port ranges are translated one to one (§10). `both` combines DNAT and SNAT on one Flow; `ct_entry.nat_addr` holds the SNAT side and the DNAT target is read from `peer` (§9).
- **3.3**: member Interfaces of a Zone may be used next to the Zone (domain model v0.7, DM-42): the Compiler flattens the applicable RuleSets into one **effective Policy list** per Interface pair, so the lookup stays a single exact match (§7.1). Interface `role` removed; local-in also covers NTP and follows `listenOn` of the System Services (§6.1). `fqdn` and `mac` are required for release 1.0 (§7.3). The predefined Address is `any`, not `all`.
- **3.2**: DNAT is a section of the Policy, matched before translation (ADR-0010, domain model v0.6): VIP matching replaced by DNAT-candidate matching (§7.4); the VIP dimension of the classifier is removed.
- **3.1**: Zone selection replaced by RuleSet selection (domain model v0.5).
- Identifiers aligned with RA v2 (`R-NNN`, `C-NNN`); document translated to English.
- **RuleSets** (domain model v0.5): the classifier first selects the RuleSet that governs the Interface pair, then classifies only among its Policies. Five match dimensions become four, and bitmaps are per RuleSet. Zones (sets of Interfaces) are expanded by the Compiler and do not exist in the Data Plane.
- **IPv6 is deferred**: an explicit interim policy drops IPv6 instead of passing it (§5).
- New **local-in** path for traffic addressed to the firewall itself (`allowAccess`, active services) and **local-out** path for traffic the firewall originates (§6).
- **DNAT matching**: a translated packet is accepted only if the first matching Policy is the `dnat` Policy that produced the translation (§7.4).
- Each map generation carries the **commit id** it was compiled from, so the Control Plane knows what is applied after a restart (§8).
- Events carry `policy_gen`, so the matched Policy can be named even after reordering (§11).
- The six open questions of v2 are now ADR-0002 … ADR-0007.

## 1. Scope

**The Data Plane does**: parse packets; enforce Policies, Default Deny and administrative access; track Flows; apply DNAT and SNAT; emit Flow Events and counters.

**It does not**: read YAML, know object names, run DHCP or DNS, route (the kernel does, see §3), persist anything.

**Contract with the Control Plane** (owned by the Dataplane Driver, see `components.md`):

| Direction | Mechanism |
|---|---|
| Configuration down | Generational maps (§8), filled from the Compiler's `Plan` |
| Topology down | Interface maps: logical Interface ids, local addresses, egress addresses for masquerade (§4, §6) |
| Events up | Ring buffer (§11) |
| Counters up | Per-CPU arrays read by the Observer (§11) |
| Applied state up | Generation header (§8) |

## 2. Limits of the PoC (`PoC-basic-xdp-firewall`)

| Problem | Effect | Addressed in |
|---|---|---|
| Linear scan of 256 rules with `#pragma unroll` | O(N) per packet, hard limit of 256 rules, very large program for the verifier | §7 |
| No connection tracking | Replies need explicit rules; the filter is not stateful | §9 |
| IPv4 only, header assumed 20 bytes | IPv6 always passes; IPv4 options (IHL>5) give wrong ports | §4, §5 |
| No 802.1Q parsing | Tagged traffic passes unfiltered | §4 |
| IPv4 fragments not handled | Non-initial fragments have random "ports" | §4, ADR-0005 |
| `bpf_perf_event_output` per packet | Event channel saturates the CPU under flood | §11 |
| Everything that is not IPv4 gets `XDP_PASS` | Unfiltered bypass | §5 |
| Rule update element by element | A packet can see half old and half new policy (violates R-020.6) | §8 |
| `main_test.go` uses non-existent `RuleKey`/`RuleValue` | The test does not compile | §13 |

## 3. Forwarding model

Decided in [ADR-0002](../../adr/0002-forwarding-model.md): **XDP decides, the kernel forwards, TC rewrites.**

The key technical constraint: a packet redirected with `XDP_REDIRECT` **does not traverse the TC egress hook** of the egress device (it goes to the driver via `ndo_xdp_xmit`). "XDP on ingress + TC for NAT" therefore works only if forwarding is done by the kernel stack.

- **XDP** (ingress, physical NIC): parsing, prefilter, connection tracking, Policy decision → `XDP_DROP` or `XDP_PASS`.
- **Kernel**: routing (static routes installed by the Network Driver via netlink), ARP, MTU and ICMP errors, local sockets.
- **TC** (ingress and egress, any netdevice including VLAN and `ppp0`): DNAT, reverse SNAT, SNAT, local-out tracking, and the last check before a packet leaves (§6.4).

A fast path with `XDP_REDIRECT` for established Flows without NAT between physical NICs is deferred until the benchmark shows it is needed (R-047).

The kernel's own netfilter rule engines are not used (C-001). The Network Driver sets the required sysctls (`ip_forward`, `rp_filter`, …).

## 4. Pipeline

```mermaid
flowchart LR
    NIC[Physical NIC] --> P

    subgraph XDP["XDP ingress (physical NIC)"]
        P["Parse L2/L3/L4<br/>VLAN, PPPoE, IPv4, fragments"] --> V6{IPv6?}
        V6 -- yes --> D6["XDP_DROP<br/>ipv6-unsupported"]
        V6 -- no --> CTL{"ARP or DHCP<br/>to firewall?"}
        CTL -- yes --> PASS
        CTL -- no --> PF["Prefilter<br/>threat-intel blocklist"]
        PF --> RN["Reverse NAT lookup<br/>real tuple, no rewrite"]
        RN --> CT{CT lookup}
        CT -- "established / related" --> PASS["XDP_PASS + metadata"]
        CT -- new --> DN{"DNAT candidate lookup<br/>ingress if, proto, addr, port"}
        DN -- "hit: translated destination" --> FIB
        DN -- miss --> LOC{"Destination is a<br/>firewall address?"}
        LOC -- yes --> LI["Local-in check<br/>allowAccess, active services"]
        LI -- allow --> NEWL[Create CT] --> PASS
        LI -- deny --> DROP
        LOC -- no --> FIB["bpf_fib_lookup<br/>translated destination"]
        FIB --> Z{"RuleSet lookup<br/>in if, out if"}
        Z -- none --> DROP["XDP_DROP + event"]
        Z -- found --> POL["Classifier on the translated tuple<br/>per-RuleSet bitmaps, dnat mask"]
        POL -- accept --> NEW[Create CT] --> PASS
        POL -- "drop / default deny" --> DROP
    end

    PASS --> TCI["TC ingress<br/>DNAT, reverse SNAT"]
    TCI --> K["Kernel stack<br/>routing, ARP, local sockets"]
    K --> TCE["TC egress<br/>egress check,<br/>SNAT masquerade,<br/>local-out CT entry"]
    TCE --> OUT["Egress Interface<br/>also VLAN / ppp0"]
```

XDP passes its decision (Flow id, NAT flags, DNAT id) to TC through **XDP metadata** (`bpf_xdp_adjust_meta` → `skb->data_meta`), so TC does not repeat the lookups.

The DNAT candidate lookup comes **before** the local-address check because the original destination of a `dnat` Policy is usually an address of the firewall (DM-40; it is the default when `translateDestinationFrom` is omitted): a packet to `WAN-IP:443` published by a `dnat` Policy is translated, not delivered locally.

## 5. Parsing

- **VLAN**: XDP is attached to the **physical Interface**; VLAN sub-interfaces support only generic XDP. Up to two tags are read (802.1Q / 802.1ad). With the offloads `rx-vlan-hw-parse` (802.1Q, `rxvlan` in ethtool) or `rx-vlan-stag-hw-parse` (802.1ad) active, the NIC takes the tag out of the frame and VLAN traffic would get the Policies of the parent. The Dataplane Driver switches both off before it attaches XDP, reads them back, and does not attach if one is still on. **Limits**: a later change by another program is not noticed, and `veth` keeps the tag beside the packet even with the offload off, when the sender has `txvlan` on; for forwarded traffic the egress check (§6.4) covers both.
- **Logical Interfaces**: map `{physical ifindex, vlan id} → logical Interface id`, maintained by the Network Driver. All later lookups use the logical id. A frame that matches no entry is dropped with reason `unmanaged-interface`, ARP included. A frame with two tags matches none, because the parent of a VLAN is always a Physical Interface.
- **PPPoE** (WAN on FTTH): session frames (ethertype `0x8864`) are parsed to the inner IPv4 header, and `{physical ifindex, session id} → logical id` (`ppp0`). Whether XDP metadata reaches TC on `ppp0` is **not verified**; the fallback is to classify PPPoE traffic in TC ingress on `ppp0` (see §15, ADR-0007).
- **IPv4**: header length from `ihl * 4`. The TCP, UDP, SCTP or ICMP header must fit into the total length of the IP packet, not only into the frame: Ethernet pads short frames, and ports are never read from the padding. Non-initial fragments follow [ADR-0005](../../adr/0005-ipv4-fragments.md): dropped and counted when forwarded; passed to the kernel for reassembly, rate-limited, when addressed to the firewall itself.
- **IPv6 (interim)**: the Ethertype is recognised and the packet is **dropped and counted** with reason `ipv6-unsupported`. It is never passed, because passing would forward it unfiltered. When IPv6 is designed, this rule is replaced by the full parser (extension headers, NDP exceptions required by R-005).
- **Always allowed before any Policy**: ARP; DHCP **addressed to the firewall** (255.255.255.255 or the address of the ingress Interface): requests (UDP 67) on Interfaces where the DHCP server is active, replies (UDP 68) for the DHCP client. The same ports to any other address are ordinary traffic. Consequence: the DHCP client of the firewall must set the broadcast flag, because a unicast offer is addressed to an address that is not configured yet.
- **Address representation**: one 128-bit format; IPv4 mapped as `::ffff:a.b.c.d`. Kept although IPv6 is deferred, so that adding IPv6 does not change the layout of keys.

## 6. Traffic classes

| Class | Definition | Decided by |
|---|---|---|
| **Forwarded** | Enters an Interface, leaves another | RuleSet + Policies (§7), Default Deny |
| **Local-in** | Addressed to an address of the firewall, not matched by a DNAT candidate | Strict owner rule (`local_addrs[daddr] == in_logical_if`), `allowAccess` and the System Services listening on that Interface |
| **Local-out** | Originated by the firewall (DNS upstream queries, Git push, ACME, alerting) | Always allowed; tracked so that replies are accepted |
| **Control** | ARP, DHCP to the firewall | Always allowed (§5) |
| **Not routable** | None of the above and no usable route: no route, broadcast, multicast, reserved addresses, an address of the firewall that is not in `local_addrs` | Dropped with reason `not-routable`. The sender gets no ICMP "unreachable" |

### 6.1 Local-in

The Compiler produces, per logical Interface:

```c
struct local_in_cfg {        // 12 bytes, matches bpf/c/types.h
    __u16 https_port;        // default 443 when 0
    __u16 ssh_port;          // default 22 when 0
    __u8  allow_ping;        // allowAccess contains ping
    __u8  allow_https;       // allowAccess contains https
    __u8  allow_ssh;         // allowAccess contains ssh (TCP 22, issue #41)
    __u8  dhcp_active;       // DHCP server enabled on this Interface
    __u8  dns_active;        // Interface in systemServices.dns.listenOn (Zones expanded)
    __u8  ntp_active;        // Interface in systemServices.ntp.listenOn (Zones expanded)
    __u8  pad[2];            // explicit
};
```

**Strict owner rule (issue #19):** a new local-in Flow is accepted **only if the ingress logical Interface owns the targeted address** (`local_addrs[daddr] == in_logical_if`) and, for that Interface:

1. ICMP echo request and `allow_ping`;
2. TCP to the management HTTPS port (`System.admin.httpsPort`, default 443) and `allow_https`;
3. TCP to the configured SSH port (`local_in_cfg.ssh_port`, default 22 when 0) and `allow_ssh` (issue #41, 0.1 appliance management access);
4. UDP 67 and `dhcp_active`, UDP/TCP 53 and `dns_active`, or UDP 123 and `ntp_active` (domain-model constraint DM-34);

otherwise it is dropped with reason `local-in-denied` and a rate-limited event. Replies to local-out Flows are matched earlier by the CT lookup. *(Note: in M2, admitted `local-in` packets return `XDP_PASS` directly without creating a CT entry or emitting `FLOW_NEW`; tracking `local-in` Flows in CT for ADR-0004 re-check is pending M3.)*

Example: with `https` and `ssh` allowed on LAN and not on WAN, a LAN client reaches the UI/SSH on the LAN address, while a packet arriving on WAN addressed to the LAN address is dropped (`local_addrs[daddr] != in_logical_if`).

`local_addrs` is a hash `{address} → owner Interface`, maintained by the Network Driver.

### 6.2 Local-out

XDP sees only ingress, so locally originated Flows must be tracked on egress. The TC egress program (not yet wired in M2; tracked in M4/M5), on a packet with no CT entry and a local source address (`saddr` in `local_addrs`), will create a CT entry pair with no Policy evaluation (the `LOCAL_OUT` flag is not yet allocated in `ct_entry.flags`, DD §3). The reply arriving on the WAN then matches the CT in XDP. Without this, the DNS forwarder, GitOps Sync, ACME and Alerting would see their replies dropped by Default Deny.

**Anti-spoof invariant (verified in #22):** XDP ingress **must** drop any incoming packet whose source address is in `local_addrs` *before* forwarding, regardless of kernel `rp_filter`. Without that ingress guard, a forwarded packet spoofing one of the firewall's own addresses would reach TC egress and be mistaken for `local-out`. The drop has reason `spoofed-source`. Genuine asymmetric `local-out` (firewall sourcing from one local Interface's IP out another Interface) still matches `local_addrs` in TC egress.

SNAT is not applied to local-out Flows: their source is already an Interface address.

### 6.3 Source check

A new Flow, forwarded or local-in, is accepted only if its source is behind the Interface it arrived on (R-060): a second `bpf_fib_lookup`, towards the source, must return the same logical Interface. Otherwise the packet is dropped with reason `spoofed-source`. The kernel's `rp_filter` stays off, because it would drop without an Event.

- **Only the first packet** needs the lookup. Later packets belong to the Flow only on the same Interface (§9), so established Flows pay nothing. Local-in has no Flow yet, so there every packet is checked, fragments included.
- **Exempt**: DHCP to the firewall (the client has no address yet), and ICMP errors about an active Flow, which any router on the path may send, often from a private address.
- **Limit**: hosts behind the same Interface can still use each other's addresses.
- **VLANs**: the check relies on the right logical Interface, so the VLAN tag must be visible to XDP (§5).

### 6.4 Egress check

XDP decides, but the kernel forwards (§3). If XDP does not see a packet, or judges it by the wrong Interface, the kernel would still route it. `sb_tc_egress` therefore compares the decision with what really happened. A forwarded packet (`ingress_ifindex` ≠ 0) leaves a managed network card only if

- its Flow is in `ct_main` or `ct_pending`,
- the active Policies permit the Flow: XDP has normally asked them already; if `policy_gen` is old here, they are asked now (§9), and
- the Interfaces where the kernel received it and where it leaves are `in_if` and `out_if` of its CT entry. Both tables can have a Flow with the same addresses and ports, on different Interfaces; the one that fits counts.

Everything else is dropped with reason `egress-check`. In normal operation this hardly ever happens (only when another CPU deletes the Flow between the two programs), so repeated Events mean that something is wrong with the configuration of the host.

- **What it stops**: traffic from a network card that is not in the configuration, a card where XDP is missing, a hidden VLAN tag (§5), a route of the kernel that differs from the one XDP saw, forwarded IPv6 (R-057).
- **ICMP errors** about a Flow leave through the Interface where the embedded packet arrived.
- **Fragments**: XDP drops forwarded non-initial fragments, so those seen here were made by the kernel for a smaller MTU. They pass between managed Interfaces; the first one is checked.
- **Not checked**: packets sent by the firewall itself, and packets **to** the firewall, which do not leave. A hidden VLAN tag or an unmanaged card can still reach its services.
- **Attached together with XDP**, to the physical card; it covers the VLANs of that card. `ppp0` needs its own attachment when PPPoE is implemented; until then forwarded PPPoE traffic is dropped here.
- **Containers or VMs on the same host**, behind a bridge that is not in the configuration, cannot use the managed cards.
- **Cost**: one CT lookup per forwarded packet, about 110 ns on the development VM. To be measured in M5.

## 7. Policy classifier

### 7.1 RuleSet selection

```
ruleset_id = rulesets[{in_logical_if, out_logical_if}]   // id of an effective list
```

The output Interface comes from `bpf_fib_lookup` on the **translated** destination when a DNAT candidate matched, on the original destination otherwise. No entry → Default Deny (reason `no-ruleset`). `in = out` never has an entry (DM-42, W-007).

Zones and overlapping RuleSets do not exist in the Data Plane. For each ordered pair of distinct Interfaces (*i*, *o*), the Compiler builds one **effective Policy list** by concatenating, in the order of DM-42, the enabled Policies of the RuleSets *i → o*, *i → Zone(o)*, *Zone(i) → o*, *Zone(i) → Zone(o)* that exist. The first match across the concatenation is the first match of DM-42, so the Data Plane keeps a single exact-match lookup and a single classification. Pairs with an empty list get no entry. For two members of the same Zone with `intraZoneTraffic: allow` (DM-39), the Compiler appends a built-in accept-all Policy at the end of the list, which produces events with reason `intra-zone`.

In this section and in §7.2, "RuleSet" in the Data Plane means an effective list. The Compiler keeps, per generation, a table `(ruleset_id, rule_idx) → (RuleSet name, Policy name)` so that Events name the Policy the user wrote (§11).

Cost: a Zone RuleSet is repeated in the effective list of every pair of its members (a RuleSet from a 2-Interface Zone to a 3-Interface Zone appears in 6 lists). The per-RuleSet limit (`MAX_RULES_PER_RULESET`, DM-36) applies to the **effective** list, and the Validator reports which pair exceeds it. Identical effective lists share one `ruleset_id`, which keeps the usual case (no overlap) as compact as before.

### 7.2 Bit-vector classification within the RuleSet

Same approach as Polycube / pcn-iptables, now per RuleSet:

1. The Compiler orders the RuleSet's enabled Policies (disabled ones are omitted): **Policy index within the RuleSet = bit position**.
2. For each dimension, one lookup returns a **bitmap** of the Policies compatible with that field.
3. `match = src & dst & svc & allowed`, computed on the **translated** tuple (after DNAT, before SNAT) (with `MAX_RULES_PER_RULESET = 1024`, 16 `u64` words; value in [ADR-0006](../../adr/0006-capacity-limits.md)). `allowed` removes the `dnat` Policies that did not translate the packet (§7.4).
4. The **first set bit** is the first matching Policy (R-014.4). BPF has no `ctz`: implemented with 6 shift steps or a de Bruijn table.
5. No bit set → **Default Deny** (R-033).

| Dimension | BPF structure | Precomputation (Go) |
|---|---|---|
| Source / destination | `LPM_TRIE`, key `{prefixlen, ruleset_id, dir, pad, addr[16]}` (`dir`: `0=src`, `1=dst`, DD §2) → bitmap. The `ruleset_id` and `dir` are part of the prefix, so one trie serves both directions and all RuleSets | LPM returns only the longest prefix, so each prefix's bitmap also contains the Policies of the prefixes that include it. The predefined Address `any` is the IPv4 entry `::ffff:0:0/96`. Ranges are decomposed into CIDRs; groups are the union of their members; InterfaceAddresses is resolved to the Interface's subnets |
| Service | `ARRAY[65536]` per protocol (TCP, UDP, SCTP, ICMP), `ARRAY[256]` by protocol number for the rest → `u16 port_class`, then `ARRAY[ruleset][class]` → bitmap | Equivalence classes computed over **all** Policies, so the 64 K arrays are shared by every RuleSet; ICMP uses the same technique on type and code; every other protocol that a Policy names is a class of its own; `any` sets the bit for every class |

Cost per **new** Flow: about 5 lookups and an AND on 16 words, independent of the number of Policies up to the per-RuleSet limit. Established Flows skip the classifier (§9).

### 7.3 Address types not supported in the Data Plane

| Type | Why | Status |
|---|---|---|
| `fqdn` | Needs DNS resolution and map updates whenever the answer changes | Required for release 1.0 (R-012.2). Direction: the DNS Service resolves the names, the Compiler treats the resolved set as a runtime fact and updates the LPM entries of the active generation; **not designed** (§15) |
| `mac` | Needs an L2 dimension; meaningful only on a directly connected segment | Required for release 1.0 (R-012.3), source only (DM-44). Direction: a source-MAC dimension (hash `{ruleset_id, mac}` → bitmap, with a wildcard bitmap); **not designed** (§15) |

Until designed, the Validator rejects them in enabled Policies (R-012.4, DM-43).

### 7.4 DNAT matching (after translation)

Decided in [ADR-0021](../../adr/0021-dnat-matched-after-translation.md): DNAT is the `nat` section of a Policy (type `dnat` or `both`). The Policy's `destination` and `service` are the **translated** ones (the internal server and port); `translateDestinationFrom` and `translateServiceFrom` are what the client connects to.

Routing needs the translated destination (to find the output Interface and therefore the RuleSet), and the translation depends on the Policy. The Compiler breaks this cycle with a **DNAT candidate table** built from every enabled `dnat`/`both` Policy, one entry per incoming Interface of the effective list, protocol, original address and original port:

```
dnat_candidates[{in_logical_if, proto, orig_daddr, orig_dport}] → {dnat_id, ruleset_id, rule_idx, new_daddr, new_dport}
```

- **Original addresses**: the addresses of `translateDestinationFrom`, expanded to one entry per address (subnets, ranges and groups included); omitted = the addresses of the `from` Interface, or of the members of the `from` Zone. Dynamic addresses (DHCP, PPPoE) are rewritten by the Control Plane when they change, as for masquerade. `any`/`any6` give a **wildcard address** key (all zeroes).
- **Original ports**: the ports of `translateServiceFrom`, translated one to one to the ports of the Policy's `service` (`new_dport = to.start + (port − from.start)`); omitted = the ports of `service`, unchanged. A `service` of `any` with no `translateServiceFrom` gives a **wildcard port** key (0). The validator forbids wildcard address and wildcard port together (`dnat-any-original`).
- The expansion counts against the DNAT entry limit of ADR-0006.

DM-41 guarantees that at most one key matches a packet. For a new Flow:

1. **Candidate lookup**, at most three exact lookups: `{addr, port}`, `{addr, 0}`, `{0, port}`. No hit → normal path (local-in, or forwarding on the original destination); the packet was not translated.
2. **Hit** → `bpf_fib_lookup` on the translated destination → output Interface → RuleSet. If it is not the candidate's RuleSet → drop, reason `dnat-route-mismatch`.
3. **Classify on the translated tuple** in that RuleSet, with `allowed = ~dnat_mask[ruleset_id]`, plus the bit `rule_idx` of the candidate when there was a hit. `dnat_mask` has one bit per `dnat`/`both` Policy of the effective list. So a `dnat` Policy matches only the packets it translated: traffic sent directly to the internal address skips it and is matched by the other Policies.
4. **Verdict**:
   - first match is the candidate Policy (`rule_idx`) → accept; the CT entry is flagged `DNAT` with `dnat_id` (and `SNAT` for `both`); TC ingress rewrites the destination;
   - first match is a `drop` Policy → drop (an earlier drop wins, as written);
   - first match is another `accept` Policy → drop, reason `dnat-shadowed`. The translation belongs to the `dnat` Policy, so it is not applied under another Policy's log and NAT settings. The Validator warns about shadowed `dnat` Policies (DM-41);
   - no match → Default Deny.

The Service dimension is evaluated on the **translated** port, as written in the YAML. The classifier needs no VIP dimension: the `dnat_mask` is one more bitmap AND.

## 8. Atomic update and applied state

Configuration maps are `ARRAY_OF_MAPS` / `HASH_OF_MAPS` with **two generations**; a global number `gen_seq` names the one in use, and its lowest bit is the slot. The Dataplane Driver builds the inactive generation, verifies it, then increments `gen_seq` with a single write. The program reads `gen_seq` once per packet, so it always sees a coherent configuration. Rollback increments it again, which selects the previous slot (R-020.6).

**Generational** (configuration): RuleSet selection, classifier maps, DNAT candidates, egress addresses, blocklist.
**Not generational** (state): CT, SNAT reverse table, counters, ring buffer. *(Note: in M2 `local_in_map` is still a plain `ARRAY`; moving it into the GEN scope for atomic `allowAccess` swap is to be evaluated in M3.)*

Each generation carries a header (40 bytes, matches `bpf/c/types.h` and DD §2):

```c
struct gen_header {
    __u32 gen_seq;        // monotonically increasing
    __u32 plan_version;   // layout version of the compiled plan
    __u8  hash[32];       // hash of the compiled configuration section (commit / config digest)
};
```

After a Control Plane restart the Dataplane Driver reads the active header and reports the applied commit to the Reconciler, which compares it with `HEAD` and applies only if they differ (R-033.1).

## 9. Connection tracking

Decided in [ADR-0003](../../adr/0003-own-conntrack.md): **own conntrack in BPF maps**, no `nf_conntrack`.

```c
struct ct_key {               // 40 bytes
    __u8  saddr[16], daddr[16];
    __be16 sport, dport;      // ICMP: echo id, type and code
    __u8  proto, pad[3];
};

struct ct_entry {             // 112 bytes, matches bpf/c/types.h and DD §3
    __u64 last_seen_ns;
    __u64 packets, bytes;     // per direction
    __u32 policy_gen;         // generation that accepted the Flow
    __u16 rule_idx;           // Policy index within the RuleSet
    __u16 ruleset_id;
    __u8  nat_addr[16];       // SNAT source address applied in TC; the DNAT target is peer.saddr/peer.sport
    __be16 nat_port;          // SNAT source port
    __u8  state;              // SYN_SENT, SYN_RECV, ESTABLISHED, FIN_WAIT, CLOSE
    __u8  flags;              // SB_CT_F_REPLY, SEEN_REPLY, DNAT, SNAT, CONFIRMED
    __u16 dnat_id;            // entry of the DNAT candidate table, 0 = none
    __u16 in_if;              // logical Interface the packets of this direction arrive on
    struct ct_key peer;       // key of the other direction
    __u32 tcp_ack, fin_ack;   // numbers that a RST and the ACK of a FIN must carry
    __u16 out_if;             // logical Interface the packets of this direction leave through
};
```

- `HASH` with **two entries per Flow** (ORIG and REPLY): a reply is found with a direct lookup, without normalising the tuple. `peer` allows re-classification and deletion of both entries from either direction.
- **NAT state**: the REPLY key is the translated tuple, so `peer` of the ORIG entry already holds the DNAT target (`saddr`, `sport`) and the SNAT source (`daddr`, `dport`). `nat_addr`/`nat_port` keep the SNAT side for TC egress; a `both` Flow needs no extra field.
- **Stateful** (R-045): a reply is accepted by CT state without re-evaluating Policies, if it arrives on the Interface through which the Flow leaves (`in_if` of its entry). A packet with the right addresses from another Interface does not belong to the Flow and takes the normal Policy path.
- **RELATED** (R-045.1): for ICMP errors (dest-unreachable, frag-needed, time-exceeded) the embedded header is read and its non-inverted tuple is looked up in `ct_main`, then in `ct_pending` (both directions are stored). The error must be addressed to the sender of the embedded packet; otherwise it is not RELATED and takes the normal Policy path, so that knowing one Flow does not open a way to other hosts. It is counted on the Flow but does not refresh its timeout. Without RELATED, Path MTU Discovery breaks.
- **Timeouts** (R-045.2, configurable): TCP handshake 30 s, established 3600 s, closing 10 s; UDP and protocols without states of their own 60 s (180 s bidirectional); ICMP 30 s.
- **Expiry**: lazy check at lookup (`now - last_seen > timeout` → new Flow), where `last_seen` is the newest of the two directions, plus a periodic sweep in the Dataplane Driver (`Dataplane.Sweep`, DD §6), which also emits `FLOW_END` with counters.
- **Closing** (TCP): a RST counts only with the exact number its receiver expects, a FIN only when its receiver has acknowledged it (DD §6). Other RST and FIN packets pass, but do not change the timeout.
- **Ports used again**: a SYN of the originator on a closed Flow ends it at once and starts a new Flow, with its own Policy decision and Events. The same happens to an expired Flow that is not swept yet. A SYN of the other side is dropped.
- **Flood protection** ([ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md)): a new Flow lives in a **separate, smaller map**, `ct_pending`, and moves to `ct_main` when its originator answers the other side (for TCP, with the right acknowledgement number). A flood of spoofed packets evicts only Flows that wait in `ct_pending`. A SYN proxy in XDP can be added later.
- **Full table** ([ADR-0023](../../adr/0023-full-table-does-not-break-connections.md)): `ct_main` never evicts a Flow. A confirmed Flow that finds no room stays in `ct_pending`, works like any other, and moves when there is room. Above 60 % the sweep shortens the timeouts step by step, to a third when the table is full.
- **Policy change** ([ADR-0004](../../adr/0004-active-flows-on-policy-change.md), R-054): at the next packet of a Flow whose `policy_gen` differs from the active generation, the ORIG tuple is re-classified. If it is still accepted, `policy_gen` and `rule_idx` are updated; otherwise the packet is dropped, both entries are deleted and `FLOW_END` is emitted with reason `policy-change`. Local-in Flows are re-checked against the new local-in configuration the same way.
- **Route change**: a decision of the Policies is valid for one pair of Interfaces. When the route of a packet no longer leads to `out_if` of its entry, the ORIG tuple is re-classified with the new pair, as after a Policy change. If it is accepted, the Flow continues, and packets of the other direction must arrive on the new Interface; otherwise it ends with reason `policy-change`.

## 10. NAT (TC)

General rule: **XDP reads, TC writes.** XDP consults the NAT maps to know the real tuple and decide; every packet rewrite happens in TC, where `bpf_l3_csum_replace` / `bpf_l4_csum_replace` also handle checksum offload correctly.

| Function | Hook | Mechanism |
|---|---|---|
| **DNAT** via the `nat` section of a Policy (R-003) | Candidate lookup and verdict in XDP (§7.4), rewrite in TC ingress | `dnat_candidates` as in §7.4. Original ports are expanded into one entry per port, up to the limit in ADR-0006, and translated one to one to the ports of the Policy's `service`, or keep their port when `translateServiceFrom` is omitted |
| **SNAT / masquerade** (R-002), also for `both` | TC egress of the output Interface | Applied when the matched Policy has `nat.type` set to `snat` or `both` (flag stored in CT). Source = primary address of the output Interface (`egress_addr` map) when `translateSourceTo` is omitted. First packet: random port in a range (e.g. 32768–60999) inserted with `BPF_NOEXIST` into `snat_rev`, at most N attempts (same scheme as Cilium). Port space exhausted → drop + counter + event `snat-exhausted` |
| **Reverse SNAT** | Lookup in XDP, rewrite in TC ingress | `snat_rev {post-SNAT tuple} → original tuple` |
| **SNAT to an IP pool** (`snat`/`both` with `translateSourceTo`) | — | Required by R-002.1/R-002.2 (0.1 scope in the Project Plan); scheduled for M4 (DD §8) |
| **NAT64** | — | Deferred with IPv6 |

## 11. Events and counters

- `BPF_MAP_TYPE_RINGBUF` (size in ADR-0006) instead of the perf buffer.
- Events are **per Flow, not per packet** (R-026):

```c
struct flow_event {          // 80 bytes, matches bpf/c/types.h and DD §3
    __u64 ts_ns;
    __u32 policy_gen;        // with ruleset_id and rule_idx, identifies the Policy
    __u16 ruleset_id;
    __u16 rule_idx;
    __u16 in_if;             // logical Interface id
    __u16 reason;            // see below (FLOW_DROP / FLOW_END)
    __u8  kind;              // 1 FLOW_NEW, 2 FLOW_DROP, 3 FLOW_END
    __u8  proto;
    __u8  pad0[2];           // explicit
    __u8  saddr[16], daddr[16];
    __be16 sport, dport;
    __u8  pad1[4];           // explicit
    __u64 packets, bytes;    // FLOW_END only
};
```

- **Matched Policy identifier**: the Event Collector translates `(policy_gen, ruleset_id, rule_idx)` into `(RuleSet name, Policy name)` using the name table of that generation. The Control Plane keeps the tables of the current and the previous generations long enough for in-flight events.
- **Drop reasons** (wire enum in `detailed-design/data-plane.md` §10 / `bpf/c/types.h`): `none`, `malformed`, `ipv6-unsupported`, `blocklist`, `no-ruleset`, `default-deny`, `policy-drop`, `local-in-denied`, `dnat-route-mismatch`, `dnat-shadowed`, `snat-exhausted`, `fragment-dropped`, `ct-invalid`, `policy-change`, `unmanaged-interface`, `not-routable`, `spoofed-source`, `egress-check`.
- **Rate limiting** (R-026.1): token bucket per CPU for drop events; drops are always counted; if `bpf_ringbuf_reserve` fails, `events_lost` is incremented.
- **Counters**: `PERCPU_ARRAY` per Policy (packets, bytes, hits) and per drop reason. They feed `/health`, `/metrics` and the charts (R-032, R-051).
- **Pseudonymisation** (R-037) is applied in Go by the Event Collector before writing to disk, not in BPF.

## 12. Lifecycle and robustness

- **Pinned maps and links** in `/sys/fs/bpf/songbird/`. If the Control Plane crashes, the Data Plane keeps enforcing the last configuration; at restart the Dataplane Driver reattaches to the pinned objects and reads the generation header (§8). bpffs is in memory, so after a reboot everything is rebuilt from `HEAD` (after schema migration, ADR-0008).
- **Hot reload** (R-036, R-036.1): `link.Update()` on the XDP/TCX `bpf_link` replaces the program atomically, without detach or packet loss. Maps with unchanged layout are reused. If `ct_key` / `ct_entry` change, a migration is needed: the layout is versioned through `plan_version`.
- **Attachment**: the Dataplane Driver attaches XDP to every physical Interface present at startup and to new ones on netlink events, so no physical Interface bypasses the filter.
- **Toolchain**: current `cilium/ebpf` with `bpf2go`, which generates the Go structs from C and removes hand-written structs and endianness conversions. TC attach with **TCX** (`link.AttachTCX`, kernel ≥ 6.6). The kernel version of the target OS must be verified (ADR-0007).
- **Embedding**: the eBPF objects are embedded in the single Go binary (`go:embed`), consistent with C-004 and with an image that ships only that binary.

## 13. Testing

- **Unit** (`T-U`): `BPF_PROG_TEST_RUN` (`prog.Run()`) with packets built in Go (gopacket): verdict, rewrites, events. No NIC needed, only `CAP_BPF`/root.
- **Equivalence** (`T-U`, R-014.4): fuzzing that compares the eBPF classifier with a reference classifier in Go on random configurations and packets.
- **Integration** (`T-I`): network namespaces with veth (client – songbird – server): stateful TCP/UDP, PMTUD, DNAT, SNAT, local-in, local-out, policy change.
- **Performance** (`T-P`): `pktgen` / TRex on the reference platform (ADR-0007) for R-047, R-048, R-049.

## 14. Incremental plan

| Phase | Content | Verification |
|---|---|---|
| 0 | Project structure: `bpf2go`, current `cilium/ebpf`, `PROG_TEST_RUN` harness; fix the PoC test | Tests compile and run in CI |
| 1 | Parser: VLAN, IPv4 with IHL, fragments (ADR-0005), interim IPv6 drop, ARP/DHCP exceptions | Malformed and boundary packet suite |
| 2 | RuleSet lookup, per-RuleSet bitmap classifier, Go compiler "Plan → maps", generation swap with header | Equivalence fuzzing against the Go reference classifier |
| 3 | Conntrack (TCP/UDP/ICMP, RELATED, timeouts, sweep, ring-buffer events), local-in, local-out, policy change | netns: stateful TCP/UDP, PMTUD, UI reachable only where allowed, DNS forwarder works |
| 4 | DNAT candidates and matching (§7.4), SNAT masquerade in TC | netns: port forwarding and masquerade towards a simulated Internet |
| 5 | PPPoE path; benchmark; fast path XDP only if needed | Benchmark against R-047 |
| later | `fqdn` and `mac` Addresses (before 1.0); SNAT to an IP pool (in 0.1 according to the Project Plan: to be scheduled in phase 4); IPv6, NDP, NAT64 | — |

## 15. Open questions

1. *Resolved (#19)*: **strict owner rule** adopted — a local-in Flow is accepted only when the ingress logical Interface owns the targeted address (`local_addrs[daddr] == in_logical_if`, §6.1).
2. **Management port**: configurable in the schema (`System.admin.httpsPort`, default 443). A `dnat` Policy on the same address and port while `https` is allowed on that Interface is rejected by DM-35.
3. *Resolved by [ADR-0021](../../adr/0021-dnat-matched-after-translation.md)* (it was ADR-0010, original port): Service on translated traffic is matched on the translated port.
4. **`fqdn` and `mac` Addresses**: in release 1.0 (decided 2026-10-19); design of §7.3 still to be done.
5. **DNAT port and address ranges**: is expansion with a cap acceptable, or is a range structure needed? Ranges are now translated one to one, and `translateDestinationFrom` may hold subnets, which expand the same way.
6. *Resolved (#21)*: verified in netns (`bpf/invariants_bpf_test.go`, `TestSpike21XDPMetadataHandoff`) that `bpf_xdp_adjust_meta` (32 B) survives XDP → TCX ingress on plain `veth` (native & generic XDP) and across 802.1Q VLAN (both parent and child `veth.100`). To guarantee correctness on `ppp0` (decapsulated skb) and any physical NIC driver that clears or lacks `xdp_adjust_meta`, TC ingress uses an **automatic fallback**: it checks `data_meta` presence and magic, and falls back to a `ct_main` lookup whenever `data_meta` is absent. Hardware driver fast-path vs fallback will be benchmarked on the Proxmox reference NICs in M5 (ADR-0007).
7. *Resolved (#22)*: verified in a 3-netns topology (`bpf/invariants_bpf_test.go`, `TestSpike22LocalOutAndAntiSpoof`) with `rp_filter=0` that (no CT entry + `saddr` in `local_addrs`) cleanly identifies genuine and asymmetric `local-out` in TCX egress, while an XDP ingress anti-spoof drop (`saddr` in `local_addrs` → `XDP_DROP`) prevents forwarded spoofed-local packets from ever reaching TCX egress (§6.2).
8. **Performance of the forwarding model**: the stack forwards about 1–2 Mpps per core, close to the R-047 target of 1 Mpps per core with 1 000 Policies. To be measured (issue #24) before the forwarding model of [ADR-0002](../../adr/0002-forwarding-model.md) is confirmed.
9. **DNAT to a range**: when the Policy's `destination` is a range, how the target address of a Flow is chosen (e.g. a hash of the source, as for an SNAT pool, R-002.2) is not designed yet (issue #181).

## 16. Impact on other documents

| Document | Change |
|---|---|
| Domain model | DM-42 (evaluation order, flattened in §7.1), DM-34 (System Services open their ports on their `listenOn` Interfaces), DM-35 (DNAT must not collide with the management port), DM-40 and DM-41 (DNAT rules), DM-36 (per-RuleSet Policy limit) |
| RA | Interim IPv6 behaviour (drop, counted) while R-001.3/R-001.4 are deferred; requirement for administrative access per Interface; Default Deny also for traffic with no RuleSet |
| components.md | Dataplane Driver owns the CT sweep (emits `FLOW_END`) and reports the applied commit from the generation header |
