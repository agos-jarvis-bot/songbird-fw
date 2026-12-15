# ADR-0021: DNAT is a section of the Policy, matched after translation

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-15 |
| Deciders | Songbird team |
| Related | Supersedes [ADR-0010](0010-dnat-in-policy.md); R-002, R-002.1, R-003, R-012.3, R-012.5, R-014.5, W-007; domain model (DM-12, DM-13, DM-35, DM-40, DM-41, DM-44); `dataplane.md` §5, §7.4, §9, §10; `schema/README.md` design decision 6 and open question 4 |

## Context

[ADR-0010](0010-dnat-in-policy.md) put DNAT in the `nat` section of the Policy and matched the Policy's `destination` and `service` **before** translation: the Policy named the public address and port, and `nat.translateIpTo` / `nat.translateServiceTo` named the internal server.

The team reviewed it and found that it is not what we want:

- In every other Policy, `destination` and `service` are what reaches the server. A `dnat` Policy was the only one where they meant something else, so the same field had two meanings depending on `nat.type`.
- The same Address was a destination in one RuleSet and a translation target in another; the bound-address rule (R-012.5) needed an exception for `dnat` (destination checked against `from`, not `to`).
- `snat` and `dnat` could not be combined, because `translateIpTo` would have had to mean both the new source and the new destination.

## Options considered

**A. Keep ADR-0010** (pre-translation match, nftables `prerouting` semantics). No change; keeps the asymmetry above.

**B. Match after translation; the `nat` section names what the client connects to.** *(chosen)* `destination` and `service` are always the final ones. `dnat` gets `translateDestinationFrom` / `translateServiceFrom`; `snat` keeps a single field, renamed `translateSourceTo` so that no field name reads as the pair of another one.

**C. A VirtualIP object** (FortiGate VIP). Already rejected in ADR-0010: one more kind, and the Policy would name the VIP, not the server.

## Decision

1. `nat` is `{type: snat | dnat | both, translateSourceTo, translateDestinationFrom, translateServiceFrom}`:
   - `translateSourceTo` (`snat`, `both`; optional): the Address used as new source. Omitted = primary address of the outgoing Interface (masquerade); set = an Address of type subnet or range, used as IP pool.
   - `translateDestinationFrom` (`dnat`, `both`; optional): the list of Addresses / AddressGroups the client connects to. Each of them is translated to the Policy's `destination`. Omitted = the addresses of the RuleSet's `from` Interface, or of the members of its Zone (dynamic addresses included, as for masquerade). `any` / `any6` match every destination and need an explicit original service. MAC Addresses are rejected; FQDN Addresses follow R-012.4 (rejected in enabled Policies until the Data Plane supports them).
   - `translateServiceFrom` (`dnat`, `both`; optional): the Service the client connects to, with one tcp/udp/sctp entry and a single port or a port range. Omitted = port unchanged.
   - There is no `translateServiceTo`: the translated port is the Policy's `service`, and the source port is not translated (except for the port allocation that SNAT does anyway).
2. A `dnat` or `both` Policy matches `destination` and `service` **after** translation. `destination` is exactly one single-host or range Address. With `translateServiceFrom`, `service` is exactly one Service with the same protocol and the same number of ports; ports are translated one to one (a range to a range of the same width, a port to a port).
3. A `dnat` Policy matches **only** the packets it translated itself. Traffic sent directly to the internal address (not translated) never matches a `dnat` Policy; it is matched by the other Policies of the RuleSet like any other packet. A translated packet is accepted only if the first matching Policy is the `dnat` Policy that produced the translation; otherwise it is dropped (`dnat-shadowed`, or the earlier `drop`).
4. The Data Plane looks up a **DNAT candidate table** built from the enabled `dnat`/`both` Policies (key: incoming Interface, protocol, original address, original port) before routing, translates, routes on the translated destination and then classifies the translated tuple (`dataplane.md` §7.4).
5. `both` is allowed. Hairpin NAT stays excluded (W-007): it would need a RuleSet from an Interface to itself, which R-014.5 forbids.
6. Two `dnat`/`both` Policies whose RuleSets share an incoming Interface do not overlap on (protocol, original destination, original service) (DM-41).

## Consequences

**Positive**

- `destination` and `service` mean the same thing in every Policy. The bound-address rule (R-012.5) loses its `dnat` exception: `destination` is checked against `to`, and `translateDestinationFrom` against `from`.
- Publishing a service on the firewall's own (possibly dynamic) WAN address needs no Address object: `translateDestinationFrom` is omitted.
- One Policy can publish a server on several public addresses (`translateDestinationFrom` is a list).
- SNAT and DNAT on the same Flow (`both`) are possible, e.g. for a server whose default gateway is not the firewall.
- Port ranges can be published (one to one), not only collapsed to a single port.

**Negative**

- `v1alpha1` changes incompatibly: `translateIpTo` and `translateServiceTo` are gone. No release has shipped, so no migration is provided.
- The classifier needs one more input: a per-RuleSet mask of the `dnat` Policies, removed from the match of packets that were not translated (decision 3). This is one bitmap AND, not a new dimension.
- `any` as original destination needs a second candidate lookup keyed without the address (`dataplane.md` §7.4).
- A Service with several protocol entries (e.g. `https` with tcp and udp 443) cannot be `translateServiceFrom`; a published port needs a single-protocol Service.
- `ct_entry` keeps one `nat_addr`/`nat_port` pair, which now holds the SNAT translation. The DNAT target of a Flow is read from `peer`, the key of the reply direction (`dataplane.md` §9).

**To update**

- RA: R-003, R-012.5 and the glossary entry *DNAT*.
- Domain model: Policy and NatConfig tables, DM-12, DM-13, DM-35, DM-40, DM-41, DM-44.
- `dataplane.md` §5, §7.4, §9, §10; data plane detailed design §2, §7, §8.
- Schema, Go types, validator rules and corpus (`schema/README.md`).
