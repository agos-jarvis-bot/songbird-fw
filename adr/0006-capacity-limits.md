# ADR-0006: Capacity limits of the Data Plane

| | |
|---|---|
| Status | Proposed (values to be confirmed by benchmark, RA open issue #1) |
| Date | 2026-10-17 |
| Deciders | Songbird team |
| Related | R-047, R-048, R-026.1; DM-36; dataplane.md §7, §9, §10, §11; dataplane v2 open question 5 |

## Context

eBPF maps have a fixed size set at creation, and the bitmap classifier has a fixed width. Limits must therefore be decided in advance, checked by the Validator (an Apply must not fail because a map is full), and documented. R-048 (proposed) asks for 1 000 000 concurrent Flows and 4 096 Policies.

## Decision (proposed values)

| Limit | Proposed value | Driven by | Notes |
|---|---|---|---|
| Enabled Policies per RuleSet | 1 024 | Bitmap width: 16 × `u64` | Validator: DM-36 |
| RuleSets | 256 | `ruleset_id` (`u16`), map sizes | After Zone expansion, 16 Interfaces give at most 240 directed pairs |
| Total Policies | ≥ 4 096 | R-048 | Reached across RuleSets |
| Total effective Policies (after Zone expansion) | 65 536 | `rule_names` and `counters_rule` map size (`MAX_EFFECTIVE_POLICIES`) | Sum of effective list lengths across all RuleSets; Validator/Compiler rejects an Apply that exceeds it (DM-36) |
| Port equivalence classes | 1 024 | `svc_bitmap` (`256 × 1 024 = 262 144`) | Global classes across all Policies' destination ports, ICMP types and codes, and other protocols |
| Concurrent Flows | 1 048 576 | R-048 | Two CT entries each: 2 097 152. What happens beyond: [ADR-0023](0023-full-table-does-not-break-connections.md) |
| Flows not confirmed yet (`ct_pending`) | 65 536 | Flood protection, [ADR-0022](0022-flows-confirmed-by-their-originator.md) | Two entries each: 131 072 |
| DNAT entries (after port-range expansion) | 16 384 | Port ranges in `dnat` Policies | One entry is one (incoming Interface, protocol, original address, original port) after expanding `translateDestinationFrom` and the original service, as in `struct dnat_cand_key`; the Validator rejects a configuration that exceeds it; issue #20 may change this definition |
| Ring buffer | 8 MB | R-026.1 | Rate limiting still applies |

**Memory estimate for conntrack**: key 40 bytes + entry 112 bytes + per-element overhead, twice per Flow, is **432 MB for 1 048 576 Flows** (measured), reserved at start. If this is too much for the target hardware, the default becomes lower.

## Consequences

**Positive**

- Predictable memory and per-packet cost; the Validator gives a clear error before any Apply.

**Negative**

- Per-RuleSet limit of 1 024 Policies: a very large single RuleSet would require widening the bitmap (higher cost per new Flow).
- The conntrack size is a significant share of RAM on small appliances.

**To decide**

- Whether the Flow limit is part of the configuration of an appliance. The loader accepts it (`bpf.Options.MaxFlows`).
- Final values after the benchmark (RA open issue #1); this ADR is then updated and accepted.
