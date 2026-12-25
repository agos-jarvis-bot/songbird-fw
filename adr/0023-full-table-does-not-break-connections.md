# ADR-0023: A full connection table does not break connections

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-25 |
| Deciders | Songbird team |
| Related | R-045, R-045.2, R-048, R-026; [ADR-0003](0003-own-conntrack.md), [ADR-0006](0006-capacity-limits.md), [ADR-0022](0022-flows-confirmed-by-their-originator.md) (its pending table is used here); dataplane.md §9 |

## Context

`ct_main` was an LRU map: when it is full, the kernel deletes the entries that were not used for the longest time and the new ones take their place. The kernel knows nothing about Flows, so this had four effects:

- **Idle connections break.** In a test with a small table, all of 100 idle TCP connections were cut when others filled it. Connections with traffic survived. An idle SSH session or a push channel is not a dead one.
- **Nobody is told.** The kernel deletes entries silently: no `FLOW_END`, no counter.
- **Half Flows.** The two directions of a Flow are two entries, and the kernel evicts them one by one.
- **Whoever may open connections can cut those of others**, by opening enough of them. ADR-0022 made this impossible with false source addresses, but not for real hosts.

The table also had room for only half of the Flows that R-048 asks for: 1 048 576 entries, two per Flow.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| **A. `ct_main` never evicts. A new Flow that finds no room stays in `ct_pending` and works from there** | Existing connections are safe; new ones still work; the full table can be counted | Expired Flows occupy their place until the sweep |
| B. Keep the LRU, restore a missing direction from the other one | Small change | Does not help idle connections, which lose both directions |
| C. `ct_main` never evicts, new Flows are dropped when it is full (as Linux `nf_conntrack` does) | Simple | Filling the table stops all new connections |
| D. One entry per Flow | No half Flows, half of the lookups to delete one | Does not help idle connections; both directions write to the same memory from different CPUs; NAT needs a second key anyway |
| E. A bigger LRU table | No new logic | Only delays the problem |

## Decision

**Option A.**

- `ct_main` is a normal hash map. An insertion into a full table fails and changes nothing.
- When the originator confirms a Flow (ADR-0022), both of its entries get the flag `CONFIRMED` and the state `ESTABLISHED`. If there is no room, the Flow stays in `ct_pending`. It follows the same rules there as in `ct_main`: same timeouts, same handling of RST, FIN and SYN.
- Each packet of the originator tries to move it again, until there is room. A closed Flow is not moved. If two CPUs try at once, only the one that creates the first entry goes on.
- When a new Flow starts, `ct_main` may still hold an older one with the same addresses and ports that has expired but is not swept yet. It ends at that moment, with its `FLOW_END`. Otherwise it would take the answers to the new Flow.
- `counters_misc[SB_MISC_CT_FULL]` counts the Flows that found no room, once each.
- **The sweeper makes room.** When more than 60 % of the table is still in use after a pass, it makes a second one with shorter timeouts: all are multiplied by a factor that falls in a straight line from 1 (60 % full) to 1/3 (full). An idle TCP connection then ends after 20 minutes instead of an hour. `pf` has the same rule (adaptive timeouts). Such a Flow gets its `FLOW_END`.
- `ct_main` has room for 1 048 576 Flows (2 097 152 entries). `bpf.Options.MaxFlows` changes this, for appliances with less memory.

## Consequences

**Positive**

- New connections cannot cut existing ones, however many there are.
- A full table is visible, and it slows down only the Flows that wait: about 260 ns instead of 130 ns per packet on the development VM.
- No half Flows in `ct_main`.

**Negative**

- `ct_main` takes 432 MB instead of 216 MB with the default size, reserved at start.
- **The sweeper is now necessary**: the daemon must run `Dataplane.Sweep` every few seconds. The LRU map also worked without it. If the daemon is down for long, expired Flows fill the table; new connections then depend on `ct_pending`.
- Real hosts that open a million connections and leave them idle keep the table full for 20 minutes. New connections work meanwhile, but only the newest 65 536 of them. Hosts that keep their connections busy keep it full for longer. A limit per source address is the real answer.
- Very idle connections still end early when the table is almost full, but by a rule that can be explained, and with an event.

**What this does not solve**

- `ct_pending` is still an LRU map. While `ct_main` is full, a flood of new Flows can evict those that wait.
- `snat_rev` (M4) is declared as an LRU map too. An evicted port mapping breaks its connection in the same way, so it must be created and deleted together with its Flow.

**Documents changed**: dataplane.md §9; detailed-design/data-plane.md §2, §4, §6; ADR-0006.
