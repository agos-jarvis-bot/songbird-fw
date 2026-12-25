# ADR-0022: A Flow enters the main table when its originator confirms it

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-23 |
| Deciders | Songbird team |
| Related | R-045, R-045.1, R-045.2, R-026; [ADR-0003](0003-own-conntrack.md) (refines its half-open map), [ADR-0006](0006-capacity-limits.md); dataplane.md §9 |

## Context

The main conntrack table (`ct_main`) has a fixed size. When it is full, a new entry evicts an old one (until [ADR-0023](0023-full-table-does-not-break-connections.md)), which can be a connection in use. An attacker who can create entries cheaply can therefore cut other people's connections.

ADR-0003 kept half-open TCP connections in a small separate table, but three kinds of traffic still filled the main one:

- **A SYN to an open port.** The Flow moved to `ct_main` at the SYN-ACK of the server, for 3600 s, before anything proved that the client exists. The source address of the SYN can be false.
- **A SYN followed by a blind ACK.** Moving the Flow at the first ACK is not enough: the attacker can send that too without seeing any answer.
- **UDP and ICMP.** Every first packet created its two entries directly in `ct_main`.

In tests with small tables, each of these floods filled `ct_main`, and some of them cut an established connection.

The same code dropped packets that belong to a half-open connection: "connection refused" (RST), challenge ACKs, and ICMP errors such as "host unreachable". The client waited for a timeout instead.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| **A. Pending table for every new Flow; it moves when the originator answers the other side** | One rule for all protocols; single queries and replies (DNS) never use the main table | One more lookup and one more insertion for a new Flow |
| B. Only fix TCP: move at a verified ACK | Smaller change | UDP and ICMP floods still evict connections |
| C. SYN proxy or SYN cookies in XDP | Spoofed SYNs use no memory at all | Much more code (sequence numbers rewritten for the life of the connection); nothing for UDP |
| D. A bigger main table | No new logic | Only delays the problem; memory |

## Decision

**Option A.** Every new Flow starts in `ct_pending`, a separate table with room for 65 536 Flows. It moves to `ct_main` at the third step: the originator speaks, the other side answers, the originator speaks again.

- **TCP**: the third step is an ACK whose number matches the sequence number of a SYN-ACK, the first or the latest one (a server that uses SYN cookies may answer a repeated SYN with a new number). A spoofed source never sees that number. Up to 65 535 bytes more are accepted, for servers that send data before the first ACK (TCP Fast Open), so a blind ACK succeeds at most once in 32 768 attempts.
- **UDP and ICMP echo**: the third step is any further packet of the originator after a reply. There is no number to verify.
- **Each direction has its Interface.** An answer counts only if it arrives on the Interface through which the Flow leaves; the same holds for every later packet. Otherwise an attacker could send the answer of the server too, choose its number and confirm his own Flow. (Added after a review: the first version of this ADR did not have this check.)
- A Policy accepted the Flow at its first packet, so its packets pass in both directions while it is pending. This includes RST and related ICMP errors.
- Both directions are stored, as in `ct_main`. With NAT (M4) the reply tuple cannot be computed from the original one.
- A Flow lives as long as either side sends, in both tables. Before, each direction expired alone, so the keepalives of a client did not keep the way back open.
- The sweeper covers both tables: every `FLOW_NEW` gets a `FLOW_END`, except when an entry is evicted from a full table, or when a new Flow with the same addresses and ports replaces an expired one in `ct_pending` before the sweep.

We do not add a SYN proxy now. It can be added in front of this table later.

## Consequences

**Positive**

- A flood of spoofed packets evicts other unconfirmed Flows, not established ones.
- `ct_main` holds only conversations that are really going on. A DNS query with its answer never enters it.

**Negative**

- `ct_pending` takes about 26 MB instead of about half of that for the old half-open table (`ct_main`: 200 MB).
- Creating a Flow costs one more lookup and one more insertion. Established Flows are not affected.

**What this does not solve**

- **UDP with a published service**: an attacker who sends a second packet after the reply still gets into `ct_main`. If this matters in practice, UDP can get its own main table, so that it cannot evict TCP.
- **Real hosts** (a botnet) can complete handshakes. This needs a limit per source address.
- **During a flood, new connections can fail**: a pending Flow survives only until 65 536 newer ones arrive, about 0.65 s at 100 000 packets per second. A handshake normally needs one round trip.
- **One-way UDP** (syslog, NetFlow) stays pending. If it is evicted, its next packet is accepted again by the Policy, with a second `FLOW_NEW`. M4 must check what this means for the SNAT port of such a Flow.
- **Route changes**: if the answers of a Flow start to arrive on another Interface (WAN failover, asymmetric routing), they no longer belong to it, and a Flow kept alive by its originator does not recover alone. The Network Driver (M3) must end the Flows of an Interface when its routes change.
- **False source addresses at the first packet**: a host can still start a Flow with the address of a host behind another Interface. The source check of R-060 (dataplane.md §6.3) stops this.
