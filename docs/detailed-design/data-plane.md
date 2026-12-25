# Songbird – Data Plane, Detailed Design

| | |
|---|---|
| **Document** | DD-DP – Data Plane detailed design |
| **Version** | 0.1.17-draft (milestone M0 deliverable, aligned with M2 code) |
| **Status** | Draft for team review |
| **Codes against** | [dataplane.md](../architecture/dataplane.md) (design and rationale — **not** repeated here) |
| **Decisions** | [ADR-0002](../../adr/0002-forwarding-model.md), [ADR-0003](../../adr/0003-own-conntrack.md), [ADR-0004](../../adr/0004-active-flows-on-policy-change.md), [ADR-0005](../../adr/0005-ipv4-fragments.md), [ADR-0006](../../adr/0006-capacity-limits.md), [ADR-0021](../../adr/0021-dnat-matched-after-translation.md), [ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md) |
| **Requirements** | R-001.1, R-001.2, R-002, R-003, R-010…R-014.5, R-026, R-026.1, R-033, R-045, R-045.1, R-045.2, R-046.1…R-046.3, R-053, R-054, R-056, R-057, R-058; C-001 |
| **Tested by** | Test Plan suites S2 (PARSE), S3 (CLASS), S4 (CT), S5 (FWD), S6 (NAT), S8 (PERF smoke) |
| **Built in** | M2 (this document), M4 (§8 NAT) |

Rule of thumb: `dataplane.md` answers *why*, this document answers *what exactly, in which bytes*. If the two disagree, this document wins for M2 and `dataplane.md` must be updated in the same PR.

---

## 1. Program inventory

Five logical BPF programs (three in M2, two attach families). Tail calls split the XDP path so each program stays small for the verifier (risk R1).

| Program | Attach | Type | Entry / called |
|---|---|---|---|
| `sb_xdp_parse` | XDP, native (drv) mode where the driver supports it, automatic fallback to generic (skb) with a logged warning (ADR-0013); every **physical** Interface (never on VLAN sub-devices) | `SEC("xdp")` | Entry point |
| `sb_xdp_classify` | tail-call slot 1 | xdp | called by `sb_xdp_parse` |
| `sb_xdp_ct` | tail-call slot 2 | xdp | called by `sb_xdp_parse` (fallback: inline if slots are free) |
| `sb_tc_in` | TC ingress on every logical Interface (**TCX**, kernel ≥ 6.6, ADR-0013; no clsact path) | `SEC("tc")` | Entry point |
| `sb_tc_egress` | TC egress, always together with XDP on the same **physical** Interface (`Dataplane.Attach`); packets of its VLANs pass here too. In 0.1 it is the egress check (`bpf/c/egress.h`, dataplane.md §6.4) | `SEC("tc")` | Entry point |

**Tail-call map** `tail_calls` (`BPF_MAP_TYPE_PROG_ARRAY`, `MAX_TAIL_CALLS = 16` entries): slot 0 = self (re-attach helper), 1 = classify, 2 = conntrack. A tail call that fails (program not loaded yet) falls through to the inline slow path — the pipeline must work, slower, even with an empty tail-call map. In M2 the XDP entry point is implemented as `sb_xdp_entry` with `__noinline` subprograms (`sb_fib_out_if`, `sb_check_local_in`, `sb_classify_tuple`, `sb_ct_process`), keeping the verifier stack budget small without needing tail calls yet. Hot reload (R-036, post-0.1) replaces slot contents with `link.Update()`.

**Context handoff XDP → TC** (dataplane.md §4): metadata via `bpf_xdp_adjust_meta`. The struct is 32 bytes (a multiple of 4, as `data_meta` requires) and carries everything TC needs, so TC never re-looks-up `dnat_candidates`:

```c
struct sb_meta {            // 32 bytes, in xdp_md->data_meta (bpf/c/types.h)
    __u32  flags;           //  0: SB_META_F_DNAT | SB_META_F_REVSNAT | SB_META_F_LOCAL_IN | SB_META_F_ESTABLISHED
    __u16  in_logical_if;   //  4: ingress logical Interface id
    __u16  out_logical_if;  //  6: egress logical Interface id
    __u16  ruleset_id;      //  8: 0 = none
    __u16  rule_idx;        // 10: matching Policy in the effective list (< MAX_RULES_PER_RULESET)
    __u16  dnat_id;         // 12: 0 = none (kept for events and counters)
    __be16 new_port;        // 14: DNAT target port (valid if SB_META_F_DNAT)
    __u8   new_addr[16];    // 16: DNAT target address, 128-bit form (valid if SB_META_F_DNAT)
};
```

## 2. Map inventory

Generation-scoped maps live inside an outer `ARRAY_OF_MAPS` with 2 slots (§5); everything else is global. `GEN` marks generation scope.

| Map | Type | Key | Value | max_entries | GEN |
|---|---|---|---|---|---|
| `if_logical` | HASH | `{__u32 phys_ifindex; __u16 vlan_id; __u16 pad}` | `__u16 logical_if` | 256 | no |
| `local_addrs` | HASH | `{__u8 addr[16]}` (16 B) | `__u16 owner_if` | 256 | no |
| `local_in_map` | ARRAY | `__u32 logical_if` | `struct local_in_cfg` (12 B, `dataplane.md` §6.1) | 256 | no (note: evaluate moving into GEN in M3 for atomic `allowAccess` swap) |
| `rulesets` | HASH | `{__u16 in_if, out_if}` | `__u16 ruleset_id` | 256 (ADR-0006) | GEN |
| `lpm_policy` | LPM_TRIE | `{__u32 prefixlen; __u16 ruleset_id; __u8 dir; __u8 pad; __u8 addr[16]}` (24 B, no padding; `dir`: `0=src`, `1=dst`) | `struct bitmap` (128 B) | 262 144 | GEN |
| `port_class_tcp` / `port_class_udp` / `port_class_sctp` | ARRAY | `__u32 port` (`0..65535`, zero-extended from `dport`) | `__u16 port_class` | 65 536 | GEN |
| `port_class_icmp` | ARRAY | `__u32` (`type << 8 \| code`) | `__u16 port_class` | 65 536 | GEN |
| `proto_class` | ARRAY | `__u32 proto` (`0..255`): protocols without ports | `__u16 port_class` | 256 | GEN |
| `rule_action` | ARRAY | `__u32 ruleset_id` | `struct bitmap` (bit = `1` accept, `0` drop) | 256 (`MAX_RULESETS`) | GEN |
| `svc_bitmap` | ARRAY | `__u32 idx` (`(__u32)ruleset_id * MAX_PORT_CLASSES + class`) | `struct bitmap` | 262 144 (`MAX_RULESETS × MAX_PORT_CLASSES`) | GEN |
| `ruleset_meta` | ARRAY | `__u32 ruleset_id` | `{__u32 counter_base; __u32 gen; __u16 n_rules; __u16 flags}` (12 B, no padding) | 256 (`MAX_RULESETS`) | GEN |
| `rule_names` | HASH | `{__u16 ruleset_id; __u16 rule_idx}` (4 B) | `{char ruleset[64]; char policy[64]}` | 65 536 (`MAX_EFFECTIVE_POLICIES`, ADR-0006) | GEN |
| `ct_main` | HASH | `struct ct_key` | `struct ct_entry` | 2 097 152, two per Flow; `bpf.Options.MaxFlows` | no |
| `ct_pending` | LRU_HASH | `struct ct_key` | `struct ct_pending_entry` (120 B: `ct_entry` + `srv_isn`, `srv_isn_last`) | 131 072 | no |
| `ct_scratch` | PERCPU_ARRAY | `__u32 0` | `struct ct_pending_entry` (120 B; avoids allocating on BPF stack) | 1 | no |
| `ct_timeouts` | ARRAY | `__u32 0` | `struct ct_timeouts_val` (48 B; `0` = default) | 1 | no |
| `frag_v4` | LRU_HASH | `{__u8 saddr[16], daddr[16]; __u16 id; __u8 proto; __u8 pad}` (36 B) | `__u8 verdict` | 65 536 | no |
| `dnat_candidates` | HASH | `{__u16 in_if; __u8 proto; __u8 pad; __u8 addr[16]; __be16 port}`; `addr` all zeroes = any address, `port` 0 = any port (dataplane.md §7.4) | `{__u16 dnat_id, ruleset_id, rule_idx; __be16 new_port; __u8 new_addr[16]}` (24 B, no padding) | 16 384 (ADR-0006) | GEN |
| `dnat_mask` | ARRAY | `__u32 ruleset_id` | `struct bitmap`: one bit per `dnat`/`both` Policy of the effective list | 256 (`MAX_RULESETS`) | GEN |
| `snat_rev` | LRU_HASH | `struct ct_key` (post-SNAT tuple) | `struct ct_key` (original) | 524 288 | no |
| `blocklist` | LPM_TRIE | `{__u32 prefixlen; __u8 addr[16]}` | `__u8 dummy` | 262 144 | GEN |
| `counters_rule` | PERCPU_ARRAY | `__u32 idx` (`ruleset_meta[ruleset_id].counter_base + rule_idx`) | `{__u64 packets, bytes}` | 65 536 (`MAX_EFFECTIVE_POLICIES`, ADR-0006) | GEN |
| `counters_drop` | PERCPU_ARRAY | `__u32 reason` | `__u64 count` | 32 | no |
| `counters_misc` | PERCPU_ARRAY | `__u32 idx` | `__u64 count` | 16 (`SB_MISC_EVENTS_LOST=0`, `SB_MISC_SNAT_EXHAUSTED=1`, `SB_MISC_CT_FULL=2`) | no |
| `events` | RINGBUF | — | `struct flow_event` | 8 MiB (ADR-0006) | no |
| `ev_rl` | PERCPU_ARRAY | `__u32 0` | `struct ev_rl_val` (`{__u64 tokens; __u64 last_refill_ns}`, 16 B) | 1 | no |
| `gen_ctl` | ARRAY | `__u32 0` | `{__u32 gen_seq}`; the active slot is `gen_seq & 1` (§5) | 1 | no |
| `gen_header` | ARRAY | `__u32 slot` (0, 1) | `{__u32 gen_seq; __u32 plan_version; __u8 hash[32]}` (40 B, `bpf/c/types.h`; read by the Control Plane after a restart, control-plane DD §5.4) | 2 | no |
| `tail_calls` | PROG_ARRAY | `__u32 slot` | prog fd | 16 (`MAX_TAIL_CALLS`) | no |

**M2-01 decision (`rulesets` scope):** `rulesets` lives **inside the GEN scope** (`gen_rulesets` 2-slot `ARRAY_OF_MAPS`). `sb_xdp_entry` reads `gen_seq` from `gen_ctl` first, so every GEN map (including `rulesets`) swaps atomically with no Apply-time race against in-flight packets. Because `BPF_MAP_TYPE_ARRAY_OF_MAPS` requires a uniform inner-map template per outer map, each GEN map has its own 2-slot `ARRAY_OF_MAPS` (`gen_<name>`).

All GEN maps are sized from [ADR-0006](../../adr/0006-capacity-limits.md); the Validator/Compiler (DM-36) guarantees an Apply never exceeds them:
- Every `ARRAY`, `PERCPU_ARRAY`, `ARRAY_OF_MAPS` and `PROG_ARRAY` map uses a `__u32` key (kernel requirement).
- `counters_rule` and `rule_names` are sized to `MAX_EFFECTIVE_POLICIES` (65 536, sum of effective Policy list lengths across all RuleSets after Zone expansion, ADR-0006) rather than the sparse `256 × 1 024 = 262 144` product. The Compiler assigns each RuleSet a contiguous slice `[counter_base, counter_base + n_rules)` in `ruleset_meta`, keeping `counters_rule` a lock-free `PERCPU_ARRAY` at 1 MiB / CPU / generation (vs. 4 MiB / CPU / generation if sparse).
- `svc_bitmap` is flat-indexed by `(__u32)ruleset_id * MAX_PORT_CLASSES + class` (`256 × 1 024 = 262 144` entries, 32 MiB / generation).

## 3. Structs (wire layout)

Compiled with `bpf2go`; every struct has an explicit `version` field where migration (hot reload) may matter. Packed, no implicit padding beyond what is listed.

```c
#define SB_BITMAP_WORDS 16          // MAX_RULES_PER_RULESET = 1024 (ADR-0006)
struct bitmap { __u64 w[SB_BITMAP_WORDS]; };          // 128 B

struct ct_key {                     // 40 B
    __u8  saddr[16], daddr[16];     // IPv4-mapped ::ffff:a.b.c.d (dataplane.md §5)
    __be16 sport, dport;            // ICMP: echo id (or 0), type << 8 | code; 0 without ports
    __u8  proto, pad[3];
};

struct ct_entry {                   // 112 B, matches bpf/c/types.h
    __u64 last_seen_ns;             //  0
    __u64 packets;                  //  8  per direction
    __u64 bytes;                    // 16  per direction
    __u32 policy_gen;               // 24  gen_seq that accepted the Flow (ADR-0004)
    __u16 rule_idx;                 // 28  Policy index within the RuleSet (< 1024)
    __u16 ruleset_id;               // 30
    __u8  nat_addr[16];             // 32  SNAT source address applied in TC (DNAT target: peer.saddr/peer.sport)
    __be16 nat_port;                // 48  SNAT source port
    __u8  state;                    // 50  §6 (SB_CT_*)
    __u8  flags;                    // 51  SB_CT_F_REPLY, SEEN_REPLY, DNAT, SNAT, CONFIRMED
    __u16 dnat_id;                  // 52  0 = none
    __u16 in_if;                    // 54  logical Interface the packets of this direction arrive on (§6)
    struct ct_key peer;             // 56  key of the other direction (re-classify / delete both)
    __u32 tcp_ack;                  // 96  TCP: number a RST to the sender of this direction must carry (§6)
    __u32 fin_ack;                  // 100 TCP: ACK of this direction that confirms the FIN of the other; 0 = none
    __u16 out_if;                   // 104 logical Interface the packets of this direction leave through (§6)
    __u8  pad[6];                   // 106
};                                  // 112, no implicit padding

struct flow_event {                 // 80 B, ring buffer record (R-026)
    __u64 ts_ns;                    //  0
    __u32 policy_gen;               //  8  with ruleset_id and rule_idx names the Policy (dataplane.md §11)
    __u16 ruleset_id;               // 12
    __u16 rule_idx;                 // 14  Policy index within the RuleSet (< MAX_RULES_PER_RULESET)
    __u16 in_if;                    // 16
    __u16 reason;                   // 18  §10, only for FLOW_DROP/FLOW_END
    __u8  kind;                     // 20  1 FLOW_NEW, 2 FLOW_DROP, 3 FLOW_END
    __u8  proto;                    // 21
    __u8  pad0[2];                  // 22  explicit
    __u8  saddr[16], daddr[16];     // 24, 40
    __be16 sport, dport;            // 56, 58
    __u8  pad1[4];                  // 60  explicit
    __u64 packets, bytes;           // 64, 72  FLOW_END only
};                                  // 80, no implicit padding
```

`ct_entry` is 112 B, as in ADR-0006's memory figure (432 MB for 1 048 576 Flows); `flow_event` is 80 B (8 MiB ring buffer ≈ 100 000 records). `rule_idx` is `__u16` everywhere (`sb_meta`, `ct_entry`, `flow_event`, `rule_names`, `dnat_candidates`, §7). Sizes include C alignment: **no struct has implicit padding**. Layout is a contract: the build must emit `_Static_assert(sizeof(...))` and `offsetof` checks for every struct in this section and every map key/value struct in §2 (including `sb_meta` = 32), the Go side asserts the same sizes on the `bpf2go`-generated types, and the M2-01 `L1-CFG` map-load test verifies every map creates cleanly in the kernel.

## 4. Constants

From ADR-0006 and `System.session` defaults (RA R-045.2). Values the user can change arrive as **global variables** (`.rodata`, set by the loader before attach); the rest are `#define`.

```c
#define MAX_RULESETS            256
#define MAX_RULES_PER_RULESET   1024
#define MAX_EFFECTIVE_POLICIES  65536   // sum across RuleSets after Zone expansion (ADR-0006)
#define MAX_PORT_CLASSES        1024    // svc_bitmap = MAX_RULESETS * MAX_PORT_CLASSES
#define MAX_PORT_ENTRIES        65536   // port_class_tcp, _udp, _sctp, _icmp
#define MAX_IF_LOGICAL          256
#define MAX_LPM_POLICY          262144
#define MAX_BLOCKLIST           262144
#define MAX_FRAG_V4             65536
#define MAX_CT                  2097152 // two entries per Flow (ADR-0006, ADR-0023)
#define MAX_CT_PENDING          131072  // two entries per Flow (ADR-0022)
#define MAX_SNAT_REV            524288
#define MAX_DNAT                16384
#define MAX_COUNTERS_DROP       32
#define MAX_COUNTERS_MISC       16
#define MAX_TAIL_CALLS          16
#define RINGBUF_BYTES           (8 << 20)
#define SNAT_PORT_LO            32768
#define SNAT_PORT_HI            60999
#define SNAT_ALLOC_TRIES        8
#define EV_TOKENS_PER_SEC       1000    // per CPU, R-026.1

/* globals (loader-set): */
volatile const __u64 tmo_tcp_syn_ns   = 30ULL  * 1000000000;
volatile const __u64 tmo_tcp_est_ns   = 3600ULL * 1000000000;
volatile const __u64 tmo_tcp_close_ns = 10ULL  * 1000000000;
volatile const __u64 tmo_udp_ns       = 60ULL  * 1000000000;
volatile const __u64 tmo_udp_bi_ns    = 180ULL * 1000000000;
volatile const __u64 tmo_icmp_ns      = 30ULL  * 1000000000;
```

## 5. Generation swap protocol (R-020.6)

The applied state is the content of the GEN maps plus `gen_ctl.gen_seq`, the number of the active generation. Its slot is `gen_seq & 1`. Slot and number are one value on purpose: the kernel replaces a map value while packets run, so with two fields a packet could take the slot of one generation and the number of the other, and a Flow accepted by the old Policies would look accepted by the new ones (R-054). Apply steps, all in the Go compiler/applier:

1. The new generation is `gen_seq + 1`, its slot `g_new = (gen_seq + 1) & 1`. Delete `gen_rulesets[g_new]` first and install it last: without it every packet is dropped, so a half-written slot can never decide a packet. The kernel also waits at this point for packets that still read the slot. Delete and recreate the inner maps at slot `g_new` of `gen_maps` (fresh, empty — no incremental edits).
2. Compile the new Configuration into the `g_new` maps (classifier bitmaps, DNAT candidates, port classes, rule names, blocklist).
3. **Self-check**: for every RuleSet, walk the effective list and verify `rule_names` and `ruleset_meta.n_rules` agree with the compiled bitmaps (cheap, catches compiler bugs before they touch traffic).
4. Flip: `gen_seq++` (single `Map.Update` of 4 bytes).
5. Programs read `gen_seq` once per packet into a local and derive the slot from it; a packet always sees one complete generation.
6. CT entries are **not** swept. Each `ct_entry` carries `policy_gen` (the `gen_seq` that accepted it, ADR-0004). The Applier bumps `gen_seq` in step 4; the next packet in either direction of a Flow whose `policy_gen != gen_ctl.gen_seq` is re-classified (§6). `rule_idx` alone is **not** a valid staleness test: after a reorder the same index resolves to a different Policy and the Flow would silently stay permitted by the wrong rule.
7. On any failure in steps 2–3: delete slot `g_new` content, leave `gen_seq` untouched, report the error. The previous state is provably intact because nothing shared was written.
8. After a successful flip, the old generation's maps stay allocated until the next Apply (instant rollback = `gen_seq++` again, which selects the previous slot); the *second* next Apply recreates them.

Crash-resilience: maps and links are pinned under `/sys/fs/bpf/songbird/`; on restart the loader re-opens them and resumes with the pinned `gen_seq` (plan exit criterion 5).

## 6. Conntrack state machine

States (`tcp_state`): `SYN_SENT=1, SYN_RECV=2, ESTABLISHED=3, FIN_WAIT=4, CLOSE=5`. Every other protocol uses `ESTABLISHED`: ICMP with its own timeout, the rest with those of UDP; `SEEN_REPLY` flag distinguishes 60 s vs 180 s UDP.

Transitions (new Flows only; established packets update `last_seen_ns` and counters):

| Event | From | To | Side effects |
|---|---|---|---|
| TCP SYN, policy accept | — | `SYN_SENT` | both directions in `ct_pending` |
| SYN-ACK seen (reply direction) | `SYN_SENT`, `SYN_RECV` | `SYN_RECV` | `srv_isn` = sequence number of the first one, `srv_isn_last` of the latest; stays in `ct_pending` |
| ACK of the originator with `ack_seq - (isn + 1)` ≤ 65 535, for either number | `SYN_RECV` | `ESTABLISHED` | both directions get `CONFIRMED` and move `ct_pending → ct_main` |
| Any other packet of a pending Flow | `SYN_SENT`, `SYN_RECV` | unchanged | passes; a repeated SYN is not a new Flow |
| RST with `seq` = `tcp_ack` of its receiver; for a pending Flow also RST+ACK with `ack_seq` = `tcp_ack` (refusal) | any | `CLOSE` (both directions) | entry stays until `tmo_tcp_close_ns`, then sweep emits `FLOW_END` |
| FIN | any | unchanged | `fin_ack` of the receiver = number after the FIN |
| ACK with `ack_seq` = `fin_ack` | `ESTABLISHED` | sender of the FIN: `FIN_WAIT`; both `CLOSE` if the other direction already is in `FIN_WAIT` | — |
| RST or FIN with any other number | any | unchanged | passes: the receiver decides what it means |
| SYN of the originator | `CLOSE` | — | the old Flow ends (`FLOW_END`, reason `none`), then the SYN is a new Flow: Policy, source check, `ct_pending` |
| First packet of a new Flow | expired, or one direction missing, in `ct_main` | — | the old Flow ends (`FLOW_END`, reason `none`) |
| SYN without ACK of the other side, also with FIN or RST | any after `CONFIRMED`; `CLOSE` before | unchanged | dropped with `ct-invalid`: it would open a connection without a Policy |
| UDP first packet accepted | — | `ESTABLISHED` | in `ct_pending`, `tmo_udp_ns`; first reply sets `SEEN_REPLY` → `tmo_udp_bi_ns`; next packet of the originator moves it to `ct_main` |
| ICMP echo request accepted | — | `ESTABLISHED` | as UDP, with `tmo_icmp_ns` |
| ICMP/ICMPv6 **error** packet | — | (no state) | parse inner header, look up the **embedded (non-inverted)** tuple in `ct_main`, then in `ct_pending` (both store both directions); match **and** outer destination = embedded source → treat as RELATED (pass, count on that Flow, `last_seen_ns` unchanged); otherwise → normal policy path |

Timeouts are lazy: `now - last_seen > tmo(state)` during lookup ⇒ treat as new Flow. The Go sweeper (`Dataplane.Sweep`) walks `ct_main` and `ct_pending` every 10 s, with the timeouts of `ct_timeouts` (`SetFlowTimeouts`). Both check expiry using `max(orig.last_seen_ns, peer.last_seen_ns)`, combined flags and the most progressed closing state across both directions; the BPF code reads the other direction only when its own has expired. The sweeper deletes expired pairs and emits `FLOW_END` with reason `0` (`timeout`):

- It reads the tables in batches, bucket by bucket. Reading key by key starts again from the beginning when the current key is deleted meanwhile.
- Before it deletes a Flow, it reads both entries again. The Flow may have been used, ended or replaced since the batch was read.
- An entry whose other direction is missing (`ct_pending` evicts single entries) expires alone and gets its `FLOW_END`.
- When more than 60 % of `ct_main` is still in use, a second pass uses shorter timeouts ([ADR-0023](../../adr/0023-full-table-does-not-break-connections.md)).

One pass over 1 048 576 Flows takes about 0.8 s of one CPU on the development VM.

Flood protection ([ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md)): `ct_pending` is small and LRU, so a flood evicts only Flows that wait there. The LRU evicts single entries: if one direction of a pending Flow is missing, the next packet of the other one restores it.

Full table ([ADR-0023](../../adr/0023-full-table-does-not-break-connections.md)): `ct_main` is not LRU. If the move fails, the Flow stays in `ct_pending` with `CONFIRMED` set, `counters_misc[SB_MISC_CT_FULL]` grows by one, and every packet of the originator tries again unless the Flow is closed. With `CONFIRMED`, the rules and timeouts are those of `ct_main`. The entry of the originator is inserted first and with `BPF_NOEXIST`: of two CPUs with packets of the same Flow, only one moves it. Older entries with the same key do not disturb this, because `sb_ct_end_old` removes them when the new Flow starts: an expired pair, or one entry alone. A Flow that is in use on another Interface stays; the new one then waits in `ct_pending`.

Closing: a closed connection expires after 10 s of silence instead of 3600 s, so closing one from outside cuts it if it is idle. Whoever knows the addresses and ports can send a packet, but not the numbers. A RST must carry exactly the number its receiver expects, as in RFC 5961: a window of 64 KiB could be hit with 65 536 packets. A FIN can be ahead of the last ACK, because data may be on the way; it counts when the receiver acknowledges it, which happens only for a genuine one. `tcp_ack` is taken from packets of the receiver itself, which must arrive on its Interface. While it is not known (`0`: the server has not answered yet, or the entry was evicted and restored), no RST counts. **Limit**: a RST sent right behind data that is not acknowledged yet is missed, and the Flow ends with the timeout of its state.

Interface check: an entry matches a packet only if `in_if` is the logical Interface the packet arrived on. A packet from another Interface is treated as if there were no Flow: a TCP packet that is not a SYN is dropped as `ct-invalid`, everything else is classified. ICMP errors are exempt, because any router on the path can send them; when `policy_gen` is stale, the Flow they refer to is re-classified with the Interfaces stored in its entry.

Policy change (ADR-0004, R-054) and route change (dataplane.md §9): a packet of a Flow with `policy_gen != gen_seq`, or whose route leads to another Interface than `out_if`, has its ORIG tuple re-classified against the active generation, with the Interfaces of this packet. Still accepted → update `policy_gen`, `rule_idx`, `ruleset_id` in both entries (the other one via `peer`), `out_if` here and `in_if` there, and forward. Without the comparison of `out_if`, one packet that takes another route right after a Policy change would decide for the old route too. Not accepted → emit `FLOW_END` with reason `policy-change` (`13`) and aggregated packet/byte counters, delete both entries (via `peer`), and drop the packet. Flows in `ct_pending` follow the same rule. Non-initial IPv4 fragments (`SB_PKT_F_NON_FIRST_FRAG`) addressed to an IP owned by the ingress Interface are passed to the kernel for reassembly (ADR-0005); forwarded or cross-interface fragments are dropped with `fragment-dropped`. DHCP requests (`UDP 68→67`, `SB_PKT_F_DHCP`) are checked in `sb_xdp_entry` against `local_in_cfg.dhcp_active`.

## 7. Classifier mechanics

Effective lists are built by the Compiler (Zone expansion, dataplane.md §7.1). In the kernel:

```
bm_src = lpm_policy[{longest_prefix(saddr), ruleset_id}]
bm_dst = lpm_policy[{longest_prefix(daddr), ruleset_id}]
class  = port_class_<proto>[(__u32)dport]    // TCP, UDP, SCTP, ICMP (type << 8 | code)
       or proto_class[proto]               // every other protocol
bm_svc = svc_bitmap[(__u32)ruleset_id * MAX_PORT_CLASSES + class]
allowed = ~dnat_mask[(__u32)ruleset_id]      // dnat Policies match only what they translated
if (meta.flags & SB_META_F_DNAT) allowed |= bit(cand.rule_idx)
match  = bm_src & bm_dst & bm_svc & allowed  // 16 u64 ANDs each, on the translated tuple
__u16 rule_idx = first_set_bit(match)        // de Bruijn on each word, first non-zero word
```

- **LPM folding (Compiler)**: the bitmap of prefix `P` must include the bits of every prefix that contains `P` (LPM returns only the longest). The Compiler computes, for each RuleSet, the bitmap of each prefix as the union of its own bits and all its ancestors', plus a `::/0` entry with the "any" bits. Address ranges are split into CIDRs first; Address Groups are flattened (flat groups, R-013).
- **Port classes (Compiler)**: global equivalence classes over all Policies' destination ports (single ports and ranges merge into classes); one array per protocol with ports maps port → class. ICMP uses the same technique with `type << 8 | code`. Every other protocol that a Policy names (`ip` with a `protocolNumber`) has a class of its own; the ones that no Policy names share one, which only the Service `any` matches. Class 0 is never assigned, so a missing table matches nothing. A `Service` with several protocol entries contributes to each protocol's class set (R-010).
- **first_set_bit**: for each of the 16 words (unrolled), if non-zero return `64*word + debruijn64(word & -word)`; the de Bruijn table is a 64-entry `ARRAY`.
- **No match** → `XDP_DROP`, `counters_drop[DEFAULT_DENY]++`, event subject to rate limiting (§9).

Per-packet cost bound (new Flow, no DNAT): 2 LPM + 1 ARRAY + 1 ARRAY + 1 HASH(ruleset) + 1 HASH(CT) + 16 ANDs ≈ 6 lookups. Verifier budget: no loops except the unrolled 16-word AND and the bounded parser loops (≤ 2 VLAN tags, ≤ 4 chained headers reserved for IPv6 post-1.0).

## 8. NAT (M4)

**DNAT** (TC ingress, `sb_tc_in`): if `sb_meta.flags & SB_META_F_DNAT`, rewrite `daddr/dport` to `new_addr`/`new_port`, carried in the 32-byte `sb_meta` so TC does **not** re-lookup (XDP takes them from the candidate on the first packet and from `ct_entry.peer.saddr/sport` afterwards) using `bpf_l3_csum_replace`/`bpf_l4_csum_replace`; with checksum offload, mark `skb->ip_summed = CHECKSUM_NONE` only when the packet is not already `CHECKSUM_PARTIAL`. Both offload modes are tested (S6).

**Egress check with NAT**: after DNAT in TC ingress the packet no longer has the tuple of its ORIG key. M4 must look the Flow up with the inverted REPLY key (before SNAT) in `sb_egress_accepted`.

**SNAT** (TC egress, `sb_tc_egress`): on the first packet of an accepted Flow flagged `NAT_SNAT` (flag set at classification time from the Policy's `nat` section, type `snat` or `both`; a `both` Flow carries `NAT_DNAT` too and is rewritten on both hooks):
1. translated source = `ct_entry.nat_addr` (outgoing Interface address when `translateSourceTo` is omitted, pool address otherwise — chosen by the Applier at Apply time for pools, by the kernel for the Interface case via a Go-maintained `if_addr` map: `HASH logical_if → {addr[16]}`);
2. pick port: hash of the tuple, linear probe up to `SNAT_ALLOC_TRIES` with `BPF_NOEXIST` insert into `snat_rev`; exhausted → drop + `counters_misc[snat_exhausted]++` + `FLOW_DROP` reason `snat-exhausted`;
3. write `ct_entry.nat_port`; subsequent packets of the Flow just apply `(nat_addr, nat_port)`.

**Reverse SNAT**: inbound packets hit `snat_rev` before CT lookup (the `RN` stage in the pipeline); on hit, XDP tags `SB_META_F_REVSNAT` and TC ingress restores the original destination.

**NAT64**: out of 0.1 scope (IPv6 is post-1.0); the 128-bit address representation keeps it additive.

## 9. Events and rate limiting

Emission points (R-026): `FLOW_NEW` on accepted new Flows (after CT insert), `FLOW_DROP` on every drop with reason (including parse drops, anti-spoof, non-initial fragments, DHCP denied, `no-ruleset`, `unmanaged-interface` and `not-routable`; a dropped frame that is not IP is only counted), `FLOW_END` on policy-change revocation from BPF (with aggregated packet/byte counters and reason `policy-change`, ADR-0004 / R-054) and on timeout expiry from the Go sweeper (reason `0` = `timeout`).

Rate limiting (R-026.1): per-CPU token bucket in the 1-entry `PERCPU_ARRAY` `ev_rl` (`{__u64 tokens; __u64 last_refill_ns}`): refill `EV_TOKENS_PER_SEC` per second, burst 4×; drops and new-Flow events cost 1 token; when empty, increment `counters_misc[SB_MISC_EVENTS_LOST]` instead. `bpf_ringbuf_reserve` failure also increments `SB_MISC_EVENTS_LOST`. Established-flow packets never emit.

## 10. Drop reasons (enum, wire values stable)

```
0  none                 (timeout on FLOW_END)
1  malformed            (parser)
2  ipv6-unsupported     (0.1 interim, R-057)
3  blocklist
4  no-ruleset
5  default-deny
6  policy-drop
7  local-in-denied
8  dnat-route-mismatch
9  dnat-shadowed
10 snat-exhausted
11 fragment-dropped     (R-053)
12 ct-invalid
13 policy-change        (ADR-0004, R-054)
14 unmanaged-interface  (unknown Interface or VLAN, or two VLAN tags)
15 not-routable         (no route, broadcast, multicast, unknown address of the firewall)
16 spoofed-source       (R-060: source not behind the ingress Interface, or an address of the firewall)
17 egress-check         (forwarded packet that XDP did not accept for these Interfaces, dataplane.md §6.4)
```

Go mirrors this enum in one generated file; adding a reason is a schema-of-record change (both sides, one PR).

## 11. Build and test hooks (M2 work items)

| Task | Content | Suite (Test Plan) |
|---|---|---|
| M2-01 | Repo skeleton: `bpf/` + `bpf2go`, pinned clang/`cilium/ebpf`, `gen_maps` decision (§2 \*), static asserts for §2/§3, `L1-CFG` map-load test | `L1-CFG` (maps) |
| M2-02 | Parser: L2/VLAN×2/PPPoE-session/IPv4+IHL/fragments; 128-bit normalisation; ARP/DHCP-to-firewall pass-through | S2 |
| M2-03 | Classifier + Compiler bitmaps + generation swap; reference Go classifier; fuzz equivalence ≥ 10⁶ packets (R-014.4) | S3 |
| M2-04 | Conntrack FSM, SYN map, RELATED, timeouts, sweep; ring-buffer events + rate limiting | S4 |
| M2-05 | netns topology helper (client – songbird – server, VLAN variant) | S5 base |
| M2-06 | Local-in path: `allowAccess` + System Services ports admitted without Policy (R-056/R-058) | S5 |
| M4-01 | DNAT in TC ingress + metadata handoff | S6 |
| M4-02 | SNAT + reverse SNAT + port allocation | S6 |

Every task ends with its suite green on CI-bpf; S3 fuzz equivalence (1 024 000 packets) runs per PR on CI-bpf (Test Plan open item 3 resolved in Test Plan 0.1.9-draft).

## 12. Open items for M2

| # | Item | Blocks | Resolution |
|---|---|---|---|
| 1 | `rulesets` map inside or outside the GEN scope (§2) | M2-01 | Resolved in M2-01 (#106): inside GEN (`gen_rulesets` 2-slot `ARRAY_OF_MAPS`), read after `gen_ctl` |
| 2 | TCX vs clsact attach | — | Resolved by [ADR-0013](../../adr/0013-minimum-kernel-and-attach-method.md) (see its status); spike 7.1 confirms the kernel |
| 3 | PPPoE / NIC drivers: does XDP metadata survive to TC on `ppp0` and VLAN? | WAN on FTTH | Resolved (#21): survives on `veth` (native/generic) & 802.1Q VLAN (parent & child); TC ingress uses automatic magic-checked fallback (`ct_main` re-lookup) when `data_meta` is absent (`ppp0` or unsupported NIC drivers) |
| 4 | Exact `ct_entry` layout (§3 note) | M2-01 | static asserts are the contract |

---

## 13. Change log

| Version | Date | Author | Summary |
|---|---|---|---|
| 0.1.0-draft | 2026-10-21 | Hermes (for team review) | v0 for M0: program/map inventory, wire structs, constants, generation-swap protocol, CT FSM, classifier mechanics, NAT detail, events and rate limiting, drop-reason enum, M2/M4 task breakdown mapped to Test Plan suites. |
| 0.1.1-draft | 2026-10-23 | Hermes (for team review) | Review fixes: `ct_entry` realigned to dataplane.md §9 (adds `policy_gen` and `peer`, 96 B, no implicit padding); `flow_event` 80 B with `policy_gen`; `sb_meta` widened to 32 B to carry the DNAT target; staleness test uses `policy_gen`, not `rule_idx` (ADR-0004); attach choice aligned with ADR-0013. |
| 0.1.2-draft | 2026-12-02 | Claude (for team review) | `gen_header` map added to §2 (per-slot header of `dataplane.md` §8 with the hash of the compiled section), needed by the Control Plane to detect the applied state after a restart (control-plane DD §5.4, issue #60). |
| 0.1.3-draft | 2026-12-15 | Hermes (for Agos review) | DNAT matched after translation ([ADR-0021](../../adr/0021-dnat-matched-after-translation.md)): `dnat_mask` map and the `allowed` term of the classifier (§7); wildcard keys in `dnat_candidates`; `ct_entry.nat_addr`/`nat_port` hold the SNAT side and the DNAT target comes from `peer`, so `both` needs no layout change (§3, §8). |
| 0.1.4-draft | 2026-12-19 | Hermes (for Agos review) | Issue #55: `__u32` keys on all `ARRAY`/`PERCPU_ARRAY` maps (`port_class_*`, `svc_bitmap`, `ruleset_meta`, `dnat_mask`, `counters_rule` via `ruleset_meta.counter_base`); `rule_idx` unified to `__u16` everywhere (`rule_names`, `dnat_candidates`, `flow_event`, §7); `MAX_EFFECTIVE_POLICIES` (65 536) and `MAX_PORT_CLASSES` (1 024) derived from ADR-0006; `L1-CFG` map-load test added to M2-01. |
| 0.1.5-draft | 2026-12-22 | Agos (post-M2 audit) | Aligned with implemented M2 headers (`bpf/c/types.h`, `bpf/c/maps.h`): `sb_meta` and `ct_entry` field layouts, `lpm_policy_key.dir`, `gen_header` (40 B), `frag_v4_key.pad`, `MAX_TAIL_CALLS` (16), `ev_rl` (1-entry), and missing maps (`local_addrs`, `local_in_map`, `ev_rl`, `ct_timeouts`, `ct_scratch`, `port_class_icmp`, `rule_action`); removed stale `gen_maps` placeholder row. |
| 0.1.6-draft | 2026-12-22 | Hermes (post-audit alignment) | Aligned code and doc: `FLOW_END(policy-change)` from BPF (ADR-0004, R-054) and `FlowEndEvent.Reason=0` (`timeout`) from Go sweeper using `max(last_seen_ns)`; `SB_PKT_F_NON_FIRST_FRAG` local reassembly (ADR-0005); DHCP admission via `dhcp_active`; ICMP Echo `id` in `ct_key.sport` and non-inverted embedded lookup; `FLOW_DROP` emitted on parse/anti-spoof/`no-ruleset` drops; `Five` program count, `R-056..R-058` header, missing `MAX_*` constants, closed Test Plan open item 3, and IPv6 moved to post-1.0. |
| 0.1.7-draft | 2026-12-23 | Hermes (for Agos review) | RELATED (§6): the outer destination of an ICMP error must be the source of the embedded packet; an ICMP error no longer refreshes `last_seen_ns`. |
| 0.1.8-draft | 2026-12-23 | Hermes (for Agos review) | [ADR-0022](../../adr/0022-flows-confirmed-by-their-originator.md): `ct_pending` replaces `ct_syn` and holds every new Flow until its originator confirms it (§2, §4, §6); expiry in BPF looks at both directions; the sweeper covers both maps. |
| 0.1.9-draft | 2026-12-25 | Hermes (for Agos review) | `ct_entry.in_if` (was padding): a packet belongs to a Flow only on the Interface of its direction (§3, §6); the first and the latest SYN-ACK can be confirmed; after a RST only a SYN restarts a pending Flow; ICMP errors re-classify a Flow after a policy change. |
| 0.1.10-draft | 2026-12-25 | Hermes (for Agos review) | `sb_xdp_entry` drops what it cannot decide about instead of passing it to the kernel; reasons `unmanaged-interface` and `not-routable` (§10). |
| 0.1.11-draft | 2026-12-25 | Hermes (for Agos review) | Source check of new Flows (R-060) in `bpf/c/fib.h`; reason `spoofed-source` (§10). |
| 0.1.12-draft | 2026-12-25 | Hermes (for Agos review) | A SYN of the originator on a `CLOSE` Flow starts a new Flow; a SYN of the other side is dropped (§6). |
| 0.1.13-draft | 2026-12-25 | Hermes (for Agos review) | `gen_ctl.active_gen` removed: the slot is `gen_seq & 1`, so a packet cannot mix two generations; `gen_rulesets` is cleared first and installed last (§2, §5). |
| 0.1.14-draft | 2026-12-25 | Hermes (for Agos review) | RST and FIN end a Flow only with the numbers of the connection: `ct_entry` gets `tcp_ack` and `fin_ack` (104 B); a SYN of the other side is dropped in every state after the handshake (§3, §6). |
| 0.1.15-draft | 2026-12-25 | Hermes (for Agos review) | `sb_tc_egress` is the egress check, attached together with XDP; reason `egress-check` (§1, §8, §10). `ct_entry` gets `out_if` (112 B); a Flow is re-classified when its route changes (§3, §6). |
| 0.1.16-draft | 2026-12-25 | Hermes (for Agos review) | [ADR-0023](../../adr/0023-full-table-does-not-break-connections.md): `ct_main` is a HASH with 2 097 152 entries and never evicts; flag `CONFIRMED`; counter `SB_MISC_CT_FULL` (§2, §3, §4, §6). |
| 0.1.17-draft | 2026-12-25 | Hermes (for Agos review) | Sweeper: batches, second look before deleting, lone entries, shorter timeouts when `ct_main` fills up; `Dataplane.Sweep` and `SetFlowTimeouts` (§6). |
| 0.1.18-draft | 2026-12-25 | Hermes (for Agos review) | Policies for every IP protocol: `port_class_sctp` and `proto_class` added, `port_class_icmp` indexed by type and code (§2, §7); SCTP ports in the CT key; protocols other than TCP and ICMP have the timeouts of UDP (§6). |
