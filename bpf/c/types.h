// SPDX-License-Identifier: Apache-2.0
// Wire structs, map key/value structs, constants and drop-reason enum for the
// Songbird eBPF data plane (docs/detailed-design/data-plane.md §2, §3, §4, §10).

#ifndef SONGBIRD_TYPES_H
#define SONGBIRD_TYPES_H

#include <linux/types.h>
#include <stddef.h>

// Capacity constants (ADR-0006, detailed-design/data-plane.md §4).
#define SB_BITMAP_WORDS         16      // MAX_RULES_PER_RULESET = 1024
#define MAX_RULESETS            256
#define MAX_RULES_PER_RULESET   1024
#define MAX_EFFECTIVE_POLICIES  65536
#define MAX_PORT_CLASSES        1024
#define MAX_CT                  2097152 // two entries per Flow: 1 048 576 Flows; bpf.Options can change it
#define MAX_CT_PENDING          131072  // two entries per Flow: 65 536 Flows
#define MAX_DNAT                16384
#define MAX_SNAT_REV            524288
#define MAX_BLOCKLIST           262144
#define MAX_LPM_POLICY          262144
#define MAX_FRAG_V4             65536
#define MAX_IF_LOGICAL          256
#define MAX_PORT_ENTRIES        65536
#define MAX_COUNTERS_DROP       32
#define MAX_COUNTERS_MISC       16
#define MAX_TAIL_CALLS          16
#define RINGBUF_BYTES           (8 << 20)
#define SNAT_PORT_LO            32768
#define SNAT_PORT_HI            60999
#define SNAT_ALLOC_TRIES        8
#define EV_TOKENS_PER_SEC       1000    // per CPU, R-026.1

// sb_meta flags.
#define SB_META_F_DNAT          (1U << 0)
#define SB_META_F_REVSNAT       (1U << 1)
#define SB_META_F_LOCAL_IN      (1U << 2)
#define SB_META_F_ESTABLISHED   (1U << 3)

// flow_event kinds.
#define SB_EVENT_FLOW_NEW       1
#define SB_EVENT_FLOW_DROP      2
#define SB_EVENT_FLOW_END       3

// Drop reasons (detailed-design/data-plane.md §10 — wire values stable).
enum drop_reason {
    SB_DROP_NONE                = 0,
    SB_DROP_MALFORMED           = 1,
    SB_DROP_IPV6_UNSUPPORTED    = 2,
    SB_DROP_BLOCKLIST           = 3,
    SB_DROP_NO_RULESET          = 4,
    SB_DROP_DEFAULT_DENY        = 5,
    SB_DROP_POLICY_DROP         = 6,
    SB_DROP_LOCAL_IN_DENIED     = 7,
    SB_DROP_DNAT_ROUTE_MISMATCH = 8,
    SB_DROP_DNAT_SHADOWED       = 9,
    SB_DROP_SNAT_EXHAUSTED      = 10,
    SB_DROP_FRAGMENT_DROPPED    = 11,
    SB_DROP_CT_INVALID          = 12,
    SB_DROP_POLICY_CHANGE       = 13,
    SB_DROP_UNMANAGED_INTERFACE = 14,
    SB_DROP_NOT_ROUTABLE        = 15,
    SB_DROP_SPOOFED_SOURCE      = 16,
    SB_DROP_EGRESS_CHECK        = 17,
};

// Conntrack states (detailed-design/data-plane.md §6).
#define SB_CT_SYN_SENT          1
#define SB_CT_SYN_RECV          2
#define SB_CT_ESTABLISHED       3
#define SB_CT_FIN_WAIT          4
#define SB_CT_CLOSE             5

// Conntrack entry flags.
#define SB_CT_F_REPLY           (1U << 0)
#define SB_CT_F_SEEN_REPLY      (1U << 1)
#define SB_CT_F_DNAT            (1U << 2)
#define SB_CT_F_SNAT            (1U << 3)
#define SB_CT_F_CONFIRMED       (1U << 4)  // belongs in ct_main; waits in ct_pending if that is full

// counters_misc indices.
#define SB_MISC_EVENTS_LOST     0
#define SB_MISC_SNAT_EXHAUSTED  1
#define SB_MISC_CT_FULL         2       // confirmed Flows that found no room in ct_main

// Default flow timeouts in nanoseconds (R-045.2).
#define SB_TMO_TCP_EST_NS       (3600ULL * 1000000000ULL)
#define SB_TMO_TCP_HS_NS        (30ULL   * 1000000000ULL)
#define SB_TMO_TCP_CLOSE_NS     (10ULL   * 1000000000ULL)
#define SB_TMO_UDP_NS           (60ULL   * 1000000000ULL)
#define SB_TMO_UDP_BI_NS        (180ULL  * 1000000000ULL)
#define SB_TMO_ICMP_NS          (30ULL   * 1000000000ULL)

// Per-CPU event rate-limiter state (DD §9, R-026.1).
struct ev_rl_val {
    __u64 tokens;               //  0
    __u64 last_refill_ns;       //  8
};

// Configurable conntrack timeouts (R-045.2; 0 means use default).
struct ct_timeouts_val {
    __u64 tcp_est_ns;           //  0
    __u64 tcp_hs_ns;            //  8
    __u64 tcp_close_ns;         // 16
    __u64 udp_ns;               // 24
    __u64 udp_bi_ns;            // 32
    __u64 icmp_ns;              // 40
};

// Context handoff XDP -> TC via bpf_xdp_adjust_meta (32 B, multiple of 4).
struct sb_meta {
    __u32  flags;               //  0
    __u16  in_logical_if;       //  4
    __u16  out_logical_if;      //  6
    __u16  ruleset_id;          //  8
    __u16  rule_idx;            // 10
    __u16  dnat_id;             // 12
    __be16 new_port;            // 14
    __u8   new_addr[16];        // 16
};

// 1024-bit policy match bitmap (128 B).
struct bitmap {
    __u64 w[SB_BITMAP_WORDS];
};

// Conntrack 5-tuple key (40 B, IPv4 normalised as IPv4-mapped 128-bit).
struct ct_key {
    __u8   saddr[16];           //  0
    __u8   daddr[16];           // 16
    __be16 sport;               // 32
    __be16 dport;               // 34
    __u8   proto;               // 36
    __u8   pad[3];              // 37
};

// Conntrack entry (112 B, no implicit padding).
struct ct_entry {
    __u64         last_seen_ns; //  0
    __u64         packets;      //  8
    __u64         bytes;        // 16
    __u32         policy_gen;   // 24
    __u16         rule_idx;     // 28
    __u16         ruleset_id;   // 30
    __u8          nat_addr[16]; // 32
    __be16        nat_port;     // 48
    __u8          state;        // 50
    __u8          flags;        // 51
    __u16         dnat_id;      // 52
    __u16         in_if;        // 54  logical Interface the packets of this direction arrive on
    struct ct_key peer;         // 56
    // TCP only. Which packets of the other direction may end the connection:
    __u32         tcp_ack;      // 96  a RST must carry this: the last ACK number sent in this
                                //     direction, or the end of its SYN before the first ACK;
                                //     0 = not known, no RST counts
    __u32         fin_ack;      // 100 an ACK of this direction with this number confirms the FIN
                                //     of the other one; 0 = no FIN seen
    __u16         out_if;       // 104 logical Interface the packets of this direction leave through
    __u8          pad[6];       // 106
};

// Entry of ct_pending (120 B): a Flow its originator has not confirmed yet (ADR-0022).
struct ct_pending_entry {
    struct ct_entry e;          //  0  same layout and meaning as in ct_main
    __u32           srv_isn;    // 112 TCP, state SYN_RECV: sequence number of the first SYN-ACK (host order)
    __u32           srv_isn_last; // 116 the same for the latest SYN-ACK
};

// Ring-buffer flow event record (80 B, R-026, no implicit padding).
struct flow_event {
    __u64  ts_ns;               //  0
    __u32  policy_gen;          //  8
    __u16  ruleset_id;          // 12
    __u16  rule_idx;            // 14
    __u16  in_if;               // 16
    __u16  reason;              // 18
    __u8   kind;                // 20
    __u8   proto;               // 21
    __u8   pad0[2];             // 22
    __u8   saddr[16];           // 24
    __u8   daddr[16];           // 40
    __be16 sport;               // 56
    __be16 dport;               // 58
    __u8   pad1[4];             // 60
    __u64  packets;             // 64
    __u64  bytes;               // 72
};

// Map key/value structs (detailed-design/data-plane.md §2).

struct if_logical_key {
    __u32 phys_ifindex;         //  0
    __u16 vlan_id;              //  4
    __u16 pad;                  //  6
};

struct local_addr_key {
    __u8  addr[16];             //  0
};

// Per-logical-interface local-in policy (dataplane.md §6.1, #19, #41, R-056, R-058).
struct local_in_cfg {
    __u16 https_port;           //  0  default 443 when 0
    __u16 ssh_port;             //  2  default 22 when 0
    __u8  allow_ping;           //  4  allowAccess contains ping
    __u8  allow_https;          //  5  allowAccess contains https
    __u8  allow_ssh;            //  6  allowAccess contains ssh (#41)
    __u8  dhcp_active;          //  7  DHCP server enabled (UDP 67)
    __u8  dns_active;           //  8  DNS listenOn (UDP/TCP 53)
    __u8  ntp_active;           //  9  NTP listenOn (UDP 123)
    __u8  pad[2];               // 10  explicit
};

struct ruleset_key {
    __u16 in_if;                //  0
    __u16 out_if;               //  2
};

struct lpm_policy_key {
    __u32 prefixlen;            //  0
    __u16 ruleset_id;           //  4
    __u8  dir;                  //  6  0 = src, 1 = dst
    __u8  pad;                  //  7
    __u8  addr[16];             //  8
};

struct ruleset_meta_val {
    __u32 counter_base;         //  0
    __u32 gen;                  //  4
    __u16 n_rules;              //  8
    __u16 flags;                // 10
};

struct rule_name_key {
    __u16 ruleset_id;           //  0
    __u16 rule_idx;             //  2
};

struct rule_name_val {
    char ruleset[64];           //  0
    char policy[64];            // 64
};

struct frag_v4_key {
    __u8  saddr[16];            //  0
    __u8  daddr[16];            // 16
    __u16 id;                   // 32
    __u8  proto;                // 34
    __u8  pad;                  // 35
};

struct dnat_cand_key {
    __u16  in_if;               //  0
    __u8   proto;               //  2
    __u8   pad;                 //  3
    __u8   addr[16];            //  4
    __be16 port;                // 20
};

struct dnat_cand_val {
    __u16  dnat_id;             //  0
    __u16  ruleset_id;          //  2
    __u16  rule_idx;            //  4
    __be16 new_port;            //  6
    __u8   new_addr[16];        //  8
};

struct blocklist_key {
    __u32 prefixlen;            //  0
    __u8  addr[16];             //  4
};

struct counter_val {
    __u64 packets;              //  0
    __u64 bytes;                //  8
};

// The active generation. Its slot in the GEN maps is gen_seq & 1: one number, so a
// packet cannot combine the slot of one generation with the number of another.
struct gen_ctl_val {
    __u32 gen_seq;              //  0
};

struct gen_header_val {
    __u32 gen_seq;              //  0
    __u32 plan_version;         //  4
    __u8  hash[32];             //  8
};

// Compile-time layout contract (detailed-design/data-plane.md §2, §3).
_Static_assert(sizeof(struct sb_meta) == 32, "sb_meta must be 32 B");
_Static_assert(offsetof(struct sb_meta, rule_idx) == 10, "sb_meta.rule_idx offset");
_Static_assert(offsetof(struct sb_meta, new_addr) == 16, "sb_meta.new_addr offset");

_Static_assert(sizeof(struct bitmap) == 128, "bitmap must be 128 B");

_Static_assert(sizeof(struct ct_key) == 40, "ct_key must be 40 B");
_Static_assert(offsetof(struct ct_key, sport) == 32, "ct_key.sport offset");
_Static_assert(offsetof(struct ct_key, proto) == 36, "ct_key.proto offset");

_Static_assert(sizeof(struct ct_entry) == 112, "ct_entry must be 112 B");
_Static_assert(offsetof(struct ct_entry, policy_gen) == 24, "ct_entry.policy_gen offset");
_Static_assert(offsetof(struct ct_entry, rule_idx) == 28, "ct_entry.rule_idx offset");
_Static_assert(offsetof(struct ct_entry, nat_addr) == 32, "ct_entry.nat_addr offset");
_Static_assert(offsetof(struct ct_entry, in_if) == 54, "ct_entry.in_if offset");
_Static_assert(offsetof(struct ct_entry, peer) == 56, "ct_entry.peer offset");
_Static_assert(offsetof(struct ct_entry, tcp_ack) == 96, "ct_entry.tcp_ack offset");
_Static_assert(offsetof(struct ct_entry, out_if) == 104, "ct_entry.out_if offset");
_Static_assert(sizeof(struct ct_pending_entry) == 120, "ct_pending_entry must be 120 B");
_Static_assert(offsetof(struct ct_pending_entry, srv_isn) == 112, "ct_pending_entry.srv_isn offset");

_Static_assert(sizeof(struct flow_event) == 80, "flow_event must be 80 B");
_Static_assert(offsetof(struct flow_event, policy_gen) == 8, "flow_event.policy_gen offset");
_Static_assert(offsetof(struct flow_event, ruleset_id) == 12, "flow_event.ruleset_id offset");
_Static_assert(offsetof(struct flow_event, rule_idx) == 14, "flow_event.rule_idx offset");
_Static_assert(offsetof(struct flow_event, saddr) == 24, "flow_event.saddr offset");
_Static_assert(offsetof(struct flow_event, packets) == 64, "flow_event.packets offset");

_Static_assert(sizeof(struct if_logical_key) == 8, "if_logical_key must be 8 B");
_Static_assert(sizeof(struct local_addr_key) == 16, "local_addr_key must be 16 B");
_Static_assert(sizeof(struct local_in_cfg) == 12, "local_in_cfg must be 12 B");
_Static_assert(sizeof(struct ruleset_key) == 4, "ruleset_key must be 4 B");
_Static_assert(sizeof(struct lpm_policy_key) == 24, "lpm_policy_key must be 24 B");
_Static_assert(sizeof(struct ruleset_meta_val) == 12, "ruleset_meta_val must be 12 B");
_Static_assert(sizeof(struct rule_name_key) == 4, "rule_name_key must be 4 B");
_Static_assert(sizeof(struct rule_name_val) == 128, "rule_name_val must be 128 B");
_Static_assert(sizeof(struct frag_v4_key) == 36, "frag_v4_key must be 36 B");
_Static_assert(sizeof(struct dnat_cand_key) == 22, "dnat_cand_key must be 22 B");
_Static_assert(sizeof(struct dnat_cand_val) == 24, "dnat_cand_val must be 24 B");
_Static_assert(sizeof(struct blocklist_key) == 20, "blocklist_key must be 20 B");
_Static_assert(sizeof(struct counter_val) == 16, "counter_val must be 16 B");
_Static_assert(sizeof(struct gen_ctl_val) == 4, "gen_ctl_val must be 4 B");
_Static_assert(sizeof(struct gen_header_val) == 40, "gen_header_val must be 40 B");
_Static_assert(sizeof(struct ev_rl_val) == 16, "ev_rl_val must be 16 B");
_Static_assert(sizeof(struct ct_timeouts_val) == 48, "ct_timeouts_val must be 48 B");

#endif // SONGBIRD_TYPES_H
