// SPDX-License-Identifier: Apache-2.0
// Songbird eBPF XDP forwarding pipeline and TC hook stubs (M2; NAT in M4).
// XDP entry runs parser (M2-02), anti-spoof (#22), DHCP/fragment checks
// (ADR-0005, dataplane.md §5), local-in (M2-06), FIB lookup, conntrack,
// bit-vector classifier and events (M2-03, M2-04).

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "maps.h"
#include "parser.h"
#include "conntrack.h"
#include "local_in.h"

#ifndef AF_INET
#define AF_INET 2
#endif

// Force BTF emission for wire types referenced by bpf2go -type flags.
const struct sb_meta          *_unused_sb_meta          __attribute__((unused));
const struct bitmap           *_unused_bitmap           __attribute__((unused));
const struct ct_key           *_unused_ct_key           __attribute__((unused));
const struct ct_entry         *_unused_ct_entry         __attribute__((unused));
const struct ct_pending_entry *_unused_ct_pending_entry __attribute__((unused));
const struct flow_event       *_unused_flow_event       __attribute__((unused));
const struct if_logical_key   *_unused_if_logical_key   __attribute__((unused));
const struct local_addr_key   *_unused_local_addr_key   __attribute__((unused));
const struct local_in_cfg     *_unused_local_in_cfg     __attribute__((unused));
const struct ruleset_key      *_unused_ruleset_key      __attribute__((unused));
const struct lpm_policy_key   *_unused_lpm_policy_key   __attribute__((unused));
const struct ruleset_meta_val *_unused_ruleset_meta_val __attribute__((unused));
const struct rule_name_key    *_unused_rule_name_key    __attribute__((unused));
const struct rule_name_val    *_unused_rule_name_val    __attribute__((unused));
const struct frag_v4_key      *_unused_frag_v4_key      __attribute__((unused));
const struct dnat_cand_key    *_unused_dnat_cand_key    __attribute__((unused));
const struct dnat_cand_val    *_unused_dnat_cand_val    __attribute__((unused));
const struct blocklist_key    *_unused_blocklist_key    __attribute__((unused));
const struct counter_val      *_unused_counter_val      __attribute__((unused));
const struct gen_ctl_val      *_unused_gen_ctl_val      __attribute__((unused));
const struct gen_header_val   *_unused_gen_header_val   __attribute__((unused));
const struct ev_rl_val        *_unused_ev_rl_val        __attribute__((unused));
const struct ct_timeouts_val  *_unused_ct_timeouts_val  __attribute__((unused));
const enum drop_reason        *_unused_drop_reason      __attribute__((unused));

// Resolve egress logical Interface via kernel FIB in its own stack frame so
// struct bpf_fib_lookup (64 B) does not overlap with sb_ct_process's stack.
// Returns logical_if (>0), 0 to XDP_PASS (kernel handles unreachable/local),
// or 0xFFFF to XDP_DROP (no managed egress interface).
static __noinline __u16 sb_fib_out_if(struct xdp_md *ctx,
                                      const struct sb_parsed_pkt *pkt) {
    if (!ctx || !pkt) {
        return 0;
    }
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.l4_protocol = pkt->proto;
    fib.sport = pkt->sport;
    fib.dport = pkt->dport;
    fib.ifindex = ctx->ingress_ifindex;
    __builtin_memcpy(&fib.ipv4_src, &pkt->saddr[12], 4);
    __builtin_memcpy(&fib.ipv4_dst, &pkt->daddr[12], 4);

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {
        return 0;
    }

    struct if_logical_key out_lk = {
        .phys_ifindex = fib.ifindex,
        .vlan_id = 0,
        .pad = 0,
    };
    __u16 *out_if_ptr = bpf_map_lookup_elem(&if_logical, &out_lk);
    if (!out_if_ptr) {
        return 0xFFFF;
    }
    return *out_if_ptr;
}

static __noinline void sb_drop_pkt_event(__u16 in_if,
                                         __u16 reason,
                                         const struct sb_parsed_pkt *pkt) {
    sb_inc_drop(reason);
    if (!pkt) {
        return;
    }
    __u32 zero = 0;
    __u32 gen_seq = 0;
    struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &zero);
    if (ctl) {
        gen_seq = ctl->gen_seq;
    }
    struct ct_key key = {};
    __builtin_memcpy(key.saddr, pkt->saddr, 16);
    __builtin_memcpy(key.daddr, pkt->daddr, 16);
    key.sport = pkt->sport;
    key.dport = pkt->dport;
    key.proto = pkt->proto;
    sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, reason, &key);
}

SEC("xdp")
int sb_xdp_entry(struct xdp_md *ctx) {
    struct sb_parsed_pkt pkt;
    enum sb_parse_action act = sb_parse_xdp(ctx, &pkt);
    if (act == SB_PARSE_DROP) {
        sb_drop_pkt_event(0, pkt.drop_reason, &pkt);
        return XDP_DROP;
    }
    if (act == SB_PARSE_PASSTHROUGH) {
        return XDP_PASS;
    }

    // Resolve ingress logical Interface from (phys_ifindex, outermost vlan_id).
    struct if_logical_key in_lk = {
        .phys_ifindex = ctx->ingress_ifindex,
        .vlan_id = (pkt.vlan_count > 0) ? pkt.vlan_ids[0] : 0,
        .pad = 0,
    };
    __u16 *in_if_ptr = bpf_map_lookup_elem(&if_logical, &in_lk);

    // Non-initial IPv4 fragments (ADR-0005, R-053): allow local reassembly
    // when addressed to an address owned by the ingress Interface; drop all
    // forwarded fragments and cross-interface fragments.
    if (pkt.flags & SB_PKT_F_NON_FIRST_FRAG) {
        struct local_addr_key fak;
        __builtin_memcpy(fak.addr, pkt.daddr, 16);
        __u16 *fowner = bpf_map_lookup_elem(&local_addrs, &fak);
        if (fowner && in_if_ptr && *fowner == *in_if_ptr) {
            return XDP_PASS;
        }
        sb_drop_pkt_event(in_if_ptr ? *in_if_ptr : 0, SB_DROP_FRAGMENT_DROPPED, &pkt);
        return XDP_DROP;
    }

    if (!in_if_ptr) {
        // Unpopulated if_logical (e.g. L1 parser unit test): pass.
        return XDP_PASS;
    }
    __u16 in_if = *in_if_ptr;

    // Anti-spoof invariant (#22): drop incoming packets spoofing a firewall IP.
    // Reuses SB_DROP_BLOCKLIST while wire drop reasons 0..13 stay fixed (DD §10).
    struct local_addr_key ak;
    __builtin_memcpy(ak.addr, pkt.saddr, 16);
    if (bpf_map_lookup_elem(&local_addrs, &ak)) {
        sb_drop_pkt_event(in_if, SB_DROP_BLOCKLIST, &pkt);
        return XDP_DROP;
    }

    // DHCP (dataplane.md §5, DM-34): requests (dport 67) are admitted only on
    // Interfaces with dhcp_active; server replies (dport 68) pass until a
    // dedicated dhcp_client flag is added to local_in_cfg.
    if (pkt.flags & SB_PKT_F_DHCP) {
        if (bpf_ntohs(pkt.dport) == 67) {
            __u32 idx = (__u32)in_if;
            struct local_in_cfg *cfg = bpf_map_lookup_elem(&local_in_map, &idx);
            if (cfg && cfg->dhcp_active) {
                return XDP_PASS;
            }
            sb_drop_pkt_event(in_if, SB_DROP_LOCAL_IN_DENIED, &pkt);
            return XDP_DROP;
        }
        return XDP_PASS;
    }

    // Local-in traffic (M2-06: strict owner rule + allowAccess + System Services).
    __builtin_memcpy(ak.addr, pkt.daddr, 16);
    __u16 *owner_ptr = bpf_map_lookup_elem(&local_addrs, &ak);
    if (owner_ptr) {
        return sb_check_local_in(in_if, *owner_ptr, &pkt);
    }

    __u16 out_if = sb_fib_out_if(ctx, &pkt);
    if (out_if == 0) {
        return XDP_PASS;
    }
    if (out_if == 0xFFFF) {
        sb_drop_pkt_event(in_if, SB_DROP_NO_RULESET, &pkt);
        return XDP_DROP;
    }

    return sb_ct_process(ctx, &pkt, in_if, out_if);
}

SEC("tc")
int sb_tc_in(struct __sk_buff *skb) {
    (void)skb;
    return TC_ACT_OK;
}

SEC("tc")
int sb_tc_egress(struct __sk_buff *skb) {
    (void)skb;
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
