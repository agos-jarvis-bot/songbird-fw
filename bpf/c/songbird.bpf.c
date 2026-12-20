// SPDX-License-Identifier: Apache-2.0
// Minimal M2-01 stub programs for Songbird's XDP and TC hooks.
// Replaced incrementally by parser (M2-02), classifier (M2-03),
// conntrack/events (M2-04), local-in (M2-06) and NAT (M4).

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "maps.h"
#include "parser.h"

// Force BTF emission for wire types referenced by bpf2go -type flags.
const struct sb_meta          *_unused_sb_meta          __attribute__((unused));
const struct bitmap           *_unused_bitmap           __attribute__((unused));
const struct ct_key           *_unused_ct_key           __attribute__((unused));
const struct ct_entry         *_unused_ct_entry         __attribute__((unused));
const struct flow_event       *_unused_flow_event       __attribute__((unused));
const struct if_logical_key   *_unused_if_logical_key   __attribute__((unused));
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

SEC("xdp")
int sb_xdp_entry(struct xdp_md *ctx) {
    struct sb_parsed_pkt pkt;
    enum sb_parse_action act = sb_parse_xdp(ctx, &pkt);
    if (act == SB_PARSE_DROP) {
        __u32 reason = (__u32)pkt.drop_reason;
        __u64 *cnt = bpf_map_lookup_elem(&counters_drop, &reason);
        if (cnt) {
            (*cnt)++;
        }
        return XDP_DROP;
    }
    if (act == SB_PARSE_PASSTHROUGH) {
        return XDP_PASS;
    }

    __u32 key = 0;
    struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &key);
    if (!ctl) {
        return XDP_PASS;
    }
    return XDP_PASS;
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
