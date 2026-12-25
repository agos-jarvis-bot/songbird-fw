// SPDX-License-Identifier: Apache-2.0
// Test-only BPF harness for suite S4 (L1-CT): parses a packet with sb_parse_xdp
// and runs the full sb_ct_process pipeline (conntrack FSM, ct_pending, RELATED,
// policy_gen re-classification, ringbuf events + rate limiting) using logical
// (in_if, out_if, src_if) supplied via a 1-entry test_ifs map.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "parser.h"

struct sb_test_ifs {
    __u16 in_if;
    __u16 out_if;
    __u16 src_if;  // Interface the source is behind; 0 = in_if
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sb_test_ifs);
} test_ifs SEC(".maps");

// Stub of fib.h: BPF_PROG_TEST_RUN has no routes.
static __always_inline __u16 sb_source_if(struct xdp_md *ctx, const struct sb_parsed_pkt *pkt) {
    (void)ctx;
    (void)pkt;
    __u32 zero = 0;
    struct sb_test_ifs *ifs = bpf_map_lookup_elem(&test_ifs, &zero);
    if (!ifs) {
        return 0;
    }
    return ifs->src_if ? ifs->src_if : ifs->in_if;
}

#include "conntrack.h"

const struct sb_test_ifs      *_unused_sb_test_ifs      __attribute__((unused));
const struct bitmap           *_unused_bitmap           __attribute__((unused));
const struct ruleset_key      *_unused_ruleset_key      __attribute__((unused));
const struct lpm_policy_key   *_unused_lpm_policy_key   __attribute__((unused));
const struct gen_ctl_val      *_unused_gen_ctl_val      __attribute__((unused));
const struct ct_key           *_unused_ct_key           __attribute__((unused));
const struct ct_entry         *_unused_ct_entry         __attribute__((unused));
const struct ct_pending_entry *_unused_ct_pending_entry __attribute__((unused));
const struct flow_event       *_unused_flow_event       __attribute__((unused));
const struct ev_rl_val        *_unused_ev_rl_val        __attribute__((unused));
const struct ct_timeouts_val  *_unused_ct_timeouts_val  __attribute__((unused));
const struct ruleset_meta_val *_unused_ruleset_meta_val __attribute__((unused));
const struct rule_name_key    *_unused_rule_name_key    __attribute__((unused));
const struct rule_name_val    *_unused_rule_name_val    __attribute__((unused));
const struct dnat_cand_key    *_unused_dnat_cand_key    __attribute__((unused));
const struct dnat_cand_val    *_unused_dnat_cand_val    __attribute__((unused));
const struct blocklist_key    *_unused_blocklist_key    __attribute__((unused));
const struct counter_val      *_unused_counter_val      __attribute__((unused));
const struct frag_v4_key      *_unused_frag_v4_key      __attribute__((unused));
const struct if_logical_key   *_unused_if_logical_key   __attribute__((unused));
const struct local_addr_key   *_unused_local_addr_key   __attribute__((unused));
const struct local_in_cfg     *_unused_local_in_cfg     __attribute__((unused));
const struct gen_header_val   *_unused_gen_header_val   __attribute__((unused));

SEC("xdp")
int sb_ct_harness(struct xdp_md *ctx) {
    struct sb_parsed_pkt pkt;
    enum sb_parse_action act = sb_parse_xdp(ctx, &pkt);
    if (act == SB_PARSE_DROP) {
        sb_inc_drop(pkt.drop_reason);
        return XDP_DROP;
    }
    if (act == SB_PARSE_PASSTHROUGH) {
        return XDP_PASS;
    }

    __u32 zero = 0;
    struct sb_test_ifs *ifs = bpf_map_lookup_elem(&test_ifs, &zero);
    if (!ifs) {
        return XDP_DROP;
    }
    return sb_ct_process(ctx, &pkt, ifs->in_if, ifs->out_if);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
