// SPDX-License-Identifier: Apache-2.0
// Test-only BPF harness for suite S3 (L1-CLASS): runs sb_classify_tuple in
// batches of up to 1024 packets per BPF_PROG_TEST_RUN via bpf_loop, enabling
// >= 1,000,000 real kernel eBPF classifications against the Go reference
// classifier in under 1 second on CI-bpf (R-014.4, Test Plan §6 S3).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "classifier.h"

#define SB_CLASS_BATCH_MAX 1024

const struct sb_class_input  *_unused_sb_class_input  __attribute__((unused));
const struct sb_class_result *_unused_sb_class_result __attribute__((unused));
const struct bitmap          *_unused_bitmap          __attribute__((unused));
const struct ruleset_key     *_unused_ruleset_key     __attribute__((unused));
const struct lpm_policy_key  *_unused_lpm_policy_key  __attribute__((unused));
const struct gen_ctl_val     *_unused_gen_ctl_val     __attribute__((unused));
const struct ruleset_meta_val *_unused_ruleset_meta_val __attribute__((unused));
const struct rule_name_key   *_unused_rule_name_key   __attribute__((unused));
const struct rule_name_val   *_unused_rule_name_val   __attribute__((unused));
const struct dnat_cand_key   *_unused_dnat_cand_key   __attribute__((unused));
const struct dnat_cand_val   *_unused_dnat_cand_val   __attribute__((unused));
const struct blocklist_key   *_unused_blocklist_key   __attribute__((unused));
const struct counter_val     *_unused_counter_val     __attribute__((unused));
const struct ct_key          *_unused_ct_key          __attribute__((unused));
const struct ct_entry        *_unused_ct_entry        __attribute__((unused));
const struct frag_v4_key     *_unused_frag_v4_key     __attribute__((unused));
const struct if_logical_key  *_unused_if_logical_key  __attribute__((unused));
const struct local_addr_key  *_unused_local_addr_key  __attribute__((unused));
const struct local_in_cfg    *_unused_local_in_cfg    __attribute__((unused));
const struct gen_header_val  *_unused_gen_header_val  __attribute__((unused));
const struct ev_rl_val       *_unused_ev_rl_val       __attribute__((unused));
const struct ct_timeouts_val *_unused_ct_timeouts_val __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} batch_len SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SB_CLASS_BATCH_MAX);
    __type(key, __u32);
    __type(value, struct sb_class_input);
} batch_in SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SB_CLASS_BATCH_MAX);
    __type(key, __u32);
    __type(value, struct sb_class_result);
} batch_out SEC(".maps");

struct batch_ctx {
    __u32 slot;
};

static long sb_classify_cb(__u32 idx, void *data) {
    struct batch_ctx *bctx = data;
    struct sb_class_input *in = bpf_map_lookup_elem(&batch_in, &idx);
    struct sb_class_result *out = bpf_map_lookup_elem(&batch_out, &idx);
    if (!in || !out) {
        return 1;
    }
    sb_classify_tuple(bctx->slot, in, out);
    return 0;
}

SEC("xdp")
int sb_classify_batch(struct xdp_md *ctx) {
    (void)ctx;
    __u32 zero = 0;
    __u32 *n_ptr = bpf_map_lookup_elem(&batch_len, &zero);
    if (!n_ptr) {
        return XDP_ABORTED;
    }
    __u32 n = *n_ptr;
    if (n > SB_CLASS_BATCH_MAX) {
        n = SB_CLASS_BATCH_MAX;
    }

    __u32 slot = 0;
    struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &zero);
    if (ctl) {
        slot = ctl->active_gen & 1;
    }

    struct batch_ctx bctx = { .slot = slot };
    bpf_loop(n, sb_classify_cb, &bctx, 0);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
