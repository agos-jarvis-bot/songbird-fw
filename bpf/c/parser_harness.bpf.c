// SPDX-License-Identifier: Apache-2.0
// Test-only BPF program for suite S2 (L1-PARSE): runs sb_parse_xdp and stores
// the full struct sb_parsed_pkt in a 1-entry ARRAY map so Go tests can assert
// every parsed field (128-bit addresses, VLAN IDs, PPPoE, L4 ports, drop reason)
// without adding test maps to the production songbird.bpf.c object.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "parser.h"

const struct sb_parsed_pkt *_unused_sb_parsed_pkt __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sb_parsed_pkt);
} last_parsed SEC(".maps");

SEC("xdp")
int sb_parse_harness(struct xdp_md *ctx) {
    struct sb_parsed_pkt pkt;
    enum sb_parse_action act = sb_parse_xdp(ctx, &pkt);

    __u32 key = 0;
    bpf_map_update_elem(&last_parsed, &key, &pkt, BPF_ANY);

    if (act == SB_PARSE_DROP || (pkt.flags & SB_PKT_F_NON_FIRST_FRAG)) {
        return XDP_DROP;
    }
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
