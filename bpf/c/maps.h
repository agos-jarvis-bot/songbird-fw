// SPDX-License-Identifier: Apache-2.0
// BPF map inventory for the Songbird data plane (detailed-design/data-plane.md §2).
//
// Two-generation maps (marked GEN in §2, including `rulesets` per the M2-01
// decision) are represented as 2-slot BPF_MAP_TYPE_ARRAY_OF_MAPS outer maps
// indexed by `slot` (0 or 1). Each outer map carries its inner map template
// with the exact declared type, key size, value size and max_entries.

#ifndef SONGBIRD_MAPS_H
#define SONGBIRD_MAPS_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "types.h"

// ---- Non-GEN maps (persist across generations) ----

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_IF_LOGICAL);
    __type(key, struct if_logical_key);
    __type(value, __u16);
} if_logical SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_IF_LOGICAL);
    __type(key, struct local_addr_key);
    __type(value, __u16);
} local_addrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_IF_LOGICAL);
    __type(key, __u32);
    __type(value, struct local_in_cfg);
} local_in_map SEC(".maps");

struct {
    // Not LRU: a full table must not evict connections in use (ADR-0023).
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CT);
    __type(key, struct ct_key);
    __type(value, struct ct_entry);
} ct_main SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_CT_PENDING);
    __type(key, struct ct_key);
    __type(value, struct ct_pending_entry);
} ct_pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_FRAG_V4);
    __type(key, struct frag_v4_key);
    __type(value, __u8);
} frag_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_SNAT_REV);
    __type(key, struct ct_key);
    __type(value, struct ct_key);
} snat_rev SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_COUNTERS_DROP);
    __type(key, __u32);
    __type(value, __u64);
} counters_drop SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_COUNTERS_MISC);
    __type(key, __u32);
    __type(value, __u64);
} counters_misc SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ev_rl_val);
} ev_rl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ct_timeouts_val);
} ct_timeouts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ct_pending_entry);
} ct_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct gen_ctl_val);
} gen_ctl SEC(".maps");

// Number of the active generation. Read it once per packet and take the slot from
// that value: a Flow with policy_gen == gen_seq was then always classified by the
// Policies of gen_seq (ADR-0004), also when they change while the packet is here.
static __always_inline __u32 sb_gen_seq(void) {
    __u32 zero = 0;
    const struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &zero);
    return ctl ? *(const volatile __u32 *)&ctl->gen_seq : 0;
}

static __always_inline __u32 sb_gen_slot(__u32 gen_seq) {
    return gen_seq & 1;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, struct gen_header_val);
} gen_header SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, MAX_TAIL_CALLS);
    __type(key, __u32);
    __type(value, __u32);
} tail_calls SEC(".maps");

// ---- GEN maps (2-slot ARRAY_OF_MAPS, slot = gen_seq & 1) ----

struct rulesets_inner {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_RULESETS);
    __type(key, struct ruleset_key);
    __type(value, __u16);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct rulesets_inner);
} gen_rulesets SEC(".maps");

struct lpm_policy_inner {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_LPM_POLICY);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_policy_key);
    __type(value, struct bitmap);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct lpm_policy_inner);
} gen_lpm_policy SEC(".maps");

struct port_class_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_PORT_ENTRIES);
    __type(key, __u32);
    __type(value, __u16);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct port_class_inner);
} gen_port_class_tcp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct port_class_inner);
} gen_port_class_udp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct port_class_inner);
} gen_port_class_sctp SEC(".maps");

// Index: type << 8 | code.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct port_class_inner);
} gen_port_class_icmp SEC(".maps");

// Every other protocol. Index: IP protocol number.
struct proto_class_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u16);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct proto_class_inner);
} gen_proto_class SEC(".maps");

struct rule_action_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_RULESETS);
    __type(key, __u32);
    __type(value, struct bitmap);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct rule_action_inner);
} gen_rule_action SEC(".maps");

struct svc_bitmap_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_RULESETS * MAX_PORT_CLASSES);
    __type(key, __u32);
    __type(value, struct bitmap);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct svc_bitmap_inner);
} gen_svc_bitmap SEC(".maps");

struct ruleset_meta_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_RULESETS);
    __type(key, __u32);
    __type(value, struct ruleset_meta_val);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct ruleset_meta_inner);
} gen_ruleset_meta SEC(".maps");

struct rule_names_inner {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_EFFECTIVE_POLICIES);
    __type(key, struct rule_name_key);
    __type(value, struct rule_name_val);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct rule_names_inner);
} gen_rule_names SEC(".maps");

struct dnat_candidates_inner {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_DNAT);
    __type(key, struct dnat_cand_key);
    __type(value, struct dnat_cand_val);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct dnat_candidates_inner);
} gen_dnat_candidates SEC(".maps");

struct dnat_mask_inner {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_RULESETS);
    __type(key, __u32);
    __type(value, struct bitmap);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct dnat_mask_inner);
} gen_dnat_mask SEC(".maps");

struct blocklist_inner {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_BLOCKLIST);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct blocklist_key);
    __type(value, __u8);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct blocklist_inner);
} gen_blocklist SEC(".maps");

struct counters_rule_inner {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_EFFECTIVE_POLICIES);
    __type(key, __u32);
    __type(value, struct counter_val);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 2);
    __type(key, __u32);
    __array(values, struct counters_rule_inner);
} gen_counters_rule SEC(".maps");

#endif // SONGBIRD_MAPS_H
