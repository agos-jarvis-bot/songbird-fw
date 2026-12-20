// SPDX-License-Identifier: Apache-2.0
// Bit-vector Policy classifier with two-generation lookup (M2-03, DD §5, §7).
//
// Evaluates:
//   bm_src  = lpm_policy[{ruleset_id, dir=0, saddr}]
//   bm_dst  = lpm_policy[{ruleset_id, dir=1, daddr}]
//   class   = port_class_<proto>[dport] (or 0 for other protocols)
//   bm_svc  = svc_bitmap[ruleset_id * MAX_PORT_CLASSES + class]
//   allowed = ~dnat_mask[ruleset_id] | (is_dnat ? bit(dnat_rule_idx) : 0)
//   match   = bm_src & bm_dst & bm_svc & allowed
//   rule_idx = first_set_bit(match)

#ifndef SONGBIRD_CLASSIFIER_H
#define SONGBIRD_CLASSIFIER_H

#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "maps.h"

#define SB_ACTION_DROP   0
#define SB_ACTION_ACCEPT 1

struct sb_class_input {
    __u8  saddr[16];            //  0
    __u8  daddr[16];            // 16
    __u16 in_if;                // 32
    __u16 out_if;               // 34
    __u16 dport;                // 36  host byte order (or ICMP type 0..255)
    __u16 dnat_rule_idx;        // 38
    __u8  proto;                // 40
    __u8  is_dnat;              // 41
    __u8  pad[6];               // 42
};

_Static_assert(sizeof(struct sb_class_input) == 48, "sb_class_input must be 48 B");

struct sb_class_result {
    __u16 ruleset_id;           //  0
    __u16 rule_idx;             //  2
    __u16 drop_reason;          //  4
    __u8  action;               //  6  SB_ACTION_DROP / SB_ACTION_ACCEPT
    __u8  matched;              //  7  1 if a rule matched
};

_Static_assert(sizeof(struct sb_class_result) == 8, "sb_class_result must be 8 B");

// 64-entry de Bruijn trailing-zero table (DD §7).
static const __u8 sb_debruijn64[64] = {
     0,  1, 48,  2, 57, 49, 28,  3,
    61, 58, 50, 42, 38, 29, 17,  4,
    62, 55, 59, 36, 53, 51, 43, 22,
    45, 39, 33, 30, 24, 18, 12,  5,
    63, 47, 56, 27, 60, 41, 37, 16,
    54, 35, 52, 21, 44, 32, 23, 11,
    46, 26, 40, 15, 34, 20, 31, 10,
    25, 14, 19,  9, 13,  8,  7,  6,
};

static __always_inline __u32 sb_ctz64(__u64 v) {
    __u64 lsb = v & (~v + 1ULL);
    __u32 idx = (__u32)((lsb * 0x03f79d71b4cb0a89ULL) >> 58);
    return sb_debruijn64[idx & 63];
}

// Returns the lowest set bit index (0..1023), or 0xFFFF if bm is all zero.
// Marked __noinline so the BPF verifier checks it once as a subprogram rather
// than multiplying branch states across every caller path.
static __noinline __u16 sb_first_set_bit(const struct bitmap *bm) {
    if (!bm) {
        return 0xFFFF;
    }
#pragma unroll
    for (int i = 0; i < SB_BITMAP_WORDS; i++) {
        __u64 w = bm->w[i];
        if (w != 0) {
            return (__u16)(i * 64 + sb_ctz64(w));
        }
    }
    return 0xFFFF;
}

static __always_inline void sb_classify_tuple(__u32 slot,
                                              const struct sb_class_input *in,
                                              struct sb_class_result *out) {
    __builtin_memset(out, 0, sizeof(*out));
    out->action = SB_ACTION_DROP;

    slot &= 1;

    // 1. Resolve (in_if, out_if) -> ruleset_id inside the active generation.
    void *m_rulesets = bpf_map_lookup_elem(&gen_rulesets, &slot);
    if (!m_rulesets) {
        out->drop_reason = SB_DROP_NO_RULESET;
        return;
    }
    struct ruleset_key rs_key = {
        .in_if = in->in_if,
        .out_if = in->out_if,
    };
    __u16 *rs_id_ptr = bpf_map_lookup_elem(m_rulesets, &rs_key);
    if (!rs_id_ptr) {
        out->drop_reason = SB_DROP_NO_RULESET;
        return;
    }
    __u16 rs_id = *rs_id_ptr;
    __u32 rs_idx = (__u32)rs_id;
    out->ruleset_id = rs_id;

    // 2. LPM lookups for source (dir=0) and destination (dir=1).
    void *m_lpm = bpf_map_lookup_elem(&gen_lpm_policy, &slot);
    if (!m_lpm) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }
    struct lpm_policy_key k_src = {
        .prefixlen = 160, // 32 header bits + 128 address bits
        .ruleset_id = rs_id,
        .dir = 0,
        .pad = 0,
    };
    __builtin_memcpy(k_src.addr, in->saddr, 16);
    struct bitmap *bm_src = bpf_map_lookup_elem(m_lpm, &k_src);
    if (!bm_src) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }

    struct lpm_policy_key k_dst = {
        .prefixlen = 160,
        .ruleset_id = rs_id,
        .dir = 1,
        .pad = 0,
    };
    __builtin_memcpy(k_dst.addr, in->daddr, 16);
    struct bitmap *bm_dst = bpf_map_lookup_elem(m_lpm, &k_dst);
    if (!bm_dst) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }

    // 3. Port equivalence class lookup -> svc_bitmap.
    __u16 pclass = 0; // class 0 = non-TCP/UDP/ICMP protocols (ProtoAny only)
    __u32 port_key = (__u32)in->dport;
    if (in->proto == IPPROTO_TCP) {
        void *m_pt = bpf_map_lookup_elem(&gen_port_class_tcp, &slot);
        if (m_pt) {
            __u16 *pc = bpf_map_lookup_elem(m_pt, &port_key);
            if (pc) pclass = *pc;
        }
    } else if (in->proto == IPPROTO_UDP) {
        void *m_pu = bpf_map_lookup_elem(&gen_port_class_udp, &slot);
        if (m_pu) {
            __u16 *pc = bpf_map_lookup_elem(m_pu, &port_key);
            if (pc) pclass = *pc;
        }
    } else if (in->proto == IPPROTO_ICMP && port_key < 256) {
        void *m_pi = bpf_map_lookup_elem(&gen_port_class_icmp, &slot);
        if (m_pi) {
            __u16 *pc = bpf_map_lookup_elem(m_pi, &port_key);
            if (pc) pclass = *pc;
        }
    }

    void *m_svc = bpf_map_lookup_elem(&gen_svc_bitmap, &slot);
    if (!m_svc) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }
    __u32 svc_key = rs_idx * MAX_PORT_CLASSES + (__u32)pclass;
    struct bitmap *bm_svc = bpf_map_lookup_elem(m_svc, &svc_key);
    if (!bm_svc) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }

    // 4. DNAT mask (ADR-0021): dnat Policies match only what they translated.
    // Branchless 16-word loop keeps BPF verifier complexity O(1) across clang versions.
    void *m_dnat = bpf_map_lookup_elem(&gen_dnat_mask, &slot);
    if (!m_dnat) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }
    struct bitmap *bm_dnat = bpf_map_lookup_elem(m_dnat, &rs_idx);
    if (!bm_dnat) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }

    struct bitmap match;
#pragma unroll
    for (int i = 0; i < SB_BITMAP_WORDS; i++) {
        match.w[i] = bm_src->w[i] & bm_dst->w[i] & bm_svc->w[i] & ~bm_dnat->w[i];
    }
    if (in->is_dnat) {
        __u32 dw = (__u32)(in->dnat_rule_idx >> 6);
        if (dw < SB_BITMAP_WORDS) {
            __u64 bit = 1ULL << (in->dnat_rule_idx & 63);
            match.w[dw] |= bm_src->w[dw] & bm_dst->w[dw] & bm_svc->w[dw] & bit;
        }
    }

    // 5. First-match semantics (R-014.4).
    __u16 rule_idx = sb_first_set_bit(&match);
    if (rule_idx == 0xFFFF) {
        out->drop_reason = SB_DROP_DEFAULT_DENY;
        return;
    }

    out->matched = 1;
    out->rule_idx = rule_idx;

    void *m_act = bpf_map_lookup_elem(&gen_rule_action, &slot);
    struct bitmap *bm_act = m_act ? bpf_map_lookup_elem(m_act, &rs_idx) : NULL;
    if (bm_act) {
        __u32 w = (__u32)(rule_idx >> 6);
        if (w < SB_BITMAP_WORDS && (bm_act->w[w] & (1ULL << (rule_idx & 63)))) {
            out->action = SB_ACTION_ACCEPT;
            out->drop_reason = SB_DROP_NONE;
            return;
        }
    }
    out->action = SB_ACTION_DROP;
    out->drop_reason = SB_DROP_POLICY_DROP;
}

#endif // SONGBIRD_CLASSIFIER_H
