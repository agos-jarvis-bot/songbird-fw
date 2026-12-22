// SPDX-License-Identifier: Apache-2.0
// Ring-buffer flow event emission with per-CPU token-bucket rate limiting
// (M2-04, DD §9, R-026, R-026.1).

#ifndef SONGBIRD_EVENTS_H
#define SONGBIRD_EVENTS_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "maps.h"

#define SB_EV_BURST (EV_TOKENS_PER_SEC * 4ULL)

static __always_inline void sb_inc_misc(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&counters_misc, &idx);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline void sb_inc_drop(__u32 reason) {
    __u64 *cnt = bpf_map_lookup_elem(&counters_drop, &reason);
    if (cnt) {
        (*cnt)++;
    }
}

// Per-CPU token bucket: refill EV_TOKENS_PER_SEC/sec up to 4x burst.
// Returns 1 if a token was consumed, 0 if rate-limited (increments events_lost).
static __always_inline int sb_ev_take_token(__u64 now_ns) {
    __u32 zero = 0;
    struct ev_rl_val *rl = bpf_map_lookup_elem(&ev_rl, &zero);
    if (!rl) {
        return 1;
    }
    if (rl->last_refill_ns == 0) {
        rl->tokens = SB_EV_BURST;
        rl->last_refill_ns = now_ns;
    } else if (now_ns > rl->last_refill_ns) {
        __u64 elapsed = now_ns - rl->last_refill_ns;
        __u64 add = (elapsed * EV_TOKENS_PER_SEC) / 1000000000ULL;
        if (add > 0) {
            rl->tokens += add;
            if (rl->tokens > SB_EV_BURST) {
                rl->tokens = SB_EV_BURST;
            }
            rl->last_refill_ns = now_ns;
        }
    }
    if (rl->tokens == 0) {
        sb_inc_misc(SB_MISC_EVENTS_LOST);
        return 0;
    }
    rl->tokens--;
    return 1;
}

struct sb_ev_args {
    __u32 policy_gen;
    __u16 ruleset_id;
    __u16 rule_idx;
    __u16 in_if;
    __u16 reason;
    __u8  kind;
    __u8  pad[3];
};

static __noinline void sb_emit_event_raw(const struct sb_ev_args *a,
                                         const struct ct_key *tuple,
                                         __u64 packets,
                                         __u64 bytes) {
    if (!a || !tuple) {
        return;
    }
    __u64 now = bpf_ktime_get_ns();
    if (!sb_ev_take_token(now)) {
        return;
    }
    struct flow_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        sb_inc_misc(SB_MISC_EVENTS_LOST);
        return;
    }
    ev->ts_ns = now;
    ev->policy_gen = a->policy_gen;
    ev->ruleset_id = a->ruleset_id;
    ev->rule_idx = a->rule_idx;
    ev->in_if = a->in_if;
    ev->reason = a->reason;
    ev->kind = a->kind;
    ev->proto = tuple->proto;
    ev->pad0[0] = 0;
    ev->pad0[1] = 0;
    __builtin_memcpy(ev->saddr, tuple->saddr, 16);
    __builtin_memcpy(ev->daddr, tuple->daddr, 16);
    ev->sport = tuple->sport;
    ev->dport = tuple->dport;
    ev->pad1[0] = 0; ev->pad1[1] = 0; ev->pad1[2] = 0; ev->pad1[3] = 0;
    ev->packets = packets;
    ev->bytes = bytes;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline void sb_emit_event(__u8 kind,
                                          __u32 policy_gen,
                                          __u16 ruleset_id,
                                          __u16 rule_idx,
                                          __u16 in_if,
                                          __u16 reason,
                                          const struct ct_key *tuple) {
    struct sb_ev_args a = {
        .policy_gen = policy_gen,
        .ruleset_id = ruleset_id,
        .rule_idx = rule_idx,
        .in_if = in_if,
        .reason = reason,
        .kind = kind,
    };
    sb_emit_event_raw(&a, tuple, 0, 0);
}

static __always_inline void sb_emit_flow_end(__u32 policy_gen,
                                             __u16 ruleset_id,
                                             __u16 rule_idx,
                                             __u16 in_if,
                                             __u16 reason,
                                             const struct ct_key *tuple,
                                             __u64 packets,
                                             __u64 bytes) {
    struct sb_ev_args a = {
        .policy_gen = policy_gen,
        .ruleset_id = ruleset_id,
        .rule_idx = rule_idx,
        .in_if = in_if,
        .reason = reason,
        .kind = SB_EVENT_FLOW_END,
    };
    sb_emit_event_raw(&a, tuple, packets, bytes);
}

#endif // SONGBIRD_EVENTS_H
