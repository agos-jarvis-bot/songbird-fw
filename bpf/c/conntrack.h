// SPDX-License-Identifier: Apache-2.0
// Songbird own BPF conntrack state machine (M2-04, ADR-0003, ADR-0004, DD §6).
//
// Features:
//   - TCP FSM (SYN_SENT in ct_syn -> ESTABLISHED in ct_main on SYN-ACK -> FIN_WAIT/CLOSE)
//   - Separate ct_syn LRU map isolating ct_main under SYN flood
//   - UDP unidirectional (60s) -> bidirectional (180s on SEEN_REPLY)
//   - ICMP echo + ICMP error RELATED lookup (embedded inner header -> ct_main, R-045.1)
//   - Lazy timeouts (configurable via ct_timeouts map, R-045.2)
//   - Policy-change re-classification on active Flows via policy_gen (ADR-0004, R-054)

#ifndef SONGBIRD_CONNTRACK_H
#define SONGBIRD_CONNTRACK_H

#include <linux/bpf.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "types.h"
#include "maps.h"
#include "parser.h"
#include "classifier.h"
#include "events.h"

#define SB_TCP_FIN 0x01
#define SB_TCP_SYN 0x02
#define SB_TCP_RST 0x04
#define SB_TCP_ACK 0x10

static __always_inline __u64 sb_ct_tmo_ns(__u8 state, __u8 proto, __u8 flags) {
    __u32 zero = 0;
    struct ct_timeouts_val *cfg = bpf_map_lookup_elem(&ct_timeouts, &zero);
    if (proto == IPPROTO_TCP) {
        if (state == SB_CT_SYN_SENT || state == SB_CT_SYN_RECV) {
            return (cfg && cfg->tcp_hs_ns) ? cfg->tcp_hs_ns : SB_TMO_TCP_HS_NS;
        }
        if (state == SB_CT_FIN_WAIT || state == SB_CT_CLOSE) {
            return (cfg && cfg->tcp_close_ns) ? cfg->tcp_close_ns : SB_TMO_TCP_CLOSE_NS;
        }
        return (cfg && cfg->tcp_est_ns) ? cfg->tcp_est_ns : SB_TMO_TCP_EST_NS;
    }
    if (proto == IPPROTO_UDP) {
        if (flags & SB_CT_F_SEEN_REPLY) {
            return (cfg && cfg->udp_bi_ns) ? cfg->udp_bi_ns : SB_TMO_UDP_BI_NS;
        }
        return (cfg && cfg->udp_ns) ? cfg->udp_ns : SB_TMO_UDP_NS;
    }
    return (cfg && cfg->icmp_ns) ? cfg->icmp_ns : SB_TMO_ICMP_NS;
}

static __always_inline int sb_ct_expired(const struct ct_entry *e, __u64 now, __u8 proto) {
    if (now <= e->last_seen_ns) {
        return 0;
    }
    return (now - e->last_seen_ns) > sb_ct_tmo_ns(e->state, proto, e->flags);
}

static __always_inline void sb_ct_build_key(const struct sb_parsed_pkt *pkt, struct ct_key *k) {
    __builtin_memset(k, 0, sizeof(*k));
    __builtin_memcpy(k->saddr, pkt->saddr, 16);
    __builtin_memcpy(k->daddr, pkt->daddr, 16);
    k->sport = pkt->sport;
    k->dport = pkt->dport;
    k->proto = pkt->proto;
}

static __always_inline void sb_ct_build_reply(const struct ct_key *orig, struct ct_key *rep) {
    __builtin_memset(rep, 0, sizeof(*rep));
    __builtin_memcpy(rep->saddr, orig->daddr, 16);
    __builtin_memcpy(rep->daddr, orig->saddr, 16);
    rep->proto = orig->proto;
    if (orig->proto == IPPROTO_ICMP) {
        // ICMP Echo Request (type 8) -> Echo Reply (type 0).
        rep->sport = orig->sport;
        rep->dport = (bpf_ntohs(orig->dport) == 8) ? bpf_htons(0) : orig->dport;
    } else {
        rep->sport = orig->dport;
        rep->dport = orig->sport;
    }
}

// Parse an ICMP error (types 3, 11, 12) embedded IPv4+L4 header and check
// whether the referenced Flow is active in ct_main (R-045.1 RELATED).
static __noinline int sb_ct_check_icmp_related(struct xdp_md *ctx,
                                               const struct sb_parsed_pkt *pkt,
                                               __u64 now,
                                               __u64 pkt_len) {
    if (!ctx || !pkt) {
        return 0;
    }
    if (pkt->proto != IPPROTO_ICMP) {
        return 0;
    }
    if (pkt->icmp_type != 3 && pkt->icmp_type != 11 && pkt->icmp_type != 12) {
        return 0;
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Locate embedded IPv4 header: Eth(14) + VLANs(4*n) + PPPoE(8 if set) + outer IP(ihl*4) + outer ICMP(8).
    __u32 off = 14 + (__u32)pkt->vlan_count * 4;
    if (pkt->flags & SB_PKT_F_PPPOE) {
        off += 8;
    }
    off += (__u32)pkt->ihl * 4 + 8;
    if (off > 128) {
        return 0;
    }

    void *inner = data + off;
    struct iphdr *iip = inner;
    if ((void *)(iip + 1) > data_end) {
        return 0;
    }
    if (iip->version != 4 || iip->ihl < 5) {
        return 0;
    }
    // The error must go to the host that sent the embedded packet. Without this
    // check, anyone who knows one active Flow can send ICMP errors to any host
    // behind the firewall (CVE-2019-5598 in pf).
    __u32 outer_daddr;
    __builtin_memcpy(&outer_daddr, &pkt->daddr[12], sizeof(outer_daddr));
    if (iip->saddr != outer_daddr) {
        return 0;
    }
    __u32 ihl_bytes = (__u32)iip->ihl * 4;
    if (ihl_bytes > 60) {
        return 0;
    }
    void *il4 = inner + ihl_bytes;
    // RFC 792 guarantees at least 8 bytes of original L4 header.
    if (il4 + 8 > data_end) {
        return 0;
    }

    struct ct_key ikey = {};
    sb_ipv4_to_mapped(iip->saddr, ikey.saddr);
    sb_ipv4_to_mapped(iip->daddr, ikey.daddr);
    ikey.proto = iip->protocol;
    if (iip->protocol == IPPROTO_TCP || iip->protocol == IPPROTO_UDP) {
        __be16 *ports = il4;
        ikey.sport = ports[0];
        ikey.dport = ports[1];
    } else if (iip->protocol == IPPROTO_ICMP) {
        __u8 *ih = il4;
        ikey.dport = bpf_htons((__u16)ih[0]);
        if (ih[0] == 8 || ih[0] == 0) {
            __builtin_memcpy(&ikey.sport, il4 + 4, 2);
        } else {
            ikey.sport = bpf_htons((__u16)ih[1]);
        }
    }

    struct ct_entry *e = bpf_map_lookup_elem(&ct_main, &ikey);
    if (!e || sb_ct_expired(e, now, ikey.proto)) {
        return 0;
    }
    // Counted on the Flow, but last_seen_ns stays: only packets of the Flow itself
    // keep it alive.
    e->packets++;
    e->bytes += pkt_len;
    return 1;
}

struct sb_reclass_ctx {
    __u32 slot;
    __u32 gen_seq;
    __u16 in_if;
    __u16 out_if;
};

// Re-classify an active Flow after a Policy generation change (ADR-0004, R-054).
// Returns 1 if still accepted (entries updated), 0 if dropped (entries deleted).
static __noinline int sb_ct_reclassify(const struct sb_reclass_ctx *rc,
                                       const struct ct_key *cur_key,
                                       struct ct_entry *cur_entry) {
    if (!rc || !cur_key || !cur_entry) {
        return 0;
    }
    // Always re-classify using the ORIG tuple (DD §6) via pointer to save BPF stack.
    const struct ct_key *orig_key = (cur_entry->flags & SB_CT_F_REPLY) ? &cur_entry->peer : cur_key;
    __u16 orig_in = (cur_entry->flags & SB_CT_F_REPLY) ? rc->out_if : rc->in_if;
    __u16 orig_out = (cur_entry->flags & SB_CT_F_REPLY) ? rc->in_if : rc->out_if;

    struct sb_class_input cin = {};
    __builtin_memcpy(cin.saddr, orig_key->saddr, 16);
    __builtin_memcpy(cin.daddr, orig_key->daddr, 16);
    cin.in_if = orig_in;
    cin.out_if = orig_out;
    cin.proto = orig_key->proto;
    cin.dport = bpf_ntohs(orig_key->dport);

    struct sb_class_result cres;
    sb_classify_tuple(rc->slot, &cin, &cres);

    if (cres.action == SB_ACTION_ACCEPT) {
        cur_entry->policy_gen = rc->gen_seq;
        cur_entry->ruleset_id = cres.ruleset_id;
        cur_entry->rule_idx = cres.rule_idx;
        struct ct_entry *pe = bpf_map_lookup_elem(&ct_main, &cur_entry->peer);
        if (pe) {
            pe->policy_gen = rc->gen_seq;
            pe->ruleset_id = cres.ruleset_id;
            pe->rule_idx = cres.rule_idx;
        }
        return 1;
    }

    // No longer permitted -> emit FLOW_END(policy-change) with aggregated
    // counters and delete both entries (ADR-0004, R-054, dataplane.md §9).
    __u64 total_pkts = cur_entry->packets;
    __u64 total_bytes = cur_entry->bytes;
    struct ct_entry *pe = bpf_map_lookup_elem(&ct_main, &cur_entry->peer);
    if (pe) {
        total_pkts += pe->packets;
        total_bytes += pe->bytes;
    }
    sb_inc_drop(SB_DROP_POLICY_CHANGE);
    sb_emit_flow_end(rc->gen_seq, cres.ruleset_id, cres.rule_idx,
                     rc->in_if, SB_DROP_POLICY_CHANGE, cur_key,
                     total_pkts, total_bytes);
    bpf_map_delete_elem(&ct_main, &cur_entry->peer);
    bpf_map_delete_elem(&ct_main, cur_key);
    return 0;
}

// Main conntrack + classifier + event pipeline for parsed IPv4 packets.
static __noinline int sb_ct_reclassify_syn(const struct sb_reclass_ctx *rc,
                                          const struct ct_key *rep_key,
                                          struct ct_entry *se,
                                          struct sb_class_result *out_res) {
    if (!rc || !rep_key || !se || !out_res) {
        return 0;
    }
    struct sb_class_input scin = {};
    __builtin_memcpy(scin.saddr, se->peer.saddr, 16);
    __builtin_memcpy(scin.daddr, se->peer.daddr, 16);
    // rc->in_if is the SYN-ACK ingress (server side); swap for ORIG SYN direction.
    scin.in_if = rc->out_if;
    scin.out_if = rc->in_if;
    scin.proto = se->peer.proto;
    scin.dport = bpf_ntohs(se->peer.dport);
    sb_classify_tuple(rc->slot, &scin, out_res);
    if (out_res->action == SB_ACTION_ACCEPT) {
        return 1;
    }
    __u64 total_pkts = se->packets;
    __u64 total_bytes = se->bytes;
    sb_inc_drop(SB_DROP_POLICY_CHANGE);
    sb_emit_flow_end(rc->gen_seq, out_res->ruleset_id, out_res->rule_idx,
                     rc->in_if, SB_DROP_POLICY_CHANGE, rep_key,
                     total_pkts, total_bytes);
    bpf_map_delete_elem(&ct_syn, rep_key);
    return 0;
}

static __always_inline int sb_ct_process(struct xdp_md *ctx,
                                         const struct sb_parsed_pkt *pkt,
                                         __u16 in_if,
                                         __u16 out_if) {
    __u64 now = bpf_ktime_get_ns();
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);

    __u32 zero = 0;
    __u32 slot = 0;
    __u32 gen_seq = 0;
    struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &zero);
    if (ctl) {
        slot = ctl->active_gen & 1;
        gen_seq = ctl->gen_seq;
    }

    struct ct_key key;
    sb_ct_build_key(pkt, &key);

    // 1. Existing Flow in ct_main.
    struct ct_entry *e = bpf_map_lookup_elem(&ct_main, &key);
    if (e && !sb_ct_expired(e, now, key.proto)) {
        if (e->policy_gen != gen_seq) {
            struct sb_reclass_ctx rc = {
                .slot = slot,
                .gen_seq = gen_seq,
                .in_if = in_if,
                .out_if = out_if,
            };
            if (!sb_ct_reclassify(&rc, &key, e)) {
                return XDP_DROP;
            }
        }
        e->last_seen_ns = now;
        e->packets++;
        e->bytes += pkt_len;

        if (key.proto == IPPROTO_TCP) {
            if (pkt->tcp_flags & SB_TCP_RST) {
                e->state = SB_CT_CLOSE;
                struct ct_entry *pe = bpf_map_lookup_elem(&ct_main, &e->peer);
                if (pe) {
                    pe->state = SB_CT_CLOSE;
                }
            } else if (pkt->tcp_flags & SB_TCP_FIN) {
                // Mark this direction FIN_WAIT; move both to CLOSE only once
                // the peer has also sent FIN (ignores retransmitted FINs).
                if (e->state != SB_CT_CLOSE) {
                    struct ct_entry *pe = bpf_map_lookup_elem(&ct_main, &e->peer);
                    if (pe && pe->state == SB_CT_FIN_WAIT) {
                        e->state = SB_CT_CLOSE;
                        pe->state = SB_CT_CLOSE;
                    } else {
                        e->state = SB_CT_FIN_WAIT;
                    }
                }
            }
        } else if (key.proto == IPPROTO_UDP && (e->flags & SB_CT_F_REPLY)) {
            if (!(e->flags & SB_CT_F_SEEN_REPLY)) {
                e->flags |= SB_CT_F_SEEN_REPLY;
                struct ct_entry *pe = bpf_map_lookup_elem(&ct_main, &e->peer);
                if (pe) {
                    pe->flags |= SB_CT_F_SEEN_REPLY;
                }
            }
        }
        return XDP_PASS;
    }

    // Per-CPU scratch entry (avoids putting a 96-byte struct ct_entry on the 512-byte BPF stack).
    struct ct_entry *tmp_e = bpf_map_lookup_elem(&ct_scratch, &zero);
    if (!tmp_e) {
        return XDP_DROP;
    }

    // 2. Half-open TCP Flow in ct_syn: SYN-ACK reply promotes to ct_main.
    if (key.proto == IPPROTO_TCP) {
        struct ct_entry *se = bpf_map_lookup_elem(&ct_syn, &key);
        if (se && !sb_ct_expired(se, now, IPPROTO_TCP) &&
            (pkt->tcp_flags & (SB_TCP_SYN | SB_TCP_ACK)) == (SB_TCP_SYN | SB_TCP_ACK)) {
            __u32 eff_gen = se->policy_gen;
            __u16 eff_rs = se->ruleset_id;
            __u16 eff_idx = se->rule_idx;
            if (eff_gen != gen_seq) {
                // Policy changed while half-open: re-classify the ORIG SYN tuple (ADR-0004, R-054).
                struct sb_reclass_ctx rc = {
                    .slot = slot,
                    .gen_seq = gen_seq,
                    .in_if = in_if,
                    .out_if = out_if,
                };
                struct sb_class_result scres;
                if (!sb_ct_reclassify_syn(&rc, &key, se, &scres)) {
                    return XDP_DROP;
                }
                eff_gen = gen_seq;
                eff_rs = scres.ruleset_id;
                eff_idx = scres.rule_idx;
            }
            struct ct_key orig_key = se->peer;
            __builtin_memset(tmp_e, 0, sizeof(*tmp_e));
            tmp_e->last_seen_ns = now;
            tmp_e->packets = se->packets;
            tmp_e->bytes = se->bytes;
            tmp_e->policy_gen = eff_gen;
            tmp_e->rule_idx = eff_idx;
            tmp_e->ruleset_id = eff_rs;
            tmp_e->state = SB_CT_ESTABLISHED;
            tmp_e->flags = SB_CT_F_SEEN_REPLY;
            tmp_e->peer = key;
            bpf_map_update_elem(&ct_main, &orig_key, tmp_e, BPF_ANY);

            tmp_e->packets = 1;
            tmp_e->bytes = pkt_len;
            tmp_e->flags = SB_CT_F_REPLY | SB_CT_F_SEEN_REPLY;
            tmp_e->peer = orig_key;
            bpf_map_update_elem(&ct_main, &key, tmp_e, BPF_ANY);

            bpf_map_delete_elem(&ct_syn, &key);
            return XDP_PASS;
        }
    }

    // 3. ICMP error RELATED lookup (R-045.1, PMTUD).
    if (sb_ct_check_icmp_related(ctx, pkt, now, pkt_len)) {
        return XDP_PASS;
    }

    // 4. Non-SYN TCP packet without a CT entry is invalid (DD §6).
    if (key.proto == IPPROTO_TCP && (pkt->tcp_flags & (SB_TCP_SYN | SB_TCP_ACK)) != SB_TCP_SYN) {
        sb_inc_drop(SB_DROP_CT_INVALID);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_CT_INVALID, &key);
        return XDP_DROP;
    }

    // 5. New Flow: classify against active generation.
    struct sb_class_input cin = {};
    __builtin_memcpy(cin.saddr, pkt->saddr, 16);
    __builtin_memcpy(cin.daddr, pkt->daddr, 16);
    cin.in_if = in_if;
    cin.out_if = out_if;
    cin.proto = pkt->proto;
    cin.dport = bpf_ntohs(pkt->dport);

    struct sb_class_result cres;
    sb_classify_tuple(slot, &cin, &cres);

    if (cres.action != SB_ACTION_ACCEPT) {
        sb_inc_drop(cres.drop_reason);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, cres.ruleset_id, cres.rule_idx,
                      in_if, cres.drop_reason, &key);
        return XDP_DROP;
    }

    struct ct_key reply_key;
    sb_ct_build_reply(&key, &reply_key);

    __builtin_memset(tmp_e, 0, sizeof(*tmp_e));
    tmp_e->last_seen_ns = now;
    tmp_e->packets = 1;
    tmp_e->bytes = pkt_len;
    tmp_e->policy_gen = gen_seq;
    tmp_e->rule_idx = cres.rule_idx;
    tmp_e->ruleset_id = cres.ruleset_id;

    if (key.proto == IPPROTO_TCP) {
        // TCP SYN: insert into ct_syn ONLY (keyed by expected SYN-ACK reply tuple).
        tmp_e->state = SB_CT_SYN_SENT;
        tmp_e->flags = SB_CT_F_REPLY;
        tmp_e->peer = key;
        bpf_map_update_elem(&ct_syn, &reply_key, tmp_e, BPF_ANY);
    } else {
        // UDP / ICMP: insert both directions into ct_main.
        tmp_e->state = SB_CT_ESTABLISHED;
        tmp_e->flags = 0;
        tmp_e->peer = reply_key;
        bpf_map_update_elem(&ct_main, &key, tmp_e, BPF_ANY);

        tmp_e->packets = 0;
        tmp_e->bytes = 0;
        tmp_e->flags = SB_CT_F_REPLY;
        tmp_e->peer = key;
        bpf_map_update_elem(&ct_main, &reply_key, tmp_e, BPF_ANY);
    }

    sb_emit_event(SB_EVENT_FLOW_NEW, gen_seq, cres.ruleset_id, cres.rule_idx,
                  in_if, SB_DROP_NONE, &key);
    return XDP_PASS;
}

#endif // SONGBIRD_CONNTRACK_H
