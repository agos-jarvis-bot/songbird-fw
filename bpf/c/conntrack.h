// SPDX-License-Identifier: Apache-2.0
// Songbird own BPF conntrack state machine (M2-04, ADR-0003, ADR-0004, DD §6).
//
// Features:
//   - Every new Flow starts in ct_pending and moves to ct_main only when its
//     originator answers the other side (ADR-0022), so a flood of spoofed
//     packets cannot fill it. ct_main never evicts: if it is full, a new Flow
//     works from ct_pending until there is room (ADR-0023)
//   - TCP FSM (SYN_SENT, SYN_RECV in ct_pending -> ESTABLISHED in ct_main -> FIN_WAIT/CLOSE)
//   - UDP unidirectional (60s) -> bidirectional (180s on SEEN_REPLY)
//   - ICMP echo + ICMP error RELATED lookup (embedded inner header, R-045.1)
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

#define SB_EEXIST 17  // errno.h of the C library is not available here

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
    if (proto != IPPROTO_ICMP) {  // UDP, and protocols without states of their own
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

// Entry of key in ct_pending (pending != 0) or in ct_main.
static __always_inline struct ct_entry *sb_ct_lookup(const struct ct_key *key, __u32 pending) {
    if (pending) {
        struct ct_pending_entry *p = bpf_map_lookup_elem(&ct_pending, key);
        return p ? &p->e : 0;
    }
    return bpf_map_lookup_elem(&ct_main, key);
}

static __always_inline __u8 sb_ct_closing(__u8 a, __u8 b) {
    if (a == SB_CT_CLOSE || b == SB_CT_CLOSE) {
        return SB_CT_CLOSE;
    }
    if (a == SB_CT_FIN_WAIT || b == SB_CT_FIN_WAIT) {
        return SB_CT_FIN_WAIT;
    }
    return a;
}

// Slow path of sb_ct_alive: the entry of this direction has expired, but packets
// of the other direction keep the Flow alive too. Same rule as the Go sweeper:
// newest last_seen_ns, most advanced closing state, flags of both directions.
static __noinline int sb_ct_peer_alive(const struct ct_entry *e, __u64 now, __u8 proto, __u32 pending) {
    if (!e) {
        return 0;
    }
    const struct ct_entry *pe = sb_ct_lookup(&e->peer, pending);
    if (!pe) {
        return 0;
    }
    __u64 last = pe->last_seen_ns > e->last_seen_ns ? pe->last_seen_ns : e->last_seen_ns;
    if (now <= last) {
        return 1;
    }
    return (now - last) <= sb_ct_tmo_ns(sb_ct_closing(e->state, pe->state), proto, e->flags | pe->flags);
}

static __always_inline int sb_ct_alive(const struct ct_entry *e, __u64 now, __u8 proto, __u32 pending) {
    return !sb_ct_expired(e, now, proto) || sb_ct_peer_alive(e, now, proto, pending);
}

// Whether e is the entry of a packet that arrived on in_if. The packets of one
// direction always arrive on the same Interface. Without this check an attacker
// could also play the other side of his own connection, with a false source
// address, and confirm it himself (ADR-0022).
static __always_inline int sb_ct_owns(const struct ct_entry *e, __u16 in_if, __u64 now, __u8 proto, __u32 pending) {
    return e->in_if == in_if && sb_ct_alive(e, now, proto, pending);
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
        // ICMP Echo Request (type 8) -> Echo Reply (type 0), same code.
        __u16 dport = bpf_ntohs(orig->dport);
        rep->sport = orig->sport;
        rep->dport = (dport >> 8) == 8 ? sb_icmp_dport(0, (__u8)dport) : orig->dport;
    } else {
        rep->sport = orig->dport;
        rep->dport = orig->sport;
    }
}

// Offset of the L4 header: Eth(14) + VLANs(4*n) + PPPoE(8 if set) + IP(ihl*4).
static __always_inline __u32 sb_l4_off(const struct sb_parsed_pkt *pkt) {
    __u32 off = 14 + (__u32)pkt->vlan_count * 4;
    if (pkt->flags & SB_PKT_F_PPPOE) {
        off += 8;
    }
    return off + (__u32)pkt->ihl * 4;
}

// Tuple of an IPv4 header and the first 8 bytes behind it, as in sb_parse_xdp.
static __always_inline void sb_ct_tuple_key(const struct iphdr *ip, const void *l4, struct ct_key *key) {
    __builtin_memset(key, 0, sizeof(*key));
    sb_ipv4_to_mapped(ip->saddr, key->saddr);
    sb_ipv4_to_mapped(ip->daddr, key->daddr);
    key->proto = ip->protocol;
    if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_SCTP) {
        const __be16 *ports = l4;
        key->sport = ports[0];
        key->dport = ports[1];
    } else if (ip->protocol == IPPROTO_ICMP) {
        const __u8 *ih = l4;
        key->dport = sb_icmp_dport(ih[0], ih[1]);
        if (ih[0] == 8 || ih[0] == 0) {
            __builtin_memcpy(&key->sport, l4 + 4, 2);
        }
    }
}

// If the packet is an ICMP error (types 3, 11, 12) addressed to the host that sent
// the packet embedded in it, write the tuple of the embedded packet to key and
// return 1. The caller looks for its Flow (R-045.1 RELATED).
static __noinline int sb_icmp_embedded_key(struct xdp_md *ctx,
                                           const struct sb_parsed_pkt *pkt,
                                           struct ct_key *key) {
    if (!ctx || !pkt || !key) {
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

    // The embedded IPv4 header follows the outer ICMP header (8 B).
    __u32 off = sb_l4_off(pkt) + 8;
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

    sb_ct_tuple_key(iip, il4, key);
    return 1;
}

struct sb_reclass_ctx {
    __u32 gen_seq;
    __u16 in_if;
    __u16 out_if;
    __u32 pending;  // 1: the Flow is in ct_pending, 0: in ct_main
};

// End a Flow from BPF: FLOW_END with the counters of both directions, then delete
// both entries. key and e are one of its two directions; orig_in is the Interface
// of the originator. The event has the tuple of the originator, like FLOW_NEW.
static __always_inline void sb_ct_end(const struct ct_key *key,
                                      const struct ct_entry *e,
                                      __u32 pending,
                                      __u32 policy_gen,
                                      __u16 ruleset_id,
                                      __u16 rule_idx,
                                      __u16 orig_in,
                                      __u16 reason) {
    __u64 packets = e->packets;
    __u64 bytes = e->bytes;
    const struct ct_entry *pe = sb_ct_lookup(&e->peer, pending);
    if (pe) {
        packets += pe->packets;
        bytes += pe->bytes;
    }
    const struct ct_key *orig_key = (e->flags & SB_CT_F_REPLY) ? &e->peer : key;
    sb_emit_flow_end(policy_gen, ruleset_id, rule_idx, orig_in, reason, orig_key, packets, bytes);
    if (pending) {
        bpf_map_delete_elem(&ct_pending, &e->peer);
        bpf_map_delete_elem(&ct_pending, key);
    } else {
        bpf_map_delete_elem(&ct_main, &e->peer);
        bpf_map_delete_elem(&ct_main, key);
    }
}

// The originator uses the ports of his closed Flow again: end the old Flow, so
// that the new one gets its own events, counters, timeout and Policy decision.
static __noinline int sb_ct_end_closed(const struct ct_key *key,
                                       const struct ct_entry *e,
                                       __u32 pending) {
    if (!key || !e) {
        return 0;
    }
    sb_ct_end(key, e, pending, e->policy_gen, e->ruleset_id, e->rule_idx, e->in_if, SB_DROP_NONE);
    return 0;
}

// A new Flow starts. End what ct_main still holds of an older one with the same
// addresses and ports: it has expired but is not swept yet, or only one direction is
// left. It would take the answers to the new Flow, or its place.
static __noinline int sb_ct_end_old(const struct ct_key *key, __u64 now) {
    if (!key) {
        return 0;
    }
    struct ct_key reply;
    const struct ct_key *k = key;
    const struct ct_entry *e = bpf_map_lookup_elem(&ct_main, key);
    if (e) {
        if (sb_ct_alive(e, now, key->proto, 0)) {
            return 0;  // in use on another Interface
        }
    } else {
        sb_ct_build_reply(key, &reply);
        k = &reply;
        e = bpf_map_lookup_elem(&ct_main, &reply);
        if (!e) {
            return 0;
        }
    }
    sb_ct_end(k, e, 0, e->policy_gen, e->ruleset_id, e->rule_idx,
              (e->flags & SB_CT_F_REPLY) ? e->out_if : e->in_if, SB_DROP_NONE);
    return 0;
}

// Ask the Policies about an active Flow again, because they have changed (ADR-0004,
// R-054) or because the route has: rc holds the Interfaces of the current packet, and
// a Policy decision is only valid for the pair of Interfaces it was made for.
// Returns 1 if accepted (entries updated), 0 if dropped (entries deleted).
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
    sb_classify_tuple(sb_gen_slot(rc->gen_seq), &cin, &cres);

    if (cres.action == SB_ACTION_ACCEPT) {
        cur_entry->out_if = rc->out_if;
        cur_entry->policy_gen = rc->gen_seq;
        cur_entry->ruleset_id = cres.ruleset_id;
        cur_entry->rule_idx = cres.rule_idx;
        struct ct_entry *pe = sb_ct_lookup(&cur_entry->peer, rc->pending);
        if (pe) {
            // The other direction must now arrive where this one leaves.
            pe->in_if = rc->out_if;
            pe->policy_gen = rc->gen_seq;
            pe->ruleset_id = cres.ruleset_id;
            pe->rule_idx = cres.rule_idx;
        }
        return 1;
    }

    // No longer permitted -> emit FLOW_END(policy-change) with aggregated
    // counters and delete both entries (ADR-0004, R-054, dataplane.md §9).
    sb_inc_drop(SB_DROP_POLICY_CHANGE);
    sb_ct_end(cur_key, cur_entry, rc->pending, rc->gen_seq, cres.ruleset_id, cres.rule_idx,
              orig_in, SB_DROP_POLICY_CHANGE);
    return 0;
}

// Copy both directions of a confirmed Flow to ct_main, then drop them from
// ct_pending. p is the entry of key, q the entry of the other direction.
// Returns 0 if ct_main is full; the Flow then stays where it is.
//
// Two CPUs can have packets of the same Flow. Only the one that creates the entry of
// key goes on; otherwise one could delete what the other has just written, and leave
// half a Flow. An older Flow cannot be in the way: sb_ct_end_old has removed it,
// unless it is in use on another Interface.
static __always_inline int sb_ct_promote(struct ct_pending_entry *p,
                                         struct ct_pending_entry *q,
                                         const struct ct_key *key) {
    long err = bpf_map_update_elem(&ct_main, key, &p->e, BPF_NOEXIST);
    if (err) {
        return err == -SB_EEXIST;
    }
    if (bpf_map_update_elem(&ct_main, &p->e.peer, &q->e, BPF_ANY)) {
        bpf_map_delete_elem(&ct_main, key);
        return 0;
    }
    bpf_map_delete_elem(&ct_pending, &p->e.peer);
    bpf_map_delete_elem(&ct_pending, key);
    return 1;
}

// The originator has confirmed the Flow (ADR-0022). From now on the rules and
// timeouts of an established Flow apply, in whichever table it is (ADR-0023).
static __always_inline void sb_ct_confirm(struct ct_pending_entry *p,
                                          struct ct_pending_entry *q,
                                          const struct ct_key *key) {
    p->e.flags |= SB_CT_F_CONFIRMED;
    q->e.flags |= SB_CT_F_CONFIRMED;
    p->e.state = SB_CT_ESTABLISHED;
    q->e.state = SB_CT_ESTABLISHED;
    if (!sb_ct_promote(p, q, key)) {
        sb_inc_misc(SB_MISC_CT_FULL);
    }
}

// The largest amount of data a server may send before the first ACK of the
// client (TCP Fast Open). With two accepted sequence numbers, a blind ACK is
// right with probability 2^-15.
#define SB_TCP_ACK_WINDOW 65535

static __always_inline int sb_tcp_acks(__u32 ack, __u32 isn) {
    return ack - (isn + 1) <= SB_TCP_ACK_WINDOW;
}

// Number after the last byte of a segment. SYN and FIN count as one byte.
static __always_inline __u32 sb_tcp_end(const struct sb_parsed_pkt *pkt) {
    return pkt->tcp_seq + pkt->tcp_len + !!(pkt->tcp_flags & SB_TCP_SYN) + !!(pkt->tcp_flags & SB_TCP_FIN);
}

// Whether a packet carries the number that conntrack expects. 0 = not known: the
// other side has not sent an ACK yet, or its entry was evicted and restored. Then
// nothing matches, and the Flow ends with its timeout.
static __always_inline int sb_tcp_expected(__u32 number, __u32 expected) {
    return expected && number == expected;
}

// RST, FIN and the ACK of a FIN on a confirmed Flow; e is the entry of the packet.
// A closed connection expires after seconds of silence instead of an hour, so a
// stranger must not be able to close it with a guessed packet:
// - a RST counts only with the exact number that its receiver expects (RFC 5961);
// - a FIN counts when its receiver has acknowledged it. Its own number may be ahead
//   of the last ACK, because data can still be on the way.
// The packet passes in any case: the receiver decides what it means. A RST that
// follows data at once is therefore missed; the Flow then ends with its timeout.
static __noinline int sb_ct_tcp_close(const struct sb_parsed_pkt *pkt, struct ct_entry *e, __u32 pending) {
    if (!pkt || !e) {
        return 0;
    }
    struct ct_entry *pe = sb_ct_lookup(&e->peer, pending);
    if (!pe) {
        return 0;
    }
    __u8 f = pkt->tcp_flags;
    if (f & SB_TCP_RST) {
        if (sb_tcp_expected(pkt->tcp_seq, pe->tcp_ack)) {
            e->state = SB_CT_CLOSE;
            pe->state = SB_CT_CLOSE;
        }
        return 0;
    }
    if (f & SB_TCP_FIN) {
        pe->fin_ack = sb_tcp_end(pkt);
    }
    if ((f & SB_TCP_ACK) && sb_tcp_expected(pkt->tcp_ack, e->fin_ack) && e->state != SB_CT_CLOSE) {
        e->fin_ack = 0;
        pe->state = SB_CT_FIN_WAIT;
        if (e->state == SB_CT_FIN_WAIT) {
            e->state = SB_CT_CLOSE;
            pe->state = SB_CT_CLOSE;
        }
    }
    return 0;
}

// Rules for a TCP packet of a confirmed Flow; e is the entry of the packet.
static __always_inline void sb_ct_tcp_packet(const struct sb_parsed_pkt *pkt, struct ct_entry *e, __u32 pending) {
    __u8 f = pkt->tcp_flags;
    if ((f & (SB_TCP_RST | SB_TCP_FIN)) || sb_tcp_expected(pkt->tcp_ack, e->fin_ack)) {
        sb_ct_tcp_close(pkt, e, pending);
    }
    if ((f & (SB_TCP_ACK | SB_TCP_RST)) == SB_TCP_ACK && e->tcp_ack != pkt->tcp_ack) {
        e->tcp_ack = pkt->tcp_ack;
    }
}

// TCP handshake of a pending Flow. The client confirms it with an ACK that
// carries the sequence number of the server, which a spoofed source never sees.
static __always_inline void sb_ct_pending_tcp(const struct sb_parsed_pkt *pkt,
                                              const struct ct_key *key,
                                              struct ct_pending_entry *p,
                                              struct ct_pending_entry *q) {
    __u8 f = pkt->tcp_flags;
    if (f & SB_TCP_RST) {
        // A refusal has no number of its own, but acknowledges the SYN.
        if (sb_tcp_expected(pkt->tcp_seq, q->e.tcp_ack) ||
            ((f & SB_TCP_ACK) && sb_tcp_expected(pkt->tcp_ack, q->e.tcp_ack))) {
            p->e.state = SB_CT_CLOSE;
            q->e.state = SB_CT_CLOSE;
        }
        return;
    }
    if (f & SB_TCP_ACK) {
        p->e.tcp_ack = pkt->tcp_ack;
    } else if (f & SB_TCP_SYN) {
        p->e.tcp_ack = sb_tcp_end(pkt);  // new attempt with another number
    }
    if (f & SB_TCP_FIN) {
        q->e.fin_ack = sb_tcp_end(pkt);
    }

    if (p->e.flags & SB_CT_F_REPLY) {
        // After a RST only a new SYN starts again (sb_ct_end_closed).
        if ((f & (SB_TCP_SYN | SB_TCP_ACK)) == (SB_TCP_SYN | SB_TCP_ACK) && p->e.state != SB_CT_CLOSE) {
            // A server may answer a repeated SYN with another number (SYN
            // cookies), and we do not know which answer reached the client:
            // keep the first and the latest.
            __u32 isn = pkt->tcp_seq;
            p->srv_isn_last = isn;
            q->srv_isn_last = isn;
            // Only for the first one: at a repeated SYN-ACK another CPU may be
            // confirming the Flow, and its state and flags must not be undone.
            if (p->e.state == SB_CT_SYN_SENT) {
                p->srv_isn = isn;
                q->srv_isn = isn;
                p->e.flags |= SB_CT_F_SEEN_REPLY;
                q->e.flags |= SB_CT_F_SEEN_REPLY;
                p->e.state = SB_CT_SYN_RECV;
                q->e.state = SB_CT_SYN_RECV;
            }
        }
        return;
    }

    if (p->e.state != SB_CT_SYN_RECV || (f & SB_TCP_SYN) || !(f & SB_TCP_ACK)) {
        return;
    }
    if (!sb_tcp_acks(pkt->tcp_ack, p->srv_isn) && !sb_tcp_acks(pkt->tcp_ack, p->srv_isn_last)) {
        return;
    }
    sb_ct_confirm(p, q, key);
}

// Packet of a Flow in ct_pending, already counted on p, the entry of key: restore
// the other direction if it was evicted, and move the Flow to ct_main if this
// packet confirms it. The packet itself always passes, because a Policy accepted
// the Flow (R-045); only its table differs.
static __noinline int sb_ct_pending(const struct sb_parsed_pkt *pkt,
                                    const struct ct_key *key,
                                    struct ct_pending_entry *p) {
    if (!pkt || !key || !p) {
        return 0;
    }

    struct ct_pending_entry *q = bpf_map_lookup_elem(&ct_pending, &p->e.peer);
    if (!q) {
        // The LRU evicts entries one by one: restore the other direction.
        __u32 zero = 0;
        struct ct_pending_entry *tmp = bpf_map_lookup_elem(&ct_scratch, &zero);
        if (!tmp) {
            return 0;
        }
        __builtin_memcpy(tmp, p, sizeof(*tmp));
        tmp->e.packets = 0;
        tmp->e.bytes = 0;
        tmp->e.flags ^= SB_CT_F_REPLY;
        tmp->e.in_if = p->e.out_if;
        tmp->e.out_if = p->e.in_if;
        tmp->e.tcp_ack = 0;
        tmp->e.fin_ack = 0;
        tmp->e.peer = *key;
        bpf_map_update_elem(&ct_pending, &p->e.peer, tmp, BPF_ANY);
        q = bpf_map_lookup_elem(&ct_pending, &p->e.peer);
        if (!q) {
            return 0;
        }
    }

    if (p->e.flags & SB_CT_F_CONFIRMED) {
        if (key->proto == IPPROTO_TCP) {
            sb_ct_tcp_packet(pkt, &p->e, 1);
        }
        // ct_main was full: try again. Only for packets of the originator, as at
        // the first attempt, so that two CPUs do not move the same Flow at once.
        if (!(p->e.flags & SB_CT_F_REPLY) && p->e.state != SB_CT_CLOSE) {
            sb_ct_promote(p, q, key);
        }
        return 0;
    }
    if (key->proto == IPPROTO_TCP) {
        sb_ct_pending_tcp(pkt, key, p, q);
    } else if (p->e.flags & SB_CT_F_REPLY) {
        if (!(q->e.flags & SB_CT_F_SEEN_REPLY)) {  // once, as for a SYN-ACK
            p->e.flags |= SB_CT_F_SEEN_REPLY;
            q->e.flags |= SB_CT_F_SEEN_REPLY;
        }
    } else if (p->e.flags & SB_CT_F_SEEN_REPLY) {
        // Every other protocol: the originator sends again after a reply.
        sb_ct_confirm(p, q, key);
    }
    return 0;
}

// First packet of a Flow: ask the Policies and, if one accepts it, start the Flow
// in ct_pending. Own function, so that its variables are not on the BPF stack
// (512 B for the whole call chain) of the other paths.
static __noinline int sb_ct_new(const struct sb_parsed_pkt *pkt,
                                const struct ct_key *key,
                                const struct sb_reclass_ctx *rc,
                                __u64 now,
                                __u64 pkt_len) {
    if (!pkt || !key || !rc) {
        return XDP_DROP;
    }
    struct sb_class_input cin = {};
    __builtin_memcpy(cin.saddr, pkt->saddr, 16);
    __builtin_memcpy(cin.daddr, pkt->daddr, 16);
    cin.in_if = rc->in_if;
    cin.out_if = rc->out_if;
    cin.proto = pkt->proto;
    cin.dport = bpf_ntohs(pkt->dport);

    struct sb_class_result cres;
    sb_classify_tuple(sb_gen_slot(rc->gen_seq), &cin, &cres);

    if (cres.action != SB_ACTION_ACCEPT) {
        sb_inc_drop(cres.drop_reason);
        sb_emit_event(SB_EVENT_FLOW_DROP, rc->gen_seq, cres.ruleset_id, cres.rule_idx,
                      rc->in_if, cres.drop_reason, key);
        return XDP_DROP;
    }

    struct ct_key reply_key;
    sb_ct_build_reply(key, &reply_key);

    __u32 zero = 0;
    struct ct_pending_entry *tmp = bpf_map_lookup_elem(&ct_scratch, &zero);
    if (!tmp) {
        return XDP_DROP;
    }
    __builtin_memset(tmp, 0, sizeof(*tmp));
    tmp->e.last_seen_ns = now;
    tmp->e.packets = 1;
    tmp->e.bytes = pkt_len;
    tmp->e.policy_gen = rc->gen_seq;
    tmp->e.rule_idx = cres.rule_idx;
    tmp->e.ruleset_id = cres.ruleset_id;
    tmp->e.state = key->proto == IPPROTO_TCP ? SB_CT_SYN_SENT : SB_CT_ESTABLISHED;
    tmp->e.in_if = rc->in_if;
    tmp->e.out_if = rc->out_if;
    tmp->e.peer = reply_key;
    if (key->proto == IPPROTO_TCP) {
        tmp->e.tcp_ack = sb_tcp_end(pkt);
    }
    bpf_map_update_elem(&ct_pending, key, tmp, BPF_ANY);

    tmp->e.packets = 0;
    tmp->e.bytes = 0;
    tmp->e.flags = SB_CT_F_REPLY;
    tmp->e.in_if = rc->out_if;
    tmp->e.out_if = rc->in_if;
    tmp->e.peer = *key;
    tmp->e.tcp_ack = 0;
    bpf_map_update_elem(&ct_pending, &reply_key, tmp, BPF_ANY);

    sb_emit_event(SB_EVENT_FLOW_NEW, rc->gen_seq, cres.ruleset_id, cres.rule_idx,
                  rc->in_if, SB_DROP_NONE, key);
    return XDP_PASS;
}

// Main conntrack + classifier + event pipeline for parsed IPv4 packets.
// The including file provides sb_source_if (fib.h, or a stub in the harness).
static __always_inline int sb_ct_process(struct xdp_md *ctx,
                                         const struct sb_parsed_pkt *pkt,
                                         __u16 in_if,
                                         __u16 out_if) {
    __u64 now = bpf_ktime_get_ns();
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);

    __u32 gen_seq = sb_gen_seq();

    struct ct_key key;
    sb_ct_build_key(pkt, &key);

    struct sb_reclass_ctx rc = {
        .gen_seq = gen_seq,
        .in_if = in_if,
        .out_if = out_if,
        .pending = 0,
    };

    // 1. Existing Flow: in ct_main, or in ct_pending if not confirmed yet.
    struct ct_pending_entry *p = 0;
    struct ct_entry *e = bpf_map_lookup_elem(&ct_main, &key);
    if (e && !sb_ct_owns(e, in_if, now, key.proto, 0)) {
        e = 0;
    }
    if (!e) {
        p = bpf_map_lookup_elem(&ct_pending, &key);
        if (p && sb_ct_owns(&p->e, in_if, now, key.proto, 1)) {
            e = &p->e;
            rc.pending = 1;
        }
    }
    // A confirmed Flow follows the same rules in both tables.
    __u32 confirmed = e && (!rc.pending || (e->flags & SB_CT_F_CONFIRMED));
    if (e && key.proto == IPPROTO_TCP && (e->state == SB_CT_CLOSE || (confirmed && (e->flags & SB_CT_F_REPLY))) &&
        (pkt->tcp_flags & (SB_TCP_SYN | SB_TCP_ACK)) == SB_TCP_SYN) {
        // Only the originator may use the ports again, after the connection has
        // closed. The other side is often the whole Internet: its SYN (or SYN+FIN,
        // which opens a connection on some systems) would need a Policy. It is only
        // valid during the handshake, when both sides open at the same time.
        if (e->flags & SB_CT_F_REPLY) {
            sb_inc_drop(SB_DROP_CT_INVALID);
            sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_CT_INVALID, &key);
            return XDP_DROP;
        }
        if (!(pkt->tcp_flags & (SB_TCP_RST | SB_TCP_FIN))) {
            sb_ct_end_closed(&key, e, rc.pending);
            e = 0;
        }
    }
    if (e) {
        if ((e->policy_gen != gen_seq || e->out_if != out_if) && !sb_ct_reclassify(&rc, &key, e)) {
            return XDP_DROP;
        }
        e->last_seen_ns = now;
        e->packets++;
        e->bytes += pkt_len;
        if (rc.pending) {
            sb_ct_pending(pkt, &key, p);
        } else if (key.proto == IPPROTO_TCP) {
            sb_ct_tcp_packet(pkt, e, 0);
        }
        return XDP_PASS;
    }

    // 2. ICMP error about a packet of an existing Flow (R-045.1, PMTUD). key becomes
    // the tuple of the embedded packet, to save BPF stack.
    if (sb_icmp_embedded_key(ctx, pkt, &key)) {
        e = sb_ct_lookup(&key, 0);
        if (!e || !sb_ct_alive(e, now, key.proto, 0)) {
            // Not confirmed yet, e.g. "host unreachable" about a SYN.
            rc.pending = 1;
            e = sb_ct_lookup(&key, 1);
            if (e && !sb_ct_alive(e, now, key.proto, 1)) {
                e = 0;
            }
        }
        if (e && e->policy_gen != gen_seq) {
            // The Policies changed: ask them about the Flow, not about the error,
            // which may come from any router on the path.
            rc.in_if = e->in_if;
            rc.out_if = e->out_if;
            if (!sb_ct_reclassify(&rc, &key, e)) {
                return XDP_DROP;
            }
        }
        if (e) {
            // Counted on the Flow, but last_seen_ns stays: only packets of the
            // Flow itself keep it alive.
            e->packets++;
            e->bytes += pkt_len;
            return XDP_PASS;
        }
        sb_ct_build_key(pkt, &key);
    }

    // 3. Non-SYN TCP packet without a CT entry is invalid (DD §6).
    if (key.proto == IPPROTO_TCP && (pkt->tcp_flags & (SB_TCP_SYN | SB_TCP_ACK)) != SB_TCP_SYN) {
        sb_inc_drop(SB_DROP_CT_INVALID);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_CT_INVALID, &key);
        return XDP_DROP;
    }

    // 4. New Flow. Its source must be behind the Interface it arrives on (R-060).
    // Later packets need no lookup, because sb_ct_owns ties them to that Interface.
    // ICMP errors about a Flow (step 2) are exempt: any router on the path sends
    // them, often with a private address, and they only reach the host concerned.
    if (sb_source_if(ctx, pkt) != in_if) {
        sb_inc_drop(SB_DROP_SPOOFED_SOURCE);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_SPOOFED_SOURCE, &key);
        return XDP_DROP;
    }
    sb_ct_end_old(&key, now);
    return sb_ct_new(pkt, &key, &rc, now, pkt_len);
}

#endif // SONGBIRD_CONNTRACK_H
