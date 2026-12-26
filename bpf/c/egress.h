// SPDX-License-Identifier: Apache-2.0
// Last check before a packet leaves through a managed Interface (dataplane.md §6.4).
//
// XDP decides about a packet when it arrives, but the kernel forwards it. This
// check compares both: the packet leaves only if XDP accepted this Flow, on the
// Interface where the kernel received it, for the Interface where it leaves. It
// stops packets that XDP did not see (a network card without XDP), judged by the
// wrong Interface (a hidden VLAN tag), or passed by mistake.

#ifndef SONGBIRD_EGRESS_H
#define SONGBIRD_EGRESS_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "types.h"
#include "maps.h"
#include "parser.h"
#include "conntrack.h"

enum sb_tuple {
    SB_TUPLE_NONE     = 0,  // not readable
    SB_TUPLE_FULL     = 1,
    SB_TUPLE_FRAGMENT = 2,  // non-initial fragment: addresses only
};

// Read the tuple of the IPv4 packet at off into ip and key.
static __always_inline enum sb_tuple sb_skb_tuple(struct __sk_buff *skb, __u32 off,
                                                  struct iphdr *ip, struct ct_key *key) {
    __u8 l4[8] = {};
    if (bpf_skb_load_bytes(skb, off, ip, sizeof(*ip)) || ip->version != 4 || ip->ihl < 5) {
        return SB_TUPLE_NONE;
    }
    if (bpf_ntohs(ip->frag_off) & 0x1FFF) {
        sb_ct_tuple_key(ip, l4, key);
        return SB_TUPLE_FRAGMENT;
    }
    if (bpf_skb_load_bytes(skb, off + (__u32)ip->ihl * 4, l4, sizeof(l4)) &&
        (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_SCTP ||
         ip->protocol == IPPROTO_ICMP)) {
        return SB_TUPLE_NONE;
    }
    sb_ct_tuple_key(ip, l4, key);
    return SB_TUPLE_FULL;
}

static __always_inline int sb_egress_fits(const struct ct_entry *e, __u16 in_if, __u16 out_if) {
    return e && e->in_if == in_if && (!out_if || e->out_if == out_if);
}

// Whether the packets of key may arrive on in_if and leave through out_if (0 = any),
// and the Policies still permit the Flow. Normally XDP has just asked them; it has
// not on a card where it is missing (R-054).
static __always_inline int sb_egress_flow(const struct ct_key *key, __u16 in_if, __u16 out_if) {
    // Both tables can have a Flow with these addresses and ports, on different
    // Interfaces, so look for the one that fits.
    struct sb_reclass_ctx rc = {};
    struct ct_entry *e = sb_ct_lookup(key, 0);
    if (!sb_egress_fits(e, in_if, out_if)) {
        e = sb_ct_lookup(key, 1);
        if (sb_egress_fits(e, in_if, out_if)) {
            rc.pending = 1;
        } else {
            // Another CPU may have moved the Flow to ct_main between the two lookups.
            e = sb_ct_lookup(key, 0);
            if (!sb_egress_fits(e, in_if, out_if)) {
                return 0;
            }
        }
    }
    rc.gen_seq = sb_gen_seq();
    if (e->policy_gen != rc.gen_seq) {
        rc.in_if = e->in_if;
        rc.out_if = e->out_if;
        return sb_ct_reclassify(&rc, key, e);
    }
    return 1;
}

// Whether XDP accepted the forwarded IPv4 packet at off from in_if to out_if.
static __noinline int sb_egress_accepted(struct __sk_buff *skb, __u32 off,
                                         __u16 in_if, __u16 out_if, struct ct_key *key) {
    if (!skb || !key) {
        return 0;
    }
    struct iphdr ip;
    enum sb_tuple t = sb_skb_tuple(skb, off, &ip, key);
    if (t == SB_TUPLE_NONE || !in_if || !out_if) {
        return 0;
    }
    if (t == SB_TUPLE_FRAGMENT) {
        // XDP drops these when they arrive, so the kernel has just split a packet for
        // a smaller MTU. The first fragment is checked; without it the others are
        // useless to the receiver.
        return 1;
    }
    if (sb_egress_flow(key, in_if, out_if)) {
        return 1;
    }

    // ICMP error about a Flow (R-045.1): it goes back to the sender of the embedded
    // packet, through the Interface where that packet arrived. Any router on the
    // path can send it, so in_if says nothing.
    if (ip.protocol != IPPROTO_ICMP) {
        return 0;
    }
    __u16 type = bpf_ntohs(key->dport) >> 8;
    if (type != 3 && type != 11 && type != 12) {
        return 0;
    }
    __be32 receiver = ip.daddr;
    struct ct_key inner;
    if (sb_skb_tuple(skb, off + (__u32)ip.ihl * 4 + 8, &ip, &inner) != SB_TUPLE_FULL || ip.saddr != receiver) {
        return 0;
    }
    return sb_egress_flow(&inner, out_if, 0);
}

static __always_inline int sb_egress_check(struct __sk_buff *skb) {
    // 0: the firewall itself sends the packet.
    if (!skb->ingress_ifindex) {
        return TC_ACT_OK;
    }

    __u32 off = ETH_HLEN;
    __u16 proto = bpf_ntohs(skb->protocol);
    __u16 vid = skb->vlan_present ? skb->vlan_tci & 0x0FFF : 0;
    __be16 tag[2];
    if ((proto == ETH_P_8021Q || proto == ETH_P_8021AD) && !skb->vlan_present &&
        !bpf_skb_load_bytes(skb, off, tag, sizeof(tag))) {
        vid = bpf_ntohs(tag[0]) & 0x0FFF;
        proto = bpf_ntohs(tag[1]);
        off += 4;
    }
    // With a second tag proto is still not IPv4: such a packet belongs to no Interface.

    struct if_logical_key lk = { .phys_ifindex = skb->ingress_ifindex };
    __u16 *in_ptr = bpf_map_lookup_elem(&if_logical, &lk);
    __u16 in_if = in_ptr ? *in_ptr : 0;
    lk.phys_ifindex = skb->ifindex;
    lk.vlan_id = vid;
    __u16 *out_ptr = bpf_map_lookup_elem(&if_logical, &lk);
    __u16 out_if = out_ptr ? *out_ptr : 0;

    struct ct_key key = {};
    if (proto == ETH_P_IP) {
        if (sb_egress_accepted(skb, off, in_if, out_if, &key)) {
            return TC_ACT_OK;
        }
        sb_emit_event(SB_EVENT_FLOW_DROP, sb_gen_seq(), 0, 0, in_if, SB_DROP_EGRESS_CHECK, &key);
    }
    // Not IPv4: no tuple for an event, only counted. Includes IPv6 (R-057).
    sb_inc_drop(SB_DROP_EGRESS_CHECK);
    return TC_ACT_SHOT;
}

#endif // SONGBIRD_EGRESS_H
