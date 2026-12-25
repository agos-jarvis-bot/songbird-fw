// SPDX-License-Identifier: Apache-2.0
// Route lookups: the Interface a packet leaves through, and the Interface its
// source is behind (R-060).

#ifndef SONGBIRD_FIB_H
#define SONGBIRD_FIB_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "types.h"
#include "maps.h"
#include "parser.h"

#ifndef AF_INET
#define AF_INET 2
#endif

#define SB_IF_NO_ROUTE  0       // no route, broadcast, multicast, address of the firewall
#define SB_IF_UNMANAGED 0xFFFF  // the route leaves through a device Songbird does not manage

// Logical Interface through which the kernel sends packets to the destination of
// pkt (to_source = 0) or to its source (to_source = 1), SB_IF_NO_ROUTE or
// SB_IF_UNMANAGED. Own stack frame, so that struct bpf_fib_lookup (64 B) does not
// overlap with the stack of sb_ct_process.
static __noinline __u16 sb_route_if(struct xdp_md *ctx,
                                    const struct sb_parsed_pkt *pkt,
                                    __u32 to_source) {
    if (!ctx || !pkt) {
        return SB_IF_NO_ROUTE;
    }
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.l4_protocol = pkt->proto;
    fib.ifindex = ctx->ingress_ifindex;
    __u8 net;
    if (to_source) {
        net = pkt->saddr[12];
        fib.sport = pkt->dport;
        fib.dport = pkt->sport;
        __builtin_memcpy(&fib.ipv4_src, &pkt->daddr[12], 4);
        __builtin_memcpy(&fib.ipv4_dst, &pkt->saddr[12], 4);
    } else {
        net = pkt->daddr[12];
        fib.sport = pkt->sport;
        fib.dport = pkt->dport;
        __builtin_memcpy(&fib.ipv4_src, &pkt->saddr[12], 4);
        __builtin_memcpy(&fib.ipv4_dst, &pkt->daddr[12], 4);
    }
    // Never forwarded: 0/8, 127/8, multicast, reserved, limited broadcast. The
    // lookup would answer with the default route, but the kernel delivers most of
    // them to the firewall itself.
    if (net == 0 || net == 127 || net >= 224) {
        return SB_IF_NO_ROUTE;
    }

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {
        return SB_IF_NO_ROUTE;
    }

    struct if_logical_key lk = {
        .phys_ifindex = fib.ifindex,
        .vlan_id = 0,
        .pad = 0,
    };
    __u16 *lid = bpf_map_lookup_elem(&if_logical, &lk);
    return lid ? *lid : SB_IF_UNMANAGED;
}

// The kernel must never get a packet for which this has no answer: it could
// forward or deliver it without a Policy (e.g. when only the parent of a VLAN has
// forwarding disabled).
static __always_inline __u16 sb_fib_out_if(struct xdp_md *ctx, const struct sb_parsed_pkt *pkt) {
    return sb_route_if(ctx, pkt, 0);
}

// A new Flow is accepted only if this is the Interface it arrived on.
static __always_inline __u16 sb_source_if(struct xdp_md *ctx, const struct sb_parsed_pkt *pkt) {
    return sb_route_if(ctx, pkt, 1);
}

#endif // SONGBIRD_FIB_H
