// SPDX-License-Identifier: Apache-2.0
// Local-in filtering path (M2-06, dataplane.md §6.1, #19, #41, R-056, R-058).
//
// Enforces:
//   1. Replies to active local-out Flows (ct_main hit) pass immediately.
//   2. Strict owner rule (#19): ingress logical Interface must own daddr.
//   3. Management Services (allowAccess: ping, https, ssh) and System Services
//      (DHCP UDP 67, DNS UDP/TCP 53, NTP UDP 123) admitted without a Policy.
//   4. Everything else dropped with SB_DROP_LOCAL_IN_DENIED + FLOW_DROP event.

#ifndef SONGBIRD_LOCAL_IN_H
#define SONGBIRD_LOCAL_IN_H

#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "types.h"
#include "maps.h"
#include "parser.h"
#include "events.h"

static __noinline int sb_check_local_in(__u16 in_if,
                                        __u16 owner_if,
                                        const struct sb_parsed_pkt *pkt) {
    if (!pkt) {
        return XDP_DROP;
    }

    struct ct_key key = {};
    __builtin_memcpy(key.saddr, pkt->saddr, 16);
    __builtin_memcpy(key.daddr, pkt->daddr, 16);
    key.sport = pkt->sport;
    key.dport = pkt->dport;
    key.proto = pkt->proto;

    // 1. Reply to an existing local-out Flow tracked in ct_main passes.
    if (bpf_map_lookup_elem(&ct_main, &key)) {
        return XDP_PASS;
    }

    __u32 zero = 0;
    __u32 gen_seq = 0;
    struct gen_ctl_val *ctl = bpf_map_lookup_elem(&gen_ctl, &zero);
    if (ctl) {
        gen_seq = ctl->gen_seq;
    }

    // 2. Strict owner rule (#19): packet must arrive on the Interface that owns daddr.
    if (owner_if != in_if) {
        sb_inc_drop(SB_DROP_LOCAL_IN_DENIED);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_LOCAL_IN_DENIED, &key);
        return XDP_DROP;
    }

    __u32 idx = (__u32)in_if;
    struct local_in_cfg *cfg = bpf_map_lookup_elem(&local_in_map, &idx);
    if (!cfg) {
        sb_inc_drop(SB_DROP_LOCAL_IN_DENIED);
        sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_LOCAL_IN_DENIED, &key);
        return XDP_DROP;
    }

    __u16 dport = bpf_ntohs(pkt->dport);
    __u16 https_port = cfg->https_port ? cfg->https_port : 443;
    __u16 ssh_port = cfg->ssh_port ? cfg->ssh_port : 22;

    // 3. Management Services (allowAccess, R-056, #41).
    if (pkt->proto == IPPROTO_ICMP && pkt->icmp_type == 8 && cfg->allow_ping) {
        return XDP_PASS;
    }
    if (pkt->proto == IPPROTO_TCP && dport == https_port && cfg->allow_https) {
        return XDP_PASS;
    }
    if (pkt->proto == IPPROTO_TCP && dport == ssh_port && cfg->allow_ssh) {
        return XDP_PASS;
    }

    // 4. System Services (R-058, DM-34).
    if (pkt->proto == IPPROTO_UDP && dport == 67 && cfg->dhcp_active) {
        return XDP_PASS;
    }
    if ((pkt->proto == IPPROTO_UDP || pkt->proto == IPPROTO_TCP) && dport == 53 && cfg->dns_active) {
        return XDP_PASS;
    }
    if (pkt->proto == IPPROTO_UDP && dport == 123 && cfg->ntp_active) {
        return XDP_PASS;
    }

    sb_inc_drop(SB_DROP_LOCAL_IN_DENIED);
    sb_emit_event(SB_EVENT_FLOW_DROP, gen_seq, 0, 0, in_if, SB_DROP_LOCAL_IN_DENIED, &key);
    return XDP_DROP;
}

#endif // SONGBIRD_LOCAL_IN_H
