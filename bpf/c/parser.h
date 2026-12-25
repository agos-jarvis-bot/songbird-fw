// SPDX-License-Identifier: Apache-2.0
// XDP packet parser and 128-bit address normalisation (M2-02, Test Plan S2).
//
// Parses:
//   - L2 Ethernet + up to 2 VLAN tags (802.1Q / 802.1ad) (R-001.2)
//   - PPPoE discovery (pass-through) and PPPoE session (IPv4/IPv6/control)
//   - ARP pass-through
//   - IPv6 interim drop with SB_DROP_IPV6_UNSUPPORTED (R-057)
//   - IPv4 with IHL >= 5 (including IHL > 5 options)
//   - IPv4 non-initial fragments dropped with SB_DROP_FRAGMENT_DROPPED (ADR-0005, R-053)
//   - 128-bit IPv4-mapped normalisation (::ffff:a.b.c.d)
//   - L4 TCP / UDP (with DHCP pass-through) / SCTP / ICMP

#ifndef SONGBIRD_PARSER_H
#define SONGBIRD_PARSER_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_endian.h>
#include "types.h"

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif
#ifndef ETH_P_PPP_DISC
#define ETH_P_PPP_DISC 0x8863
#endif
#ifndef ETH_P_PPP_SES
#define ETH_P_PPP_SES 0x8864
#endif

#define PPP_PROTO_IP   0x0021
#define PPP_PROTO_IPV6 0x0057

// Parser outcomes.
enum sb_parse_action {
    SB_PARSE_OK          = 0,
    SB_PARSE_PASSTHROUGH = 1,
    SB_PARSE_DROP        = 2,
};

// Parsed packet flags.
#define SB_PKT_F_PPPOE          (1U << 0)
#define SB_PKT_F_FIRST_FRAG     (1U << 1)
#define SB_PKT_F_ARP            (1U << 2)
#define SB_PKT_F_DHCP           (1U << 3)
#define SB_PKT_F_PPPOE_CTRL     (1U << 4)
#define SB_PKT_F_NON_FIRST_FRAG (1U << 5)

// Parsed packet metadata (fixed layout so the S2 test harness can inspect every field).
struct sb_parsed_pkt {
    __u8   saddr[16];           //  0  IPv4-mapped ::ffff:a.b.c.d
    __u8   daddr[16];           // 16  IPv4-mapped ::ffff:a.b.c.d
    __be16 sport;               // 32  source port, ICMP echo id, or 0
    __be16 dport;               // 34  destination port, or ICMP type and code
    __u16  vlan_ids[2];         // 36  outermost first
    __u16  pppoe_session_id;    // 40  network byte order -> host u16
    __u16  drop_reason;         // 42  enum drop_reason when action == SB_PARSE_DROP
    __u8   action;              // 44  enum sb_parse_action
    __u8   proto;               // 45  IP protocol
    __u8   vlan_count;          // 46  0, 1 or 2
    __u8   ihl;                 // 47  IPv4 IHL (5..15)
    __u8   flags;               // 48  SB_PKT_F_*
    __u8   tcp_flags;           // 49  raw TCP flags byte
    __u8   icmp_type;           // 50
    __u8   icmp_code;           // 51
    __u32  tcp_seq;             // 52  host order
    __u32  tcp_ack;             // 56  host order; valid with the ACK flag
    __u16  tcp_len;             // 60  bytes of data
    __u16  pad;                 // 62
};

_Static_assert(sizeof(struct sb_parsed_pkt) == 64, "sb_parsed_pkt must be 64 B");

struct sb_vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct sb_pppoe_hdr {
    __u8   ver_type;
    __u8   code;
    __be16 sid;
    __be16 length;
    __be16 ppp_proto;
};

// ICMP has no ports. Its type and code take the place of the destination port in
// the CT key, in the classifier and in Events.
static __always_inline __be16 sb_icmp_dport(__u8 type, __u8 code) {
    return bpf_htons((__u16)((__u16)type << 8 | code));
}

struct sb_icmp_hdr {
    __u8   type;
    __u8   code;
    __be16 checksum;
    __be32 rest;
};

static __always_inline void sb_ipv4_to_mapped(__be32 addr, __u8 out[16]) {
    out[0] = 0;  out[1] = 0;  out[2] = 0;  out[3] = 0;
    out[4] = 0;  out[5] = 0;  out[6] = 0;  out[7] = 0;
    out[8] = 0;  out[9] = 0;  out[10] = 0xff; out[11] = 0xff;
    __builtin_memcpy(&out[12], &addr, 4);
}

static __always_inline enum sb_parse_action sb_parse_xdp(struct xdp_md *ctx,
                                                         struct sb_parsed_pkt *out) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __builtin_memset(out, 0, sizeof(*out));

    // L2: Ethernet header.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    void *cursor = (void *)(eth + 1);

    // Up to 2 VLAN tags (802.1Q / 802.1ad).
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD) {
            break;
        }
        struct sb_vlan_hdr *vh = cursor;
        if ((void *)(vh + 1) > data_end) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->vlan_ids[i] = bpf_ntohs(vh->h_vlan_TCI) & 0x0FFF;
        out->vlan_count++;
        h_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
        cursor = (void *)(vh + 1);
    }

    // More than 2 VLAN tags exceeds the bounded parser limit (DD §7).
    if (h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }

    // PPPoE Discovery: pass through to userspace pppd.
    if (h_proto == ETH_P_PPP_DISC) {
        out->flags |= SB_PKT_F_PPPOE_CTRL;
        out->action = SB_PARSE_PASSTHROUGH;
        return SB_PARSE_PASSTHROUGH;
    }

    // PPPoE Session: unwrap 6 B header + 2 B PPP protocol.
    if (h_proto == ETH_P_PPP_SES) {
        struct sb_pppoe_hdr *ph = cursor;
        if ((void *)(ph + 1) > data_end) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        if (ph->ver_type != 0x11 || ph->code != 0x00) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->flags |= SB_PKT_F_PPPOE;
        out->pppoe_session_id = bpf_ntohs(ph->sid);
        __u16 ppp_proto = bpf_ntohs(ph->ppp_proto);
        cursor = (void *)(ph + 1);
        if (ppp_proto == PPP_PROTO_IP) {
            h_proto = ETH_P_IP;
        } else if (ppp_proto == PPP_PROTO_IPV6) {
            h_proto = ETH_P_IPV6;
        } else {
            // LCP / IPCP / PAP / CHAP control traffic: pass to pppd.
            out->flags |= SB_PKT_F_PPPOE_CTRL;
            out->action = SB_PARSE_PASSTHROUGH;
            return SB_PARSE_PASSTHROUGH;
        }
    }

    // ARP: pass through to kernel neighbour stack.
    if (h_proto == ETH_P_ARP) {
        out->flags |= SB_PKT_F_ARP;
        out->action = SB_PARSE_PASSTHROUGH;
        return SB_PARSE_PASSTHROUGH;
    }

    // IPv6 interim 0.1 behaviour (R-057): drop and count, never forward unfiltered.
    if (h_proto == ETH_P_IPV6) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_IPV6_UNSUPPORTED;
        return SB_PARSE_DROP;
    }

    // Only IPv4 continues to L3/L4 parsing.
    if (h_proto != ETH_P_IP) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }

    // L3: IPv4 header.
    struct iphdr *iph = cursor;
    if ((void *)(iph + 1) > data_end) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }
    if (iph->version != 4 || iph->ihl < 5) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }

    __u32 ip_hdr_len = (__u32)iph->ihl * 4;
    if (bpf_ntohs(iph->tot_len) < ip_hdr_len) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }
    void *l4 = cursor + ip_hdr_len;
    if (l4 > data_end) {
        out->action = SB_PARSE_DROP;
        out->drop_reason = SB_DROP_MALFORMED;
        return SB_PARSE_DROP;
    }

    out->ihl = iph->ihl;
    out->proto = iph->protocol;
    sb_ipv4_to_mapped(iph->saddr, out->saddr);
    sb_ipv4_to_mapped(iph->daddr, out->daddr);

    // IPv4 fragments (ADR-0005, R-053): defer non-initial fragment handling
    // to sb_xdp_entry so fragments addressed to the firewall itself can be
    // passed to the kernel for reassembly while forwarded ones are dropped.
    __u16 frag = bpf_ntohs(iph->frag_off);
    __u16 frag_offset = frag & 0x1FFF;
    if (frag_offset != 0) {
        out->flags |= SB_PKT_F_NON_FIRST_FRAG;
        out->drop_reason = SB_DROP_FRAGMENT_DROPPED;
        out->action = SB_PARSE_OK;
        return SB_PARSE_OK;
    }
    if (frag & 0x2000) {
        out->flags |= SB_PKT_F_FIRST_FRAG;
    }

    // L4: TCP / UDP / SCTP / ICMP. A header must fit into the IP packet, not only into
    // the frame: Ethernet pads short frames, and the padding is not part of the packet.
    __u32 l4_len = bpf_ntohs(iph->tot_len) - ip_hdr_len;
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *th = l4;
        if ((void *)(th + 1) > data_end) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        if (th->doff < 5) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        __u32 tcp_hdr_len = (__u32)th->doff * 4;
        if (l4 + tcp_hdr_len > data_end || l4_len < tcp_hdr_len) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->sport = th->source;
        out->dport = th->dest;
        out->tcp_flags = ((__u8 *)th)[13];
        out->tcp_seq = bpf_ntohl(th->seq);
        out->tcp_ack = bpf_ntohl(th->ack_seq);
        __u32 hdrs = ip_hdr_len + tcp_hdr_len;
        __u32 tot = bpf_ntohs(iph->tot_len);
        out->tcp_len = tot > hdrs ? tot - hdrs : 0;
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *uh = l4;
        if ((void *)(uh + 1) > data_end || l4_len < sizeof(*uh)) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        if (bpf_ntohs(uh->len) < sizeof(*uh)) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->sport = uh->source;
        out->dport = uh->dest;
        __u16 sp = bpf_ntohs(uh->source);
        __u16 dp = bpf_ntohs(uh->dest);
        if ((sp == 68 && dp == 67) || (sp == 67 && dp == 68)) {
            // Defer admission to sb_xdp_entry so DHCP requests are checked
            // against local_in_cfg.dhcp_active (dataplane.md §5).
            out->flags |= SB_PKT_F_DHCP;
            out->action = SB_PARSE_OK;
            return SB_PARSE_OK;
        }
    } else if (iph->protocol == IPPROTO_SCTP) {
        // Common header (RFC 9260): ports, verification tag, checksum.
        const __be16 *ports = l4;
        if (l4 + 12 > data_end || l4_len < 12) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->sport = ports[0];
        out->dport = ports[1];
    } else if (iph->protocol == IPPROTO_ICMP) {
        struct sb_icmp_hdr *ih = l4;
        if ((void *)(ih + 1) > data_end || l4_len < sizeof(*ih)) {
            out->action = SB_PARSE_DROP;
            out->drop_reason = SB_DROP_MALFORMED;
            return SB_PARSE_DROP;
        }
        out->icmp_type = ih->type;
        out->icmp_code = ih->code;
        out->dport = sb_icmp_dport(ih->type, ih->code);
        if (ih->type == 8 || ih->type == 0) {
            // Echo Request / Reply: store the 16-bit identifier in sport so
            // concurrent pings do not collide in conntrack (DD §3).
            __builtin_memcpy(&out->sport, &ih->rest, 2);
        }
    }

    out->action = SB_PARSE_OK;
    return SB_PARSE_OK;
}

#endif // SONGBIRD_PARSER_H
