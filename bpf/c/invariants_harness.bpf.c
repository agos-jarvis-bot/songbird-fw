// SPDX-License-Identifier: Apache-2.0
// Real netns invariant harness for spikes #21 (XDP->TC metadata handoff across
// veth, 802.1Q VLAN and generic XDP) and #22 (local-out detection in TC egress
// with XDP ingress anti-spoof guard).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define SB_META_MAGIC 0x53424D31U // "SBM1"
#define SB_META_SIZE  32

// meta_stats indices:
//   0: xdp_adjust_meta_ok
//   1: xdp_adjust_meta_err
//   2: tc_meta_magic_seen
//   3: tc_meta_missing
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} meta_stats SEC(".maps");

// local_ips: IPv4 addresses owned by the firewall (network byte order).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __be32);
    __type(value, __u8);
} local_ips SEC(".maps");

// local_out_stats indices:
//   0: xdp_spoofed_local_dropped
//   1: tc_egress_local_out_seen
//   2: tc_egress_non_local_seen
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} local_out_stats SEC(".maps");

static __always_inline void inc_stat(void *map, __u32 idx) {
    __u64 *v = bpf_map_lookup_elem(map, &idx);
    if (v) {
        __sync_fetch_and_add(v, 1);
    }
}

SEC("xdp")
int sb_meta_xdp(struct xdp_md *ctx) {
    // Only tag IPv4 / 802.1Q frames so background noise does not skew counts.
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    __u16 proto = bpf_ntohs(eth->h_proto);
    if (proto != ETH_P_IP && proto != ETH_P_8021Q) {
        return XDP_PASS;
    }

    if (bpf_xdp_adjust_meta(ctx, -SB_META_SIZE) != 0) {
        inc_stat(&meta_stats, 1);
        return XDP_PASS;
    }

    void *data_meta = (void *)(long)ctx->data_meta;
    data = (void *)(long)ctx->data;
    if (data_meta + SB_META_SIZE > data) {
        inc_stat(&meta_stats, 1);
        return XDP_PASS;
    }
    *(__u32 *)data_meta = SB_META_MAGIC;
    inc_stat(&meta_stats, 0);
    return XDP_PASS;
}

SEC("tc")
int sb_meta_tc_in(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return TC_ACT_OK;
    }
    __u16 proto = bpf_ntohs(eth->h_proto);
    if (proto != ETH_P_IP && proto != ETH_P_8021Q) {
        return TC_ACT_OK;
    }

    void *data_meta = (void *)(long)skb->data_meta;
    if (data_meta + SB_META_SIZE <= data && *(__u32 *)data_meta == SB_META_MAGIC) {
        inc_stat(&meta_stats, 2);
    } else {
        inc_stat(&meta_stats, 3);
    }
    return TC_ACT_OK;
}

SEC("xdp")
int sb_antispoof_xdp(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return XDP_PASS;
    }
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_PASS;
    }
    __be32 saddr = iph->saddr;
    if (bpf_map_lookup_elem(&local_ips, &saddr)) {
        inc_stat(&local_out_stats, 0);
        return XDP_DROP;
    }
    return XDP_PASS;
}

SEC("tc")
int sb_local_out_tc_egress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return TC_ACT_OK;
    }
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return TC_ACT_OK;
    }
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return TC_ACT_OK;
    }
    __be32 saddr = iph->saddr;
    if (bpf_map_lookup_elem(&local_ips, &saddr)) {
        inc_stat(&local_out_stats, 1);
    } else {
        inc_stat(&local_out_stats, 2);
    }
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
