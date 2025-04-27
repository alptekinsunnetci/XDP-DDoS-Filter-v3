// src/ddos_filter_v3.c

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>

#include "maps_v3.h"

#define REPUTATION_THRESHOLD 1000
#define SOFT_THROTTLE_MIN 300
#define SOFT_THROTTLE_MAX 800

#define BASE_SYN_THRESHOLD 300
#define BASE_ACK_THRESHOLD 600
#define BASE_UDP_THRESHOLD 1500
#define BASE_ICMP_THRESHOLD 500
#define FRAG_THRESHOLD 100
#define CARPETBOMB_LIMIT 30

#define PENALTY_SYN 5
#define PENALTY_ACK 3
#define PENALTY_UDP 4
#define PENALTY_ICMP 2
#define PENALTY_FRAGMENT 10
#define PENALTY_SLOWLORIS 20
#define PENALTY_AMPLIFICATION 30

#define FLOW_TIMEOUT 60

#define ATTACK_SYN_FLOOD 0x01
#define ATTACK_ACK_FLOOD 0x02
#define ATTACK_UDP_FLOOD 0x04
#define ATTACK_ICMP_FLOOD 0x08
#define ATTACK_FRAGMENTATION 0x10
#define ATTACK_REFLECTION 0x20
#define ATTACK_SLOWLORIS 0x40
#define ATTACK_CARPETBOMB 0x80

// Soft throttle mechanism
static __always_inline int soft_throttle_decision(__u32 src_ip)
{
    __u32 *rep_ptr = bpf_map_lookup_elem(&reputation_map, &src_ip);
    if (!rep_ptr)
        return XDP_PASS;

    __u32 rep = *rep_ptr;
    if (rep >= SOFT_THROTTLE_MIN && rep <= SOFT_THROTTLE_MAX) {
        if ((src_ip ^ bpf_ktime_get_ns()) & 1)
            return XDP_PASS;
        else
            return XDP_DROP;
    }

    return XDP_PASS;
}

// Dynamic threshold calculations
static __always_inline __u32 get_dynamic_syn_threshold()
{
    __u32 key = 0;
    __u64 *pps = bpf_map_lookup_elem(&global_packet_counter_map, &key);
    if (!pps)
        return BASE_SYN_THRESHOLD;

    if (*pps > 50000)
        return BASE_SYN_THRESHOLD / 4;
    else if (*pps > 10000)
        return BASE_SYN_THRESHOLD / 2;
    else
        return BASE_SYN_THRESHOLD;
}

static __always_inline __u32 get_dynamic_udp_threshold()
{
    __u32 key = 0;
    __u64 *pps = bpf_map_lookup_elem(&global_packet_counter_map, &key);
    if (!pps)
        return BASE_UDP_THRESHOLD;

    if (*pps > 50000)
        return BASE_UDP_THRESHOLD / 4;
    else if (*pps > 10000)
        return BASE_UDP_THRESHOLD / 2;
    else
        return BASE_UDP_THRESHOLD;
}

static __always_inline __u32 get_dynamic_icmp_threshold()
{
    __u32 key = 0;
    __u64 *pps = bpf_map_lookup_elem(&global_packet_counter_map, &key);
    if (!pps)
        return BASE_ICMP_THRESHOLD;

    if (*pps > 50000)
        return BASE_ICMP_THRESHOLD / 4;
    else if (*pps > 10000)
        return BASE_ICMP_THRESHOLD / 2;
    else
        return BASE_ICMP_THRESHOLD;
}

SEC("xdp")
int ddos_filter_prog_v3(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (struct iphdr *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;

    if (ip->ihl < 5 || ip->version != 4)
        return XDP_DROP;
    if (ip->tot_len == 0)
        return XDP_DROP;

    // Paket başına global counter artışı
    __u32 gkey = 0;
    __u64 *gcount = bpf_map_lookup_elem(&global_packet_counter_map, &gkey);
    if (gcount)
        __sync_fetch_and_add(gcount, 1);

    // Whitelist kontrolü
    __u8 *white = bpf_map_lookup_elem(&whitelist_map, &src_ip);
    if (white)
        return XDP_PASS;

    // Blacklist kontrolü
    __u8 *black = bpf_map_lookup_elem(&blacklist_map, &src_ip);
    if (black)
        return XDP_DROP;

    // Trafik sayaçları
    struct traffic_stat *stat = bpf_map_lookup_elem(&traffic_map, &src_ip);
    struct traffic_stat zero = {0};
    if (!stat) {
        bpf_map_update_elem(&traffic_map, &src_ip, &zero, BPF_ANY);
        stat = bpf_map_lookup_elem(&traffic_map, &src_ip);
    }
    if (stat) {
        __sync_fetch_and_add(&stat->packets, 1);
        __sync_fetch_and_add(&stat->bytes, (__u64)(data_end - data));
    }

    // Fragmentation detection
    if (ip->frag_off & __constant_htons(0x1FFF)) {
        __u64 *frag_count = bpf_map_lookup_elem(&frag_counter_map, &src_ip);
        __u64 new_frag = 1;
        if (frag_count)
            new_frag = *frag_count + 1;
        bpf_map_update_elem(&frag_counter_map, &src_ip, &new_frag, BPF_ANY);

        if (new_frag > FRAG_THRESHOLD) {
            __u32 attack = ATTACK_FRAGMENTATION;
            bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
            __u32 rep = PENALTY_FRAGMENT;
            bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
            if (rep >= REPUTATION_THRESHOLD)
                goto blacklist;
            return soft_throttle_decision(src_ip);
        }
    }
    // Carpet Bombing detection
    __u64 src_dst_key = ((__u64)src_ip << 32) | (__u64)dst_ip;
    __u8 dummy = 1;
    bpf_map_update_elem(&src_dst_map, &src_dst_key, &dummy, BPF_ANY);

    __u32 counter = 0;
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        __u64 lookup_key = ((__u64)src_ip << 32) | i;
        if (bpf_map_lookup_elem(&src_dst_map, &lookup_key))
            counter++;
    }

    if (counter > CARPETBOMB_LIMIT) {
        __u32 attack = ATTACK_CARPETBOMB;
        bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
        __u32 rep = 100;
        bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
        if (rep >= REPUTATION_THRESHOLD)
            goto blacklist;
        return soft_throttle_decision(src_ip);
    }

    // TCP protokolü kontrolü
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        // HTTP/HTTPS SYN flood detection
        if (tcp->syn && !tcp->ack &&
            (tcp->dest == __constant_htons(80) || tcp->dest == __constant_htons(443))) {

            __u64 *http_syn_count = bpf_map_lookup_elem(&http_syn_counter_map, &src_ip);
            __u64 new_http_syn = 1;
            if (http_syn_count)
                new_http_syn = *http_syn_count + 1;
            bpf_map_update_elem(&http_syn_counter_map, &src_ip, &new_http_syn, BPF_ANY);

            if (new_http_syn > 100) {
                __u32 attack = ATTACK_SYN_FLOOD;
                bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                __u32 rep = 50;
                bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                if (rep >= REPUTATION_THRESHOLD)
                    goto blacklist;
                return soft_throttle_decision(src_ip);
            }
        }

        // Normal SYN flood detection
        if (tcp->syn && !tcp->ack) {
            __u64 *syn_count = bpf_map_lookup_elem(&syn_counter_map, &src_ip);
            __u64 new_syn = 1;
            if (syn_count)
                new_syn = *syn_count + 1;
            bpf_map_update_elem(&syn_counter_map, &src_ip, &new_syn, BPF_ANY);

            if (new_syn > get_dynamic_syn_threshold()) {
                __u32 attack = ATTACK_SYN_FLOOD;
                bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                __u32 rep = PENALTY_SYN;
                bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                if (rep >= REPUTATION_THRESHOLD)
                    goto blacklist;
                return soft_throttle_decision(src_ip);
            }
        }

        // ACK flood detection
        if (tcp->ack && !tcp->syn && !tcp->fin && !tcp->rst) {
            __u64 *ack_count = bpf_map_lookup_elem(&ack_counter_map, &src_ip);
            __u64 new_ack = 1;
            if (ack_count)
                new_ack = *ack_count + 1;
            bpf_map_update_elem(&ack_counter_map, &src_ip, &new_ack, BPF_ANY);

            if (new_ack > BASE_ACK_THRESHOLD) {
                __u32 attack = ATTACK_ACK_FLOOD;
                bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                __u32 rep = PENALTY_ACK;
                bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                if (rep >= REPUTATION_THRESHOLD)
                    goto blacklist;
                return soft_throttle_decision(src_ip);
            }
        }

        // Slowloris detection
        if (tcp->syn && !tcp->ack) {
            __u64 ts = bpf_ktime_get_sec();
            bpf_map_update_elem(&flow_start_map, &src_ip, &ts, BPF_ANY);
        }

        __u64 *flow_start = bpf_map_lookup_elem(&flow_start_map, &src_ip);
        if (flow_start) {
            __u64 now = bpf_ktime_get_sec();
            if ((now - *flow_start) > FLOW_TIMEOUT) {
                __u32 attack = ATTACK_SLOWLORIS;
                bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                __u32 rep = PENALTY_SLOWLORIS;
                bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                bpf_map_delete_elem(&flow_start_map, &src_ip);
                if (rep >= REPUTATION_THRESHOLD)
                    goto blacklist;
                return soft_throttle_decision(src_ip);
            }
        }
    }
    // UDP protokolü kontrolü
    else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;

        __u64 *udp_count = bpf_map_lookup_elem(&udp_counter_map, &src_ip);
        __u64 new_udp = 1;
        if (udp_count)
            new_udp = *udp_count + 1;
        bpf_map_update_elem(&udp_counter_map, &src_ip, &new_udp, BPF_ANY);

        if (new_udp > get_dynamic_udp_threshold()) {
            __u32 attack = ATTACK_UDP_FLOOD;
            bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
            __u32 rep = PENALTY_UDP;
            bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
            if (rep >= REPUTATION_THRESHOLD)
                goto blacklist;
            return soft_throttle_decision(src_ip);
        }

        // UDP Payload Signature Analysis (Reflection attack detection)
        void *payload = (void *)(udp + 1);
        int payload_len = data_end - payload;

        if (payload_len >= 4) {
            __u8 sig[4];
            __builtin_memcpy(&sig, payload, 4);

            // NTP monlist signature: 0x17 00 03 2a
            if (sig[0] == 0x17 && sig[1] == 0x00 && sig[2] == 0x03 && sig[3] == 0x2a) {
                __u32 attack = ATTACK_REFLECTION;
                bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                __u32 rep = PENALTY_AMPLIFICATION * 5;
                bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                if (rep >= REPUTATION_THRESHOLD)
                    goto blacklist;
                return soft_throttle_decision(src_ip);
            }
        }

        if (payload_len >= 12) {
            // DNS QTYPE kontrolü (QTYPE=255 => ANY query)
            __u8 *dns_ptr = payload + 12;
            if ((void *)(dns_ptr + 2) <= data_end) {
                __u16 qtype;
                __builtin_memcpy(&qtype, dns_ptr, 2);
                qtype = __builtin_bswap16(qtype);
                if (qtype == 255) { // DNS ANY
                    __u32 attack = ATTACK_REFLECTION;
                    bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
                    __u32 rep = PENALTY_AMPLIFICATION * 5;
                    bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
                    if (rep >= REPUTATION_THRESHOLD)
                        goto blacklist;
                    return soft_throttle_decision(src_ip);
                }
            }
        }

        __u16 dest_port = __builtin_bswap16(udp->dest);
        if (dest_port == 53 || dest_port == 123 || dest_port == 161) {
            __u32 attack = ATTACK_REFLECTION;
            bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
            __u32 rep = PENALTY_AMPLIFICATION;
            bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
            if (rep >= REPUTATION_THRESHOLD)
                goto blacklist;
            return soft_throttle_decision(src_ip);
        }
    }

    // ICMP protokolü kontrolü
    else if (ip->protocol == IPPROTO_ICMP) {
        struct icmphdr *icmp = (void *)(ip + 1);
        if ((void *)(icmp + 1) > data_end)
            return XDP_PASS;

        __u64 *icmp_count = bpf_map_lookup_elem(&icmp_counter_map, &src_ip);
        __u64 new_icmp = 1;
        if (icmp_count)
            new_icmp = *icmp_count + 1;
        bpf_map_update_elem(&icmp_counter_map, &src_ip, &new_icmp, BPF_ANY);

        if (new_icmp > get_dynamic_icmp_threshold()) {
            __u32 attack = ATTACK_ICMP_FLOOD;
            bpf_map_update_elem(&attack_type_map, &src_ip, &attack, BPF_ANY);
            __u32 rep = PENALTY_ICMP;
            bpf_map_update_elem(&reputation_map, &src_ip, &rep, BPF_ANY);
            if (rep >= REPUTATION_THRESHOLD)
                goto blacklist;
            return soft_throttle_decision(src_ip);
        }
    }

    return XDP_PASS;

blacklist:
    bpf_map_update_elem(&blacklist_map, &src_ip, &(const __u8){1}, BPF_ANY);
    __u64 now = bpf_ktime_get_sec();
    bpf_map_update_elem(&timestamp_map, &src_ip, &now, BPF_ANY);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
