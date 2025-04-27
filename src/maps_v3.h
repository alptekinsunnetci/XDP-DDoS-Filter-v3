// src/maps_v3.h
#ifndef __MAPS_V3_H__
#define __MAPS_V3_H__

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// Kara Liste: IP -> 1
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u8);
} blacklist_map SEC(".maps");

// Beyaz Liste: IP -> 1
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 50000);
    __type(key, __u32);
    __type(value, __u8);
} whitelist_map SEC(".maps");

// IP Reputation Skoru: IP -> reputation score (0-1000+)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u32);
} reputation_map SEC(".maps");

// IP Kara Liste Süresi: IP -> timestamp (epoch saniye)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} timestamp_map SEC(".maps");

// IP Trafik Sayacı: IP -> packet count + byte count
struct traffic_stat {
    __u64 packets;
    __u64 bytes;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, struct traffic_stat);
} traffic_map SEC(".maps");

// IP Bazlı SYN Paket Sayaçları
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} syn_counter_map SEC(".maps");

// IP Bazlı ACK Paket Sayaçları
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} ack_counter_map SEC(".maps");

// IP Bazlı UDP Paket Sayaçları
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} udp_counter_map SEC(".maps");

// IP Bazlı ICMP Paket Sayaçları
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} icmp_counter_map SEC(".maps");

// IP Bazlı TCP Flow Başlangıç Zamanı (Slowloris vs için)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} flow_start_map SEC(".maps");

// IP Bazlı Saldırı Tipi Etiketi: IP -> attack_type (bitmask)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u32);
} attack_type_map SEC(".maps");

// IP Fragment Takibi: IP -> frag_count
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} frag_counter_map SEC(".maps");

#endif
