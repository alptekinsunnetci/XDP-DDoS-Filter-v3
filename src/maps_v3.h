// src/maps_v3.h
#ifndef __MAPS_V3_H__
#define __MAPS_V3_H__

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// Kara Liste
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u8);
} blacklist_map SEC(".maps");

// Beyaz Liste
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 50000);
    __type(key, __u32);
    __type(value, __u8);
} whitelist_map SEC(".maps");

// Reputation Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u32);
} reputation_map SEC(".maps");

// Timestamp Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} timestamp_map SEC(".maps");

// Trafik Sayacı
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

// SYN Counter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} syn_counter_map SEC(".maps");

// ACK Counter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} ack_counter_map SEC(".maps");

// UDP Counter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} udp_counter_map SEC(".maps");

// ICMP Counter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} icmp_counter_map SEC(".maps");

// Flow Start Map (Slowloris Detection)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} flow_start_map SEC(".maps");

// Attack Type Map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u32);
} attack_type_map SEC(".maps");

// Fragment Counter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} frag_counter_map SEC(".maps");

// HTTP/HTTPS SYN Flood Counter  <---- EKLEDİĞİMİZ YENİ MAP
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 200000);
    __type(key, __u32);
    __type(value, __u64);
} http_syn_counter_map SEC(".maps");

#endif
