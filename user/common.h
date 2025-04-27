// user/common.h
#ifndef __COMMON_H__
#define __COMMON_H__

#define BLACKLIST_MAP_PATH "/sys/fs/bpf/blacklist_map"
#define WHITELIST_MAP_PATH "/sys/fs/bpf/whitelist_map"
#define REPUTATION_MAP_PATH "/sys/fs/bpf/reputation_map"
#define TIMESTAMP_MAP_PATH "/sys/fs/bpf/timestamp_map"
#define TRAFFIC_MAP_PATH "/sys/fs/bpf/traffic_map"
#define SYNCOUNTER_MAP_PATH "/sys/fs/bpf/syn_counter_map"
#define ACKCOUNTER_MAP_PATH "/sys/fs/bpf/ack_counter_map"
#define UDPCOUNTER_MAP_PATH "/sys/fs/bpf/udp_counter_map"
#define ICMPCOUNTER_MAP_PATH "/sys/fs/bpf/icmp_counter_map"
#define FLOW_START_MAP_PATH "/sys/fs/bpf/flow_start_map"
#define ATTACK_TYPE_MAP_PATH "/sys/fs/bpf/attack_type_map"
#define FRAGCOUNTER_MAP_PATH "/sys/fs/bpf/frag_counter_map"

#define DEFAULT_BPF_OBJ "./build/ddos_filter_v3.o"
#define DEFAULT_PROG_SECTION "xdp"

#endif
