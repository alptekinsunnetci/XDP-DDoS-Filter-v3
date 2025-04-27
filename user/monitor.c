// user/monitor.c
// SYN / ACK / UDP / ICMP sayaçlarını izler

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/bpf.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "common.h"

void dump_map(const char *map_path, const char *label) {
    int map_fd = bpf_obj_get(map_path);
    if (map_fd < 0) {
        perror("bpf_obj_get");
        return;
    }

    __u32 key = 0, next_key;
    __u64 value;

    printf("\n=== %s ===\n", label);

    while (bpf_map_get_next_key(map_fd, &key, &next_key) == 0) {
        if (bpf_map_lookup_elem(map_fd, &next_key, &value) == 0) {
            struct in_addr addr;
            addr.s_addr = next_key;
            printf("IP: %-15s | Count: %llu\n", inet_ntoa(addr), value);
        }
        key = next_key;
    }
}

int main() {
    dump_map(SYNCOUNTER_MAP_PATH, "SYN Counter");
    dump_map(ACKCOUNTER_MAP_PATH, "ACK Counter");
    dump_map(UDPCOUNTER_MAP_PATH, "UDP Counter");
    dump_map(ICMPCOUNTER_MAP_PATH, "ICMP Counter");
    return 0;
}
