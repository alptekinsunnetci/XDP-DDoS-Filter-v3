// user/reputation_manager.c
// Kara listedeki IP'leri süre dolunca kaldırır

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/bpf.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>

#include "common.h"

#define UNBAN_TIMEOUT 600 // saniye (10 dakika)

void cleanup_blacklist() {
    int blacklist_fd = bpf_obj_get(BLACKLIST_MAP_PATH);
    int timestamp_fd = bpf_obj_get(TIMESTAMP_MAP_PATH);
    int reputation_fd = bpf_obj_get(REPUTATION_MAP_PATH);

    if (blacklist_fd < 0 || timestamp_fd < 0 || reputation_fd < 0) {
        perror("bpf_obj_get");
        return;
    }

    __u32 key = 0, next_key;
    __u8 dummy;
    __u64 timestamp;
    time_t now = time(NULL);

    while (bpf_map_get_next_key(blacklist_fd, &key, &next_key) == 0) {
        if (bpf_map_lookup_elem(timestamp_fd, &next_key, &timestamp) == 0) {
            if ((now - timestamp) > UNBAN_TIMEOUT) {
                bpf_map_delete_elem(blacklist_fd, &next_key);
                bpf_map_delete_elem(timestamp_fd, &next_key);
                bpf_map_delete_elem(reputation_fd, &next_key);

                struct in_addr addr;
                addr.s_addr = next_key;
                printf("[UNBAN] IP: %s removed from blacklist\n", inet_ntoa(addr));
            }
        }
        key = next_key;
    }
}

int main() {
    while (1) {
        cleanup_blacklist();
        sleep(30);
    }
    return 0;
}
