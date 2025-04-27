// user/updater.c
// IP Kara Listesini https://list.rtbh.com.tr/output.txt adresinden günceller

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "common.h"

#define IP_LIST_URL "https://list.rtbh.com.tr/output.txt"

void update_blacklist(int map_fd, FILE *fp) {
    char line[128];
    __u32 ip;
    __u8 val = 1;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = 0;
        if (inet_pton(AF_INET, line, &ip) != 1) {
            fprintf(stderr, "Invalid IP: %s\n", line);
            continue;
        }
        if (bpf_map_update_elem(map_fd, &ip, &val, BPF_ANY) != 0) {
            perror("bpf_map_update_elem");
        }
    }
}

int main() {
    FILE *fp;
    int map_fd;
    char cmd[256];

    snprintf(cmd, sizeof(cmd), "curl -fsSL %s", IP_LIST_URL);
    fp = popen(cmd, "r");
    if (!fp) {
        perror("popen curl");
        return 1;
    }

    map_fd = bpf_obj_get(BLACKLIST_MAP_PATH);
    if (map_fd < 0) {
        perror("bpf_obj_get blacklist_map");
        pclose(fp);
        return 1;
    }

    update_blacklist(map_fd, fp);

    pclose(fp);

    printf("Blacklist updated from %s\n", IP_LIST_URL);

    return 0;
}
