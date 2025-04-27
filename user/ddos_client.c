// user/ddos_client.c
// Gerçek zamanlı IP bazlı trafik ve saldırı tiplerini terminalde gösterir
// Ayrıca logları traffic_log.csv dosyasına kaydeder

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/bpf.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>

#include "common.h"

#define CLEAR_SCREEN() printf("\033[2J\033[H")

void print_traffic_stats(FILE *csv_fp) {
    int traffic_fd = bpf_obj_get(TRAFFIC_MAP_PATH);
    int attack_fd = bpf_obj_get(ATTACK_TYPE_MAP_PATH);
    int reputation_fd = bpf_obj_get(REPUTATION_MAP_PATH);

    if (traffic_fd < 0 || attack_fd < 0 || reputation_fd < 0) {
        perror("bpf_obj_get");
        return;
    }

    __u32 key = 0, next_key;
    struct traffic_stat stat;
    __u32 attack_type;
    __u32 reputation;

    printf("%-18s %-10s %-10s %-30s %-10s\n", "IP Address", "Packets", "Bytes", "Attack Type", "Reputation");
    printf("-------------------------------------------------------------------------------------------\n");

    time_t now = time(NULL);
    char timestr[64];
    strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", localtime(&now));

    while (bpf_map_get_next_key(traffic_fd, &key, &next_key) == 0) {
        if (bpf_map_lookup_elem(traffic_fd, &next_key, &stat) == 0) {
            struct in_addr addr;
            addr.s_addr = next_key;

            char attack_desc[128] = "-";
            if (bpf_map_lookup_elem(attack_fd, &next_key, &attack_type) == 0) {
                strcpy(attack_desc, ""); // reset
                if (attack_type & 0x01) strcat(attack_desc, " SYN_FLOOD");
                if (attack_type & 0x02) strcat(attack_desc, " ACK_FLOOD");
                if (attack_type & 0x04) strcat(attack_desc, " UDP_FLOOD");
                if (attack_type & 0x08) strcat(attack_desc, " ICMP_FLOOD");
                if (attack_type & 0x10) strcat(attack_desc, " FRAGMENT");
                if (attack_type & 0x20) strcat(attack_desc, " REFLECTION");
                if (attack_type & 0x40) strcat(attack_desc, " SLOWLORIS");
                if (attack_type & 0x80) strcat(attack_desc, " CARPETBOMB");
                if (strlen(attack_desc) == 0)
                    strcpy(attack_desc, "-");
            }

            if (bpf_map_lookup_elem(reputation_fd, &next_key, &reputation) != 0) {
                reputation = 0;
            }

            printf("%-18s %-10llu %-10llu %-30s %-10u\n",
                inet_ntoa(addr),
                stat.packets,
                stat.bytes,
                attack_desc,
                reputation
            );

            if (csv_fp) {
                fprintf(csv_fp, "%s,%s,%llu,%llu,%s,%u\n",
                    timestr,
                    inet_ntoa(addr),
                    stat.packets,
                    stat.bytes,
                    attack_desc,
                    reputation
                );
                fflush(csv_fp);
            }
        }
        key = next_key;
    }
}

int main() {
    FILE *csv_fp = fopen("traffic_log.csv", "a");
    if (!csv_fp) {
        perror("fopen traffic_log.csv");
        exit(1);
    }

    while (1) {
        CLEAR_SCREEN();
        printf("=== Real-Time DDoS Traffic Monitor ===\n\n");
        print_traffic_stats(csv_fp);
        sleep(5);
    }

    fclose(csv_fp);
    return 0;
}
