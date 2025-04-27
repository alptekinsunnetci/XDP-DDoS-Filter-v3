// user/webhook_notifier.c

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <bpf/bpf.h>
#include <arpa/inet.h>
#include <time.h>
#include <curl/curl.h>

#define BLACKLIST_MAP_PATH "/sys/fs/bpf/blacklist_map"
#define ATTACK_TYPE_MAP_PATH "/sys/fs/bpf/attack_type_map"
#define WEBHOOK_URL "https://hook.rtbh.com.tr/webhook"

#define SCAN_INTERVAL_SEC 1

// Webhook gönderim fonksiyonu
void send_webhook(const char *ip_str, const char *attack_type)
{
    CURL *curl;
    CURLcode res;
    char postfields[512];

    time_t now = time(NULL);
    struct tm *tm_info = gmtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", tm_info);

    snprintf(postfields, sizeof(postfields),
             "{\"ip\": \"%s\", \"attack_type\": \"%s\", \"timestamp\": \"%s\"}",
             ip_str, attack_type, timestamp);

    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl = curl_easy_init();
    if (curl) {
        curl_easy_setopt(curl, CURLOPT_URL, WEBHOOK_URL);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, postfields);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);

        res = curl_easy_perform(curl);
        if (res != CURLE_OK)
            fprintf(stderr, "Webhook gönderilemedi: %s\n", curl_easy_strerror(res));
        else
            printf("[+] Webhook gönderildi: %s\n", postfields);

        curl_easy_cleanup(curl);
    }
    curl_global_cleanup();
}

// Attack tipini stringe çevir
const char* attack_type_to_string(__u32 attack_type)
{
    switch (attack_type) {
        case 0x01: return "SYN_FLOOD";
        case 0x02: return "ACK_FLOOD";
        case 0x04: return "UDP_FLOOD";
        case 0x08: return "ICMP_FLOOD";
        case 0x10: return "FRAGMENTATION_FLOOD";
        case 0x20: return "REFLECTION_ATTACK";
        case 0x40: return "SLOWLORIS_ATTACK";
        case 0x80: return "CARPETBOMB_ATTACK";
        default:   return "UNKNOWN_ATTACK";
    }
}

int main()
{
    int blacklist_map_fd = bpf_obj_get(BLACKLIST_MAP_PATH);
    int attack_type_map_fd = bpf_obj_get(ATTACK_TYPE_MAP_PATH);

    if (blacklist_map_fd < 0 || attack_type_map_fd < 0) {
        perror("BPF haritası açılamadı");
        return 1;
    }

    __u32 ip_key = 0;
    __u32 next_key;
    __u8 dummy;

    while (1) {
        if (bpf_map_get_next_key(blacklist_map_fd, NULL, &ip_key) == 0) {
            do {
                if (bpf_map_lookup_elem(blacklist_map_fd, &ip_key, &dummy) == 0) {
                    char ip_str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &ip_key, ip_str, sizeof(ip_str));

                    __u32 attack_type;
                    if (bpf_map_lookup_elem(attack_type_map_fd, &ip_key, &attack_type) == 0) {
                        const char *attack_str = attack_type_to_string(attack_type);
                        send_webhook(ip_str, attack_str);
                    } else {
                        send_webhook(ip_str, "UNKNOWN");
                    }

                    // Webhook gönderildikten sonra tekrar gönderilmesin diye kaydı silebiliriz
                    bpf_map_delete_elem(blacklist_map_fd, &ip_key);
                    bpf_map_delete_elem(attack_type_map_fd, &ip_key);
                }
            } while (bpf_map_get_next_key(blacklist_map_fd, &ip_key, &next_key) == 0 && (ip_key = next_key) == next_key);
        }

        sleep(SCAN_INTERVAL_SEC);
    }

    close(blacklist_map_fd);
    close(attack_type_map_fd);

    return 0;
}
