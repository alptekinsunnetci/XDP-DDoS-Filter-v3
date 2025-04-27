// user/loader.c

#include <stdio.h>
#include <stdlib.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <string.h>
#include <net/if.h>
#include <errno.h>

#include "common.h"

int main(int argc, char **argv) {
    struct bpf_object *obj;
    int prog_fd, ifindex, err;
    struct bpf_program *prog;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <interface>\n", argv[0]);
        return 1;
    }

    ifindex = if_nametoindex(argv[1]);
    if (!ifindex) {
        perror("if_nametoindex");
        return 1;
    }

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    obj = bpf_object__open_file(DEFAULT_BPF_OBJ, NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "Error opening BPF object file\n");
        return 1;
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Error loading BPF object\n");
        return 1;
    }

    prog = bpf_object__find_program_by_title(obj, DEFAULT_PROG_SECTION);
    if (!prog) {
        fprintf(stderr, "Program section not found\n");
        return 1;
    }

    prog_fd = bpf_program__fd(prog);
    if (prog_fd < 0) {
        fprintf(stderr, "Invalid program fd\n");
        return 1;
    }

    err = bpf_set_link_xdp_fd(ifindex, prog_fd, 0);
    if (err < 0) {
        fprintf(stderr, "Failed to attach XDP program to %s: %s\n", argv[1], strerror(-err));
        return 1;
    }

    printf("XDP program loaded on interface %s\n", argv[1]);
    return 0;
}
