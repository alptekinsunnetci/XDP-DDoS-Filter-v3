# Makefile for xdp_ddos_filter_v3

LIBBPF_DIR ?= /usr/include/bpf
CFLAGS = -O2 -g -Wall -I$(LIBBPF_DIR) -I./src
LDFLAGS = -lelf -lz -lbpf

BPF_CLANG = clang
BPF_LLVM_STRIP = llvm-strip

SRC_DIR = src
USER_DIR = user
BUILD_DIR = build

BPF_OBJ = $(BUILD_DIR)/ddos_filter_v3.o
LOADER = $(BUILD_DIR)/loader
UPDATER = $(BUILD_DIR)/updater
MONITOR = $(BUILD_DIR)/monitor
REPMANAGER = $(BUILD_DIR)/reputation_manager
CLIENT = $(BUILD_DIR)/ddos_client

all: $(BPF_OBJ) $(LOADER) $(UPDATER) $(MONITOR) $(REPMANAGER) $(CLIENT)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BPF_OBJ): $(SRC_DIR)/ddos_filter_v3.c | $(BUILD_DIR)
	$(BPF_CLANG) -O2 -target bpf -c $< -o $@
	$(BPF_LLVM_STRIP) -g $@

$(LOADER): $(USER_DIR)/loader.c | $(BUILD_DIR)
	gcc $(CFLAGS) $< -o $@ $(LDFLAGS)

$(UPDATER): $(USER_DIR)/updater.c | $(BUILD_DIR)
	gcc $(CFLAGS) $< -o $@ $(LDFLAGS)

$(MONITOR): $(USER_DIR)/monitor.c | $(BUILD_DIR)
	gcc $(CFLAGS) $< -o $@ $(LDFLAGS)

$(REPMANAGER): $(USER_DIR)/reputation_manager.c | $(BUILD_DIR)
	gcc $(CFLAGS) $< -o $@ $(LDFLAGS)

$(CLIENT): $(USER_DIR)/ddos_client.c | $(BUILD_DIR)
	gcc $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -rf $(BUILD_DIR)

.PHONY: all clean
