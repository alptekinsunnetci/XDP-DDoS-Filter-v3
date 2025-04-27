#!/bin/bash
# install.sh
# Hızlı Kurulum ve Başlatma Scripti

set -e

IFACE=${1:-eth0}

echo "[*] Sistem bağımlılıkları kuruluyor..."
sudo apt update
sudo apt install -y clang llvm libbpf-dev libelf-dev gcc make zlib1g-dev bpftool curl hping3 ethtool

echo "[*] Proje derleniyor..."
make

echo "[*] XDP programı yükleniyor (interface: $IFACE)..."
sudo ./build/loader $IFACE

echo "[*] Kara liste güncelleniyor..."
sudo ./scripts/update_blacklist.sh

echo "[*] Reputation Manager başlatılıyor..."
nohup sudo ./build/reputation_manager > /dev/null 2>&1 &

sleep 2

echo "[*] Trafik sayaç izleyici başlatılıyor..."
nohup sudo ./build/monitor > /dev/null 2>&1 &

sleep 2

echo "[*] Gerçek zamanlı trafik izleyici başlatılıyor..."
sudo ./build/ddos_client
