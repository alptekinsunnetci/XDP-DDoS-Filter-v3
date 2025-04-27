#!/bin/bash
# scripts/setup_bridge.sh
# Ethernet kartlarını bridge moduna alır

set -e

BRIDGE=br0
IFACE1=eth0
IFACE2=eth1

echo "[*] Creating bridge: $BRIDGE"

ip link add name $BRIDGE type bridge

ip link set $IFACE1 master $BRIDGE
ip link set $IFACE2 master $BRIDGE

ip link set $IFACE1 up
ip link set $IFACE2 up
ip link set $BRIDGE up

sysctl -w net.ipv4.ip_forward=0

echo "[+] Bridge $BRIDGE is up with $IFACE1 and $IFACE2 attached."
