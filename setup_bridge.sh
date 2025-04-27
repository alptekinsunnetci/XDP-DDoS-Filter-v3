#!/bin/bash

set -e

BRIDGE_NAME="br0"

if [ "$#" -lt 2 ]; then
    echo "Kullanım: $0 <uplink_interface> <downlink_interface> [<extra_interfaces>...]"
    echo "Örnek: $0 eth0 eth1 ens3"
    exit 1
fi

# Bridge oluşturulmuş mu kontrol et
if ip link show "$BRIDGE_NAME" > /dev/null 2>&1; then
    echo "[+] Bridge zaten mevcut: $BRIDGE_NAME"
else
    echo "[+] Bridge oluşturuluyor: $BRIDGE_NAME"
    ip link add name "$BRIDGE_NAME" type bridge
fi

# Bridge'ı aktif et
ip link set "$BRIDGE_NAME" up

# IP ve IPv6 forwarding aktif et
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding

# br_netfilter modülü yüklü mü kontrol et
if lsmod | grep -q br_netfilter; then
    echo "[+] br_netfilter modülü yüklü."
else
    echo "[+] br_netfilter modülü yükleniyor."
    modprobe br_netfilter
fi

# sysctl ayarları
sysctl -w net.bridge.bridge-nf-call-iptables=1
sysctl -w net.bridge.bridge-nf-call-ip6tables=1
sysctl -w net.bridge.bridge-nf-call-arptables=1

# Tüm verilen interface'leri bridge'e ekle
for iface in "$@"; do
    echo "[+] Interface ekleniyor: $iface → $BRIDGE_NAME"
    # Interface'ı down yap, bridge'e ekle, tekrar up yap
    ip link set "$iface" down
    ip link set "$iface" master "$BRIDGE_NAME"
    ip link set "$iface" up
    # Promisc mode aktif et
    ip link set "$iface" promisc on
done

# Bridge promisc mode aktif et
ip link set "$BRIDGE_NAME" promisc on

# İstersen ufak iptables kuralı koy: (forward edilen paketlere izin ver)
iptables -P FORWARD ACCEPT

echo "[+] Kurulum tamamlandı. Bridge $BRIDGE_NAME aktif."
ip addr show "$BRIDGE_NAME"
