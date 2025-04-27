# XDP DDoS Filter v3

Bu proje XDP/eBPF kullanarak aşağıdaki saldırılara karşı tam koruma sağlar:

- SYN Flood
- SYN-ACK Flood
- ACK Flood
- Null/Xmas Scans
- UDP Flood
- UDP Amplification (DNS, NTP, SNMP)
- Carpet Bombing Detection
- ICMP Flood
- Ping of Death
- IP Fragmentation Abuse (Teardrop, Nuke)
- TCP Slowloris Attack
- Reflection Attacks

## Özellikler

- Dinamik IP Reputation sistemi
- Kara Liste / Beyaz Liste yönetimi
- Trafik boyutu ve paket sayaçları
- IP bazlı saldırı tipi tagging
- Canlı trafik izleme (`ddos_client`) C dili ile

## Gereksinimler

```bash
sudo apt update
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev gcc make bpftool hping3 curl
```

## Kurulum

```bash
make
```

## Kullanım

```bash
sudo ./build/loader eth0
sudo ./build/reputation_manager
sudo ./build/monitor
sudo ./build/ddos_client
```

## Saldırı Simülasyonu

```bash
sudo ./scripts/attack_simulator.sh eth0 192.168.1.100
```

## Bridge Kurulumu

```bash
sudo ./scripts/setup_bridge.sh
```
