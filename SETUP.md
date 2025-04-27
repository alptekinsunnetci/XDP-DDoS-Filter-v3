# XDP DDoS Filter v3 - Kurulum, Test ve Optimizasyon Rehberi

## 1. Sunucu / Cihaz Hazırlığı

Minimum sistem gereksinimleri:
- Debian 12 veya Ubuntu 22.04 önerilir
- Kernel 5.15 veya üzeri
- CPU: 2 Core +
- RAM: 2GB +
- Network kartı: XDP destekli (generic ile de çalışır)

### Gerekli paketler:
```bash
sudo apt update
sudo apt install clang llvm libbpf-dev libelf-dev gcc make zlib1g-dev bpftool curl hping3
```

---

## 2. Projeyi Aç

```bash
unzip xdp_ddos_filter_v3_full.zip
cd xdp_ddos_filter_v3
```

---

## 3. Derleme

```bash
make
```

Bu komut `build/` klasörüne gerekli binaryleri oluşturur.

---

## 4. XDP Programını Yükle

```bash
sudo ./build/loader eth0
```

Yükleme sonrası:
```bash
ip link show dev eth0
```
çıktısında xdp bilgisi görünmelidir.

---

## 5. Kara Liste Güncelleme

```bash
sudo ./scripts/update_blacklist.sh
```

---

## 6. Trafik ve Saldırı İzleme

- Reputation yöneticisi:
```bash
sudo ./build/reputation_manager
```

- Trafik Sayaçları:
```bash
sudo ./build/monitor
```

- Gerçek zamanlı trafik/saldırı izleme:
```bash
sudo ./build/ddos_client
```

---

## 7. Bridge Kurulumu (Opsiyonel)

```bash
sudo ./scripts/setup_bridge.sh
```

---

## 8. Saldırı Testi (Opsiyonel)

```bash
sudo ./scripts/attack_simulator.sh eth0 192.168.1.100
```

---

## 9. Performans Ayarları (Opsiyonel)

### 9.1 XDP Native Mode
(Ethernet kartı destekliyorsa)

```bash
sudo ./build/loader eth0 native
```

### 9.2 Busy Polling
```bash
sudo sysctl -w net.core.busy_read=50
sudo sysctl -w net.core.busy_poll=50
```

### 9.3 RX Buffer Yükseltme
```bash
sudo ethtool -G eth0 rx 4096
```

---

## 10. Hata Ayıklama ve İstatistikler

- eBPF program listesi:
```bash
sudo bpftool prog
```

- XDP istatistikleri:
```bash
cat /sys/class/net/eth0/statistics/xdp_tx
cat /sys/class/net/eth0/statistics/xdp_drop
```

---

# SONUÇ

- DDoS saldırıları (SYN flood, UDP flood, Reflection, Carpet bombing vs) anında tespit edilir.
- IP'ler reputation puanına göre otomatik kara listeye alınır.
- IP kara liste süre sonunda otomatik whitelist yapılır.
- Trafik istatistikleri ve saldırı tipleri canlı izlenir.
- Saf C dili, Saf Terminal çözümüdür.

---
