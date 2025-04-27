#!/bin/bash
# scripts/update_blacklist.sh
# Kara listeyi RTBH listesinden günceller

set -e

if [ ! -f ./build/updater ]; then
    echo "[!] Updater binary not found. Run 'make' first."
    exit 1
fi

echo "[*] Updating blacklist..."
sudo ./build/updater
echo "[+] Blacklist update complete."
