#!/usr/bin/env bash
# langhost system installer for Kali Linux / Raspberry Pi (arm64/armv7)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[-] Run with sudo: sudo scripts/install.sh"
    exit 1
fi

echo "[*] Installing system dependencies..."
apt-get update -qq
apt-get install -y -qq nmap libpcap-dev avahi-utils python3-pip python3-venv curl

ARCH=$(uname -m)
echo "[*] Detected arch: $ARCH"

RUSTSCAN_URL=""
case "$ARCH" in
    aarch64|arm64)  RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-aarch64-linux.zip" ;;
    armv7l|armhf)   RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-armv7-linux.zip" ;;
    x86_64)         RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-x86_64-linux.zip" ;;
    *) echo "[-] Unsupported arch: $ARCH"; exit 1 ;;
esac

if ! command -v rustscan >/dev/null 2>&1; then
    echo "[*] Installing rustscan from $RUSTSCAN_URL"
    TMP=$(mktemp -d)
    curl -fsSL "$RUSTSCAN_URL" -o "$TMP/rustscan.zip"
    apt-get install -y -qq unzip >/dev/null
    unzip -o "$TMP/rustscan.zip" -d "$TMP"
    install -m 0755 "$TMP"/rustscan* /usr/local/bin/rustscan || install -m 0755 "$TMP"/rustscan /usr/local/bin/rustscan
    rm -rf "$TMP"
    echo "[+] rustscan installed at /usr/local/bin/rustscan"
else
    echo "[+] rustscan already installed"
fi

if ! command -v pipx >/dev/null 2>&1; then
    echo "[*] Installing pipx"
    apt-get install -y -qq pipx
    pipx ensurepath
fi

echo
echo "[+] System deps ready. Now run:"
echo "    pipx install .      # installs the 'langhost' command globally"
echo "    sudo langhost       # run a scan"
