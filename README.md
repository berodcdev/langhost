<div align="center">

# langhost

**Stealth-first internal network mapper & asset inventory CLI for Kali Linux on Raspberry Pi.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Kali](https://img.shields.io/badge/platform-Kali%20Linux-367bf0.svg)](https://www.kali.org/)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Linter: ruff](https://img.shields.io/badge/linter-ruff-261230.svg)](https://github.com/astral-sh/ruff)

</div>

---

<!-- Replace this placeholder once you record the actual GIF with asciinema/terminalizer. -->
<p align="center">
  <img alt="langhost demo" src="docs/demo.gif" width="90%">
</p>

> **Tip:** Record your own GIF in 3 commands:
> ```bash
> pipx install .
> asciinema rec langhost-demo.cast -c "langhost --demo"
> agg langhost-demo.cast docs/demo.gif   # or: terminalizer render ...
> ```

## What it does

`langhost` discovers live hosts on the local network, fingerprints them
intelligently by crossing MAC OUI + mDNS / UPnP / open ports, and renders
everything in a modern `rich` terminal UI. It uses `rustscan` when available
for ultra-fast TCP enumeration, with a graceful fallback to `python-nmap`.

Built for **red team** and **defensive auditing** workflows on Raspberry Pi
with Kali Linux.

## Features (v0.2.0)

- **Host discovery** — ARP L2 sweep (root) + TCP/ICMP ping fallback (user)
- **Fingerprinting by scoring** — OUI vendor + mDNS (`_airplay`, `_googlecast`,
  `_hap`, `_alexa`, `_smb`…) + UPnP/SSDP + port signatures
- **Port scanning** — `rustscan → nmap -sV` or `python-nmap` fallback
- **Stealth / Ninja mode** (`--stealth`) — nmap T1, fragmentation, decoys,
  MAC spoofing temporal (rotation every 50 ARPs, plausible OUI prefixes)
- **Offensive enumeration** (`--enum-attacks`) — SMB null sessions,
  anonymous FTP, AD Domain Controller detection (port scoring + banner + LDAP rootDSE)
- **CVE correlation** (`--cve-lookup`) — `searchsploit` offline-first +
  NVD 2.0 API online with 7-day cache, severity-colored badges in the table
- **Exporters** — JSON (canonical schema), CSV, Metasploit `.rc`,
  Nmap XML (Dradis / Faraday / `db_import` compatible)
- **Beautiful terminal UI** — banner, per-stage panels, live progress bars,
  dynamic tables with category color coding + confidence bars
- **`langhost --demo`** — renders a synthetic network (DC, macOS, Windows,
  Smart TV, Alexa, IP cam, FTP) for screenshots & GIF capture, no real scanning

## Installation

```bash
sudo scripts/install.sh        # nmap + libpcap-dev + rustscan (arm64/armv7/x86_64) + pipx
pipx install .
```

Then run from anywhere:

```bash
sudo langhost                 # auto-detects interface & CIDR
langhost --demo               # synthetic demo, no root needed
```

## Usage

```bash
# Auto-detect interface & CIDR, full recon (needs root)
sudo langhost

# Aggressive: ICMP echo + active SSDP M-SEARCH
sudo langhost -i eth0 --aggressive

# Stealth/ninja: nmap T1 + decoys + MAC spoofing (IDS evasion)
sudo langhost --stealth --ports 1-1000

# Idle scan via a zombie host
sudo langhost --stealth-zombie 10.0.0.5:80

# Red-team full pipeline: stealth + enum + CVE + export to Metasploit
sudo langhost --stealth --enum-attacks --cve-lookup \
       --export metasploit --output-file recon.rc
msfconsole -r recon.rc

# Import results into Metasploit via Nmap XML
sudo langhost --export nmap-xml --output-file scan.xml
msf6 > db_import --type nmap scan.xml

# Discovery + fingerprint only (no root needed)
langhost --no-scan --timeout 8

# JSON export for pipelines / SIEM
sudo langhost --export json --output-file hosts.json

# Demo mode: render a synthetic network for screenshots/GIFs
langhost --demo
```

## Why sudo?

ARP at L2 and passive sniffing require root. Without sudo, `langhost` falls
back to a TCP-only discovery mode (slower, less accurate) and prints a warning
in the banner. `--stealth` MAC spoofing also requires root.

## Architecture

```
src/langhost/
├── cli.py                      # click entrypoint + --demo runner
├── config.py / models.py       # options + dataclasses (Host/Service/CveFinding/...)
├── network/                     # interface, discovery (ARP stealth), scanner (rustscan/nmap)
├── fingerprint/                 # oui, mdns, upnp, rules, classifier
├── offensive/                   # stealth, enum (SMB/FTP/AD), cve (searchsploit + NVD)
├── render/                      # console, tables, progress, help (rich)
├── exporters/                   # json, csv, metasploit (.rc), nmap_xml
└── demo.py                      # synthetic dataset for --demo
```

## License

MIT — see [LICENSE](LICENSE).
