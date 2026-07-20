# Changelog

All notable changes to **langhost** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] — 2026-07-20

### Added — Phase 3: Offensive security upgrades

- **Stealth / Ninja mode** (`--stealth`): nmap T1 timing, packet fragmentation,
  decoys (`-D ME,RND:5`), source-port 53, MAC spoofing temporal via scapy
  (rotation every 50 ARPs with plausible vendor OUI prefixes). RustScan is
  automatically disabled in stealth (parallel/noisy by design).
- **Idle scan** (`--stealth-zombie IP:port`): nmap `-sI` for true IDS evasion
  via a zombie host.
- **Offensive enumeration** (`--enum-attacks`):
  - SMB null session probing via `smbclient -N -L` with `impacket` lazy fallback.
  - Anonymous FTP login probe via stdlib `ftplib` with banner capture and
    safe write probe.
  - Active Directory Domain Controller detection by port-set scoring, nmap
    banner match and optional anonymous LDAP rootDSE enrichment (`ldap3` lazy).
- **CVE correlation** (`--cve-lookup`):
  - Offline-first via `searchsploit --json` (Exploit-DB).
  - Online fallback against NVD 2.0 API by exact CPE or product keyword.
  - 7-day local cache under `~/.cache/langhost/cve/` to respect rate limits.
  - Severity-colored badges (CRITICAL / HIGH / MEDIUM / LOW) in the host table
    plus a per-host CVE detail breakdown table.
- **Specialized exporters**:
  - `--export metasploit` — `msfconsole -r`-compatible resource script with
    `hosts`/`services`/`notes` (idempotent).
  - `--export nmap-xml` — `<nmaprun>` XML accepted by `db_import`, Dradis and
    Faraday; includes `<script>` entries for CVEs, access issues and AD info.
  - JSON exporter upgraded to canonical schema v1.0 with scan envelope.
- **Demo mode** (`langhost --demo`): renders a self-contained synthetic network
  (DC, macOS, Windows, Smart TV, Alexa, IP cam, FTP, router) with fingerprint +
  enumeration + CVEs. Paced for GIF/screen recording. No real scanning performed.
- **Beautiful rich help** (`langhost -h`): grouped, colorized options panel +
  usage examples panel, replacing the plain click default.

### Changed

- `models.py` — new dataclasses `CveFinding`, `AccessIssue`, `AdInfo`;
  `Service.cpe` / `Service.cves`; `Host.issues`; `Fingerprint.ad`.
- `network/scanner.py` — `scan_host` now returns `(services, raw_xml)` and
  accepts `stealth` / `stealth_zombie`; concurrency drops to 1 in stealth.
- `network/discovery.py` — `_arp_sweep` gains `stealth` flag routing to the
  new `_arp_sweep_stealth` path with per-packet MAC rotation and jitter.
- `render/tables.py` — conditional CVE / Access Issues columns, DC badge in
  the OS column, severity color palette, `build_cve_detail_table()`.
- `cli.py` — 4 new stages: fingerprint → scan → enum → CVE → render → export.

## [0.1.0] — 2026-07-20

### Added — Initial release

- Host discovery via ARP L2 sweep (root) with TCP/ICMP ping fallback (user).
- Fingerprinting by weighted scoring across OUI vendor, mDNS service types,
  UPnP/SSDP records and port signatures. Covers macOS, Windows, Linux,
  Smart TV, Alexa, Chromecast, HomeKit, routers, printers, NAS, IP cameras.
- Passive mDNS collector via `zeroconf` with stable `ServiceListener` API.
- Passive SSDP/UPnP sniffer via UDP socket (no root required).
- OUI lookup with local IEEE `oui.txt` cache (30-day TTL) and
  `mac-vendor-lookup` online fallback.
- Port scanning orchestrator: `rustscan → nmap -sV` with `python-nmap` fallback.
- Rich terminal UI: banner with root/user mode indicator, per-stage panels,
  live progress bars, dynamic host table with category colors and confidence
  bars.
- JSON and CSV exporters.
- `pipx`-installable with `[project.scripts] langhost = "langhost.cli:main"`.
- `scripts/install.sh` for Kali Linux / Raspberry Pi (arm64/armv7/x86_64):
  installs `nmap`, `libpcap-dev`, `rustscan` and `pipx`.
- CI workflow (GitHub Actions) running ruff, black and pytest.
- Test suite: fingerprint rules, models, exporters, classifier scenarios.
