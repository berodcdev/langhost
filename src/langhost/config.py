"""Central configuration: paths, defaults, constants."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

CACHE_DIR = Path(os.environ.get("LANGHOST_CACHE_DIR", Path.home() / ".cache" / "langhost"))
OUI_CACHE = CACHE_DIR / "oui.txt"
OUI_TTL_DAYS = 30
OUI_FALLBACK_URL = "https://standards-oui.ieee.org/oui/oui.txt"

DEFAULT_SCAN_WINDOW = 5  # seconds for passive mDNS/SSDP listening
DEFAULT_THREADS = 10  # concurrent host scanners
DEFAULT_PORT_RANGE = "1-1024"
DEFAULT_RUSTSCAN_ULIMIT = 4096
NMAP_TOP_PORTS_FALLBACK = "--top-ports 1000"

MDNS_SERVICE_TYPES = [
    "_services._dns-sd._udp.local.",
    "_http._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_googlecast._tcp.local.",
    "_hap._tcp.local.",
    "_alexa._tcp.local.",
    "_amznplay._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_device-info._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_printer._tcp.local.",
    "_hap._udp.local.",
    "_mediareceiver._tcp.local.",
    "_sftp-ssh._tcp.local.",
    "_nfs._tcp.local.",
]

SSDP_MCAST = "239.255.255.250"
SSDP_PORT = 1900

KNOWN_ROUTERS_VENDORS = (
    "tp-link",
    "asus",
    "netgear",
    "d-link",
    "linksys",
    "cisco",
    "huawei",
    "xiaomi",
    "mercusys",
    "tenda",
    "technicolor",
    "sagemcom",
    "zyxel",
    "avm",
    "bt-",
    "broadcom",
)


@dataclass(frozen=True)
class ScanOptions:
    interface: str | None = None
    cidr: str | None = None
    ports: str = DEFAULT_PORT_RANGE
    aggressive: bool = False
    no_scan: bool = False
    threads: int = DEFAULT_THREADS
    timeout: int = DEFAULT_SCAN_WINDOW
    output: str | None = None
    quiet: bool = False
    # Phase 3 offensive flags
    stealth: bool = False
    stealth_zombie: str | None = None
    enum_attacks: bool = False
    cve_lookup: bool = False
    export_format: str | None = None


# OUIs plausible for stealth MAC spoofing (real vendor prefixes)
STEALTH_COMMON_OUIS = (
    "00:1C:B3",  # Apple
    "AC:DE:48",  # Apple
    "3C:22:FB",  # Apple
    "00:0C:29",  # VMware
    "F0:18:98",  # Intel
    "00:E0:4C",  # Realtek
    "D8:5E:D3",  # Realtek
    "B8:27:EB",  # Raspberry Pi
    "DC:A6:32",  # Raspberry Pi
    "00:25:9C",  # Cisco-Linksys
)

STEALTH_NMAP_ARGS = "-T1 -f -f -D ME,RND:5 --max-rate 20 -Pn -n"
STEALTH_NMAP_FAST_ARGS = "-T2 -f -D ME,RND:3 --max-rate 50 -Pn -n"
STEALTH_SOURCE_PORT = "53"

CVE_CACHE_DIR = CACHE_DIR / "cve"
CVE_CACHE_TTL_DAYS = 7
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
