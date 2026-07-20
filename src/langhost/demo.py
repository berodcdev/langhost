"""Synthetic demo dataset for `langhost --demo`.

Generates a realistic small-office network so the help/GIF shows the full
pipeline (fingerprint + enumeration + CVEs) without touching a real network.
"""

from __future__ import annotations

from langhost.models import AccessIssue, AdInfo, CveFinding, Fingerprint, Host, MdnsRecord, Service

DEMO_CIDR = "10.0.0.0/24"


def build_demo_hosts() -> list[Host]:
    """Return a hand-crafted set of hosts that exercises every renderer path."""
    hosts: list[Host] = []

    # --- Domain Controller (Windows Server AD) ---
    dc = Host(ip="10.0.0.1", mac="00:50:56:AA:BB:01", hostname="dc01.corp.local")
    dc.fingerprint = Fingerprint(
        vendor="VMware, Inc.",
        category="Domain Controller",
        os_hint="Windows Server 2016 AD",
        confidence=0.95,
        ad=AdInfo(
            is_dc=True,
            confidence=0.95,
            domain="CORP",
            forest="corp.local",
            netbios_name="CORP",
            functional_level="2016",
        ),
    )
    dc.services = [
        Service(port=53, name="domain", product="Microsoft DNS", version="10.0.14393"),
        Service(port=88, name="kerberos", product="Microsoft Windows Kerberos", version="10.0"),
        Service(port=135, name="msrpc", product="Microsoft Windows RPC", version="10.0"),
        Service(port=389, name="ldap", product="Microsoft Windows AD LDAP", version="10.0.14393"),
        Service(
            port=445,
            name="microsoft-ds",
            product="Windows Server 2016",
            version="6.1",
            cpe="cpe:/o:microsoft:windows_server_2016:-",
            cves=[
                CveFinding(
                    cve_id="CVE-2017-0144",
                    cvss=8.1,
                    severity="HIGH",
                    source="searchsploit",
                    exploit_db_id="41891",
                    description="EternalBlue SMBv1 remote code execution (MS17-010).",
                    confidence="high",
                ),
                CveFinding(
                    cve_id="CVE-2020-1472",
                    cvss=10.0,
                    severity="CRITICAL",
                    source="nvd",
                    description="Zerologon — Netlogon elevation of privilege.",
                    confidence="high",
                ),
            ],
        ),
        Service(port=3268, name="global_catalog", product="Microsoft AD GC", version="10.0"),
        Service(
            port=3389, name="ms-wbt-server", product="Microsoft Terminal Services", version="10.0"
        ),
    ]
    dc.issues = [
        AccessIssue(
            kind="smb-null-session",
            port=445,
            allowed=True,
            shares=["NETLOGON", "SYSVOL", "C$", "IPC$"],
            evidence="4 shares listed anonymously",
        ),
    ]
    hosts.append(dc)

    # --- MacBook Pro (macOS workstation) ---
    mb = Host(ip="10.0.0.20", mac="00:1C:B3:DE:AD:01", hostname="mbp-ana.local")
    mb.fingerprint = Fingerprint(
        vendor="Apple, Inc.",
        category="Workstation/macOS",
        os_hint="macOS Sonoma",
        confidence=0.88,
        mdns=[
            MdnsRecord(
                service_type="_airplay._tcp.local.",
                name="Ana-MBP",
                host="mbp-ana.local",
                port=7000,
                addresses=["10.0.0.20"],
            )
        ],
    )
    mb.services = [
        Service(
            port=22,
            name="ssh",
            product="OpenSSH",
            version="9.6p1",
            cves=[
                CveFinding(
                    cve_id="CVE-2024-6387",
                    cvss=8.1,
                    severity="HIGH",
                    source="nvd",
                    description="regreSSHion — OpenSSH signal handler race.",
                    confidence="high",
                )
            ],
        ),
        Service(port=62078, name="iphone-sync", product="Apple mobilesync", version="1.0"),
    ]
    hosts.append(mb)

    # --- Windows workstation (SMB open) ---
    win = Host(ip="10.0.0.30", mac="D4:AE:52:AA:BB:02", hostname="W10-JOAO")
    win.fingerprint = Fingerprint(
        vendor="Dell Inc.",
        category="Workstation/Windows",
        os_hint="Windows 10 Pro",
        confidence=0.82,
    )
    win.services = [
        Service(port=135, name="msrpc", product="Microsoft Windows RPC", version="10.0"),
        Service(port=139, name="netbios-ssn", product="Microsoft Windows netbios-ssn"),
        Service(
            port=445,
            name="microsoft-ds",
            product="Windows 10 Pro 19044",
            version="10.0",
            cpe="cpe:/o:microsoft:windows_10:-",
            cves=[
                CveFinding(
                    cve_id="CVE-2017-0144",
                    cvss=8.1,
                    severity="HIGH",
                    source="searchsploit",
                    exploit_db_id="41891",
                    description="EternalBlue (MS17-010).",
                    confidence="medium",
                )
            ],
        ),
        Service(port=3389, name="ms-wbt-server", product="Microsoft Terminal Services"),
    ]
    win.issues = [
        AccessIssue(kind="smb-null-session", port=445, allowed=False, evidence="ACCESS_DENIED"),
    ]
    hosts.append(win)

    # --- TP-Link router / gateway ---
    router = Host(ip="10.0.0.254", mac="50:C7:BF:AA:BB:FE", hostname="router.lan")
    router.fingerprint = Fingerprint(
        vendor="TP-LINK Technologies Co., Ltd.",
        category="Router/Gateway",
        os_hint="RouterOS",
        confidence=0.92,
    )
    router.services = [
        Service(port=53, name="domain", product="dnsmasq", version="2.79"),
        Service(port=80, name="http", product="TP-Link web admin", version="1.0"),
        Service(port=1900, name="upnp", product="miniupnpd", version="1.4"),
    ]
    hosts.append(router)

    # --- Smart TV (Samsung Tizen) ---
    tv = Host(ip="10.0.0.50", mac="8C:79:55:AA:BB:03", hostname="LivingRoomTV.lan")
    tv.fingerprint = Fingerprint(
        vendor="Samsung Electro-Mechanics",
        category="Smart TV",
        os_hint="Tizen",
        confidence=0.79,
        mdns=[
            MdnsRecord(
                service_type="_airplay._tcp.local.", name="Samsung TV", addresses=["10.0.0.50"]
            ),
            MdnsRecord(
                service_type="_googlecast._tcp.local.", name="LivingRoomTV", addresses=["10.0.0.50"]
            ),
        ],
    )
    tv.services = [
        Service(
            port=8001,
            name="samsung-tv",
            product="Samsung Tizen",
            version="5.0",
            cves=[
                CveFinding(
                    cve_id="CVE-2017-16583",
                    cvss=7.5,
                    severity="HIGH",
                    source="nvd",
                    description="Samsung Tizen TV Wi-Fi creds leak.",
                    confidence="medium",
                )
            ],
        ),
        Service(port=9197, name="cast-server", product="Samsung DIAL", version="2.0"),
    ]
    hosts.append(tv)

    # --- Alexa Echo (IoT smart speaker) ---
    echo = Host(ip="10.0.0.60", mac="44:65:0D:AA:BB:04", hostname="Echo-Kitchen.lan")
    echo.fingerprint = Fingerprint(
        vendor="Amazon Technologies Inc.",
        category="Smart Speaker (Alexa)",
        os_hint="Alexa",
        confidence=0.91,
        mdns=[
            MdnsRecord(
                service_type="_alexa._tcp.local.", name="Echo-Kitchen", addresses=["10.0.0.60"]
            )
        ],
    )
    echo.services = [
        Service(port=4070, name="alexa", product="Amazon Echo", version="2.0"),
        Service(port=55343, name="alexa-events", product="Amazon Echo Events"),
    ]
    hosts.append(echo)

    # --- IP Camera (Hikvision) ---
    cam = Host(ip="10.0.0.70", mac="BC:AD:28:AA:BB:05", hostname="ipcam-front.lan")
    cam.fingerprint = Fingerprint(
        vendor="Hikvision Digital Technology",
        category="IP Camera",
        os_hint="Hikvision firmware",
        confidence=0.84,
    )
    cam.services = [
        Service(
            port=80,
            name="http",
            product="Hikvision web",
            version="5.4.0",
            cpe="cpe:/a:hikvision:ds-2cd2042fwd:-",
            cves=[
                CveFinding(
                    cve_id="CVE-2021-36260",
                    cvss=9.8,
                    severity="CRITICAL",
                    source="nvd",
                    description="Hikvision unauthenticated RCE via msg command.",
                    confidence="high",
                ),
                CveFinding(
                    cve_id="CVE-2017-7921",
                    cvss=10.0,
                    severity="CRITICAL",
                    source="searchsploit",
                    exploit_db_id="41891",
                    description="Hikvision backdoor privileged access.",
                    confidence="high",
                ),
            ],
        ),
        Service(port=554, name="rtsp", product="Hikvision RTSP", version="1.0"),
    ]
    hosts.append(cam)

    # --- FTP server with anonymous access ---
    ftp = Host(ip="10.0.0.80", mac="00:0C:29:AA:BB:06", hostname="ftp-archive.lan")
    ftp.fingerprint = Fingerprint(
        vendor="VMware, Inc.",
        category="Server/Linux",
        os_hint="Debian",
        confidence=0.70,
    )
    ftp.services = [
        Service(
            port=21,
            name="ftp",
            product="vsftpd",
            version="3.0.3",
            cves=[
                CveFinding(
                    cve_id="CVE-2021-34990",
                    cvss=5.0,
                    severity="MEDIUM",
                    source="nvd",
                    description="vsftpd malformatted config denial of service.",
                    confidence="low",
                )
            ],
        ),
        Service(port=22, name="ssh", product="OpenSSH", version="8.4p1"),
    ]
    ftp.issues = [
        AccessIssue(
            kind="ftp-anonymous",
            port=21,
            allowed=True,
            banner="220 (vsFTPd 3.0.3)",
            shares=["pub", "incoming", "docs"],
            writable=False,
            evidence="anonymous login ok; 3 entries; writable=False",
        ),
    ]
    hosts.append(ftp)

    # --- Unknown device (low signal) ---
    unknown = Host(ip="10.0.0.99", mac="F0:18:98:AA:BB:07")
    unknown.fingerprint = Fingerprint(
        vendor="Intel Corporate",
        category="Unknown",
        os_hint="",
        confidence=0.10,
    )
    hosts.append(unknown)

    return hosts
