"""Core data models passed between discovery, fingerprinting, scanning, rendering."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CveFinding:
    cve_id: str
    cvss: float | None = None
    severity: str = ""  # CRITICAL / HIGH / MEDIUM / LOW
    source: str = ""  # "searchsploit" | "nvd" | "vulners"
    exploit_db_id: str | None = None
    description: str = ""
    matched_product: str = ""
    confidence: str = "high"  # high|medium|low


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    cpe: str = ""
    cves: list[CveFinding] = field(default_factory=list)


@dataclass
class MdnsRecord:
    service_type: str
    name: str = ""
    host: str = ""
    port: int | None = None
    addresses: list[str] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class UpnpRecord:
    device_type: str = ""
    friendly_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    server: str = ""


@dataclass
class AccessIssue:
    kind: str  # "smb-null-session" | "ftp-anonymous"
    port: int
    allowed: bool
    banner: str = ""
    shares: list[str] = field(default_factory=list)
    writable: bool = False
    evidence: str = ""


@dataclass
class AdInfo:
    is_dc: bool = False
    confidence: float = 0.0
    domain: str = ""
    forest: str = ""
    netbios_name: str = ""
    functional_level: str = ""


@dataclass
class Fingerprint:
    vendor: str = ""
    category: str = "Unknown"
    os_hint: str = ""
    confidence: float = 0.0
    mdns: list[MdnsRecord] = field(default_factory=list)
    upnp: list[UpnpRecord] = field(default_factory=list)
    signals: dict[str, str] = field(default_factory=dict)
    ad: AdInfo | None = None


@dataclass
class Host:
    ip: str
    mac: str = ""
    hostname: str = ""
    status: str = "up"
    services: list[Service] = field(default_factory=list)
    fingerprint: Fingerprint = field(default_factory=Fingerprint)
    issues: list[AccessIssue] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        fp = self.fingerprint
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "status": self.status,
            "vendor": fp.vendor,
            "category": fp.category,
            "os_hint": fp.os_hint,
            "confidence": round(fp.confidence, 3),
            "mdns": [
                {
                    "service_type": r.service_type,
                    "name": r.name,
                    "host": r.host,
                    "port": r.port,
                }
                for r in fp.mdns
            ],
            "upnp": [vars(u) for u in fp.upnp],
            "signals": fp.signals,
            "ad": vars(fp.ad) if fp.ad else None,
            "issues": [vars(i) for i in self.issues],
            "services": [
                {
                    **vars(s),
                    "cves": [vars(c) for c in s.cves],
                }
                for s in self.services
            ],
        }
