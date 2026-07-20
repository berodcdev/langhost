"""Passive SSDP/UPnP sniffer using scapy.

In stealth mode, only listens for NOTIFY/advertisements. In aggressive mode,
sends a single M-SEARCH to ssdp:all and collects responses.
"""

from __future__ import annotations

import contextlib
import re
import socket
import time

from langhost.config import SSDP_MCAST, SSDP_PORT
from langhost.models import UpnpRecord

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {SSDP_MCAST}:{SSDP_PORT}\r\n"
    'MAN: "ssdp:discover"\r\n'
    "ST: ssdp:all\r\n"
    "MX: 2\r\n\r\n"
)

DEVICE_TYPE_RE = re.compile(r"DEVICE-TYPE:\s*([^\r\n]+)", re.I)
DEVICE_RE = re.compile(r"<deviceType>([^<]+)</deviceType>")
FRIENDLY_RE = re.compile(r"<friendlyName>([^<]+)</friendlyName>")
MANUF_RE = re.compile(r"<manufacturer>([^<]+)</manufacturer>")
MODEL_RE = re.compile(r"<modelName>([^<]+)</modelName>")
SERVER_RE = re.compile(r"^SERVER:\s*(.+)$", re.I | re.M)
LOCATION_RE = re.compile(r"^LOCATION:\s*(.+)$", re.I | re.M)


def _parse_ssdp(payload: bytes, location_fetch: bool = True) -> UpnpRecord:
    text = payload.decode("utf-8", "ignore")
    rec = UpnpRecord()
    m = DEVICE_TYPE_RE.search(text)
    if m:
        rec.device_type = m.group(1).strip()
    m = SERVER_RE.search(text)
    if m:
        rec.server = m.group(1).strip()
    loc = LOCATION_RE.search(text)
    if location_fetch and loc:
        desc = _fetch_description(loc.group(1).strip())
        if desc:
            for rx, attr in (
                (DEVICE_RE, "device_type"),
                (FRIENDLY_RE, "friendly_name"),
                (MANUF_RE, "manufacturer"),
                (MODEL_RE, "model_name"),
            ):
                mm = rx.search(desc)
                if mm and not getattr(rec, attr):
                    setattr(rec, attr, mm.group(1).strip())
    return rec


def _fetch_description(url: str, timeout: float = 1.5) -> str:
    try:
        import urllib.request

        return (
            urllib.request.urlopen(url, timeout=timeout).read().decode("utf-8", "ignore")
        )  # noqa: S310
    except Exception:
        return ""


def collect_upnp(seconds: int = 5, aggressive: bool = False) -> list[UpnpRecord]:
    """Collect UPnP/SSDP records. Uses a plain UDP socket (no root needed)."""
    records: list[UpnpRecord] = []
    seen: set[str] = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("", SSDP_PORT))
    except OSError:
        # port busy; subscribe to multicast group on default iface instead
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", 0))
        except OSError:
            return records
    sock.settimeout(0.5)

    if aggressive:
        with contextlib.suppress(OSError):
            sock.sendto(MSEARCH.encode("ascii"), (SSDP_MCAST, SSDP_PORT))

    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            data, _addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        key = data[:64].decode("ascii", "ignore")
        if key in seen:
            continue
        seen.add(key)
        try:
            rec = _parse_ssdp(data)
            if rec.device_type or rec.friendly_name or rec.server:
                records.append(rec)
        except Exception:
            continue

    with contextlib.suppress(Exception):
        sock.close()
    return records


__all__ = ["collect_upnp"]
