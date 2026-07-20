"""Fingerprint orchestrator: combines OUI + mDNS + UPnP + ports into a Fingerprint."""

from __future__ import annotations

import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

from langhost.fingerprint.mdns import MdnsCollector
from langhost.fingerprint.oui import lookup_vendor
from langhost.fingerprint.rules import RULES
from langhost.fingerprint.upnp import collect_upnp
from langhost.models import Fingerprint, Host, MdnsRecord, UpnpRecord

_mdns_lock = threading.Lock()


def _build_signals(
    host: Host,
    mdns_records: list[MdnsRecord],
    upnp_records: list[UpnpRecord],
) -> dict[str, object]:
    signals: dict[str, object] = {
        "oui_vendor": host.fingerprint.vendor,
        "mdns_service": [r.service_type for r in mdns_records if r.service_type],
        "mdns_name": [r.name for r in mdns_records if r.name],
        "mdns_host": [r.host for r in mdns_records if r.host],
        "upnp_device": [u.device_type for u in upnp_records if u.device_type],
        "upnp_name": [u.friendly_name for u in upnp_records if u.friendly_name],
        "upnp_server": [u.server for u in upnp_records if u.server],
        "service_product": [s.product for s in host.services if s.product],
        "open_ports": [s.port for s in host.services],
    }
    return signals


def _classify(host: Host, signals: dict[str, object]) -> tuple[str, str, float]:
    scores: dict[str, float] = defaultdict(float)
    for rule in RULES:
        if rule.matches(signals):
            scores[rule.category] += rule.weight * rule.strength
    if not scores:
        # fallback coarse hint from vendor
        vendor = str(signals.get("oui_vendor") or "").lower()
        if not vendor:
            return "Unknown", "", 0.0
        if "apple" in vendor:
            return "Workstation/macOS", "macOS", 0.2
        return "Unknown", "", 0.1
    total = sum(scores.values())
    top = max(scores, key=scores.get)
    confidence = scores[top] / total if total else 0.0
    os_hint = ""
    for rule in RULES:
        if rule.category == top:
            os_hint = rule.os_hint
            break
    return top, os_hint, round(min(confidence, 1.0), 3)


def _mdns_for_ip(
    all_mdns: list[MdnsRecord],
    cidr_hint: str | None,
) -> list[MdnsRecord]:
    """Heuristic match of mDNS records to host by IP or name.

    Full IP-level matching requires reverse DNS resolution. As a fast approximation,
    we attach all collected records to the host whose vendor/hostname matches; otherwise
    records remain attached to a global pool that the caller can inspect.
    """
    return all_mdns


def collect_broadcast_evidence(
    seconds: int = 5, aggressive: bool = False
) -> tuple[list[MdnsRecord], list[UpnpRecord]]:
    """Collect passive mDNS + SSDP evidence. Returns (mdns, upnp) record lists."""
    mdns = MdnsCollector().collect(seconds=seconds, aggressive=aggressive)
    upnp = collect_upnp(seconds=seconds, aggressive=aggressive)
    return mdns, upnp


def enrich_host(
    host: Host,
    mdns_pool: list[MdnsRecord],
    upnp_pool: list[UpnpRecord],
) -> Fingerprint:
    """Attach vendor + classify host against shared mDNS/UPnP evidence."""
    if host.mac:
        host.fingerprint.vendor = lookup_vendor(host.mac)
    matched_mdns = _match_mdns(host, mdns_pool)
    matched_upnp = _match_upnp(host, upnp_pool)
    host.fingerprint.mdns = matched_mdns
    host.fingerprint.upnp = matched_upnp
    signals = _build_signals(host, matched_mdns, matched_upnp)
    cat, os_hint, conf = _classify(host, signals)
    host.fingerprint.category = cat
    host.fingerprint.os_hint = os_hint
    host.fingerprint.confidence = conf
    host.fingerprint.signals = {k: v for k, v in signals.items() if isinstance(v, str)}
    if not host.hostname and matched_mdns:
        host.hostname = matched_mdns[0].host or matched_mdns[0].name
    return host.fingerprint


def enrich_hosts(
    hosts: list[Host],
    mdns_pool: list[MdnsRecord] | None = None,
    upnp_pool: list[UpnpRecord] | None = None,
) -> None:
    if mdns_pool is None:
        mdns_pool = []
    if upnp_pool is None:
        upnp_pool = []
    if not hosts:
        return
    with ThreadPoolExecutor(max_workers=min(8, len(hosts) or 1)) as pool:
        futs = [pool.submit(enrich_host, h, mdns_pool, upnp_pool) for h in hosts]
        for f in as_completed(futs):
            try:
                f.result()
            except Exception:
                continue


def _match_mdns(host: Host, mdns_pool: list[MdnsRecord]) -> list[MdnsRecord]:
    """Match mDNS records to host. Prefer IP match via record.addresses, then
    reverse-resolve record.host, then vendor/name heuristics."""
    matched: list[MdnsRecord] = []
    for rec in mdns_pool:
        if host.ip in rec.addresses:
            matched.append(rec)
            continue
        if rec.host:
            ip = _safe_resolve(rec.host)
            if ip == host.ip:
                matched.append(rec)
                continue
        # fallback: attach by hostname suffix match
        if (
            host.fingerprint.vendor
            and rec.name
            and host.fingerprint.vendor.lower().split(",")[0] in rec.name.lower()
        ):
            matched.append(rec)
    return matched


def _match_upnp(host: Host, upnp_pool: list[UpnpRecord]) -> list[UpnpRecord]:
    """UPnP records lack per-host IP in our collector; attach vendor-matched ones."""
    matched: list[UpnpRecord] = []
    for rec in upnp_pool:
        if not host.fingerprint.vendor:
            continue
        v = host.fingerprint.vendor.lower()
        if (rec.manufacturer and rec.manufacturer.lower() in v) or (
            v[:6] in rec.server.lower() if rec.server else False
        ):
            matched.append(rec)
    return matched


def _safe_resolve(host: str) -> str | None:
    if not host:
        return None
    try:
        import socket as _sock

        return _sock.gethostbyname(host)
    except Exception:
        return None


__all__ = ["collect_broadcast_evidence", "enrich_host", "enrich_hosts"]
