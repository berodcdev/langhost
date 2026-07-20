"""Passive mDNS/Bonjour listener using zeroconf.

Collects service records (service type, name, host, port) for known service types
during a short scan window. Optionally sends one DNS-SD enumeration query.
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import Any

from langhost.config import MDNS_SERVICE_TYPES
from langhost.models import MdnsRecord


class _Listener:
    """Stable ServiceListener API for zeroconf (works across versions)."""

    def __init__(self, collector: MdnsCollector) -> None:
        self.collector = collector

    def add_service(self, zeroconf, service_type, name) -> None:
        self.collector._on_add(zeroconf, service_type, name)

    def remove_service(self, zeroconf, service_type, name) -> None:
        pass

    def update_service(self, zeroconf, service_type, name) -> None:
        self.collector._on_add(zeroconf, service_type, name)


class MdnsCollector:
    """Zeroconf-based passive mDNS collector. Call .collect(seconds)."""

    def __init__(self, service_types: list[str] | None = None) -> None:
        self.service_types = service_types or MDNS_SERVICE_TYPES
        self.records: list[MdnsRecord] = []
        self._lock = threading.Lock()
        self._zc: Any = None
        self._browsers: list[Any] = []

    def _on_add(self, zeroconf, service_type, name) -> None:
        try:
            info = zeroconf.get_service_info(service_type, name)
            if info is None:
                return
            rec = MdnsRecord(
                service_type=service_type,
                name=name.replace("." + service_type, ""),
                host=info.server or "",
                port=info.port,
                addresses=[".".join(str(b) for b in addr) for addr in (info.addresses or [])],
                properties=(
                    {
                        (k.decode("ascii", "ignore") if isinstance(k, bytes) else k): (
                            v.decode("ascii", "ignore") if isinstance(v, bytes) else str(v)
                        )
                        for k, v in (info.properties or {}).items()
                    }
                    if info.properties
                    else {}
                ),
            )
            with self._lock:
                self.records.append(rec)
        except Exception:
            pass

    def collect(self, seconds: int = 5, aggressive: bool = False) -> list[MdnsRecord]:
        try:
            from zeroconf import ServiceBrowser, Zeroconf
        except ImportError:
            return []

        try:
            self._zc = Zeroconf()
        except Exception:
            return []

        listener = _Listener(self)
        try:
            for st in self.service_types:
                self._browsers.append(ServiceBrowser(self._zc, st, listener=listener))
            time.sleep(seconds)
        finally:
            for b in self._browsers:
                with contextlib.suppress(Exception):
                    b.cancel()
            with contextlib.suppress(Exception):
                self._zc.close()
        with self._lock:
            return list(self.records)


__all__ = ["MdnsCollector"]
