"""CSV exporter."""

from __future__ import annotations

import csv
from collections.abc import Iterable
from pathlib import Path

from langhost.models import Host

FIELDS = [
    "ip",
    "mac",
    "hostname",
    "vendor",
    "category",
    "os_hint",
    "confidence",
    "open_ports",
    "services",
]


def export(hosts: Iterable[Host], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(FIELDS)
        for h in hosts:
            w.writerow(
                [
                    h.ip,
                    h.mac,
                    h.hostname,
                    h.fingerprint.vendor,
                    h.fingerprint.category,
                    h.fingerprint.os_hint,
                    f"{h.fingerprint.confidence:.3f}",
                    " ".join(str(s.port) for s in h.services),
                    "; ".join(
                        f"{s.port}/{s.protocol} {s.name} {s.product} {s.version}".strip()
                        for s in h.services
                    )
                    or "",
                ]
            )


__all__ = ["export"]
