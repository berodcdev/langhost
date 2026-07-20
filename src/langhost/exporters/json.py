"""JSON exporter (canonical schema v1.0)."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from pathlib import Path

from langhost import __version__
from langhost.models import Host

SCHEMA_VERSION = "1.0"


def export(hosts: Iterable[Host], path: str | Path, scan_meta: dict | None = None) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "scan": {
            "tool": "langhost",
            "version": __version__,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            **(scan_meta or {}),
        },
        "hosts": [h.as_dict() for h in hosts],
    }
    Path(path).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


__all__ = ["export"]
