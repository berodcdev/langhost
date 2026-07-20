"""Metasploit resource script (.rc) exporter.

Generates a `db_import`-friendly .rc resource script that creates Metasploit
workspace records for every host & service discovered. Idempotent: rerunning
updates existing records.

Usage:
    msfconsole -r langhost-20260720.rc
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from pathlib import Path

from langhost import __version__
from langhost.models import Host

_HEADER = """# langhost v{ver} — Metasploit resource script
# Generated: {ts}
# Importable with: msfconsole -r {fname}
workspace -t langhost
"""


def export(hosts: Iterable[Host], path: str | Path) -> None:
    lines: list[str] = []
    fname = Path(path).name
    lines.append(
        _HEADER.format(ver=__version__, ts=time.strftime("%Y-%m-%dT%H:%M:%S"), fname=fname)
    )
    for h in hosts:
        lines.append(f"# --- {h.ip} ({h.fingerprint.category}) ---")
        lines.append(f"hosts -a {h.ip} -R")
        if h.hostname:
            lines.append(f"notes -a {h.ip} -n hostname -d '{h.hostname}'")
        if h.fingerprint.vendor:
            lines.append(f"notes -a {h.ip} -n mac_vendor -d '{h.fingerprint.vendor}'")
        if h.fingerprint.category == "Domain Controller" and h.fingerprint.ad:
            ad = h.fingerprint.ad
            if ad.domain:
                lines.append(f"notes -a {h.ip} -n ad_domain -d '{ad.domain}'")
        # issues (SMB null session, FTP anonymous)
        for issue in h.issues:
            if issue.allowed:
                lines.append(
                    f"notes -a {h.ip} -n {issue.kind} -d 'ALLOWED port={issue.port} "
                    f"evidence={issue.evidence}'"
                )
        # services
        for s in h.services:
            args = [
                "services",
                "-a",
                h.ip,
                "-p",
                str(s.port),
                "-n",
                s.name or "unknown",
            ]
            if s.product or s.version:
                args += ["-v", f"{s.product} {s.version}".strip()]
            args += ["-R"]
            lines.append(" ".join(args))
            # CVEs attached as notes on the service
            for cve in s.cves:
                lines.append(
                    f"notes -a {h.ip} -n cve -d '{cve.cve_id} {cve.severity} "
                    f"(src={cve.source} conf={cve.confidence})'"
                )
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


__all__ = ["export"]
