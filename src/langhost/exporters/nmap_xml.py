"""Nmap XML exporter.

Re-emits an nmaprun-style XML document that tools like Metasploit `db_import`,
Dradis and Faraday understand. We construct it from the populated Host list so
export works even when the underlying scan came from rustscan or python-nmap's
default (which already discard the original XML).
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from langhost import __version__
from langhost.models import Host


def _attr(value: str) -> str:
    return quoteattr(value or "")


def export(hosts: Iterable[Host], path: str | Path) -> None:
    out: list[str] = []
    out.append('<?xml version="1.0" encoding="UTF-8"?>')
    out.append(
        f'<nmaprun scanner="langhost" args="langhost export" start="'
        f'{int(time.time())}" version="{__version__}" xmloutputversion="1.05">'
    )
    out.append('<scaninfo type="syn" protocol="tcp" numservices="0" services=""/>')
    out.append("<hosts>")
    for h in hosts:
        state = "up" if h.status == "up" else "down"
        out.append(
            f'<host starttime="{int(time.time())}" endtime="{int(time.time())}">'
            f'<status state="{state}" reason="langhost"/>'
            f'<address addr="{h.ip}" addrtype="ipv4"/>'
            + (f'<address addr="{h.mac}" addrtype="mac"/>' if h.mac else "")
            + "<hostnames>"
            + (f'<hostname name={_attr(h.hostname)} type="user"/>' if h.hostname else "")
            + "</hostnames>"
            "<ports>"
        )
        for s in h.services:
            cpes_xml = ""
            if s.cpe:
                cpes_xml = f"<cpe>{escape(s.cpe)}</cpe>"
            service_xml = (
                f"<service name={_attr(s.name)} product={_attr(s.product)} "
                f'version={_attr(s.version)} extrainfo={_attr(s.extra)} method="probed" conf="10"/>'
            )
            out.append(
                f'<port protocol={_attr(s.protocol)} portid="{s.port}">'
                f'<state state="open" reason="syn-ack" reason_ttl="0"/>'
                f"{cpes_xml}{service_xml}</port>"
            )
        out.append("</ports>")
        # CVEs as <script id="langhost-cves" output="..."/>
        cve_lines = []
        for s in h.services:
            for c in s.cves:
                cve_lines.append(f"{c.cve_id} [{c.severity or '?'}] {c.description[:80]}")
        if cve_lines:
            out.append(
                f'<hostscript><script id="langhost-cves" output={_attr("; ".join(cve_lines[:20]))}/></hostscript>'
            )
        # Access issues
        for issue in h.issues:
            out.append(
                f'<hostscript><script id="langhost-{issue.kind}" '
                f'output={_attr(f"allowed={issue.allowed} port={issue.port} {issue.evidence}")}/></hostscript>'
            )
        # AD info
        ad = h.fingerprint.ad
        if ad and ad.is_dc:
            out.append(
                f'<os><osmatch name={_attr("Windows Server AD")} accuracy="100" osgenre="windows"/>'
                f'<hostscript><script id="langhost-ad" output={_attr(f"dc=true domain={ad.domain}")}/></hostscript></os>'
            )
        out.append("</host>")
    out.append("</hosts>")
    out.append(f'<runstats><finished time="{int(time.time())}" timestr="{time.ctime()}"/>')
    out.append('<hosts up="0" total="0" />')
    out.append("</runstats></nmaprun>")
    Path(path).write_text("\n".join(out) + "\n", encoding="utf-8")


__all__ = ["export"]
