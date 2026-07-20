"""Dynamic rich Tables for host results, including offensive columns."""

from __future__ import annotations

from rich.table import Table

from langhost.models import Host

CATEGORY_COLORS = {
    "Router/Gateway": "bold yellow",
    "Workstation/macOS": "bold cyan",
    "Workstation/Windows": "bold blue",
    "Workstation/Linux": "bold green",
    "Server/Linux": "green",
    "Domain Controller": "bold red",
    "Mobile/iOS": "magenta",
    "Mobile/Android": "magenta",
    "Smart TV": "bold bright_magenta",
    "Smart TV/Apple TV": "bold bright_magenta",
    "Smart Speaker (Alexa)": "bright_yellow",
    "Smart Speaker (Google)": "bright_yellow",
    "Smart Speaker/HomePod": "bright_yellow",
    "IoT Device": "bright_cyan",
    "Printer": "bright_white",
    "NAS": "white",
    "IP Camera": "red",
    "Game Console": "bright_blue",
    "Unknown": "dim",
}

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def _color_for_category(cat: str) -> str:
    return CATEGORY_COLORS.get(cat, "white")


def _severity_color(sev: str) -> str:
    return SEVERITY_COLORS.get(sev.upper(), "white")


def _confidence_bar(conf: float) -> str:
    blocks = int(conf * 8)
    return f"[green]{'█' * blocks}[/]{'░' * (8 - blocks)} {int(conf * 100)}%"


def _ports_summary(host: Host, limit: int = 8) -> str:
    if not host.services:
        return "[dim]—[/]"
    ports = sorted({s.port for s in host.services})[:limit]
    txt = ", ".join(str(p) for p in ports)
    if len(host.services) > limit:
        txt += f" [dim](+{len(host.services) - limit})[/]"
    return txt


def _cves_summary(host: Host, limit: int = 3) -> str:
    cves = [c for s in host.services for c in s.cves]
    if not cves:
        return "[dim]—[/]"
    parts: list[str] = []
    for c in cves[:limit]:
        color = _severity_color(c.severity)
        label = c.cve_id
        parts.append(f"[{color}]{label}[/]")
    badge = " ".join(parts)
    if len(cves) > limit:
        badge += f" [dim](+{len(cves) - limit})[/]"
    return badge


def _issues_summary(host: Host) -> str:
    if not host.issues:
        return "[dim]—[/]"
    parts: list[str] = []
    for issue in host.issues:
        if not issue.allowed:
            continue
        kind_short = "SMB-null" if issue.kind == "smb-null-session" else "FTP-anon"
        parts.append(f"[bold red]{kind_short}[/]/{issue.port}")
    return " ".join(parts) if parts else "[green]none allowed[/]"


def _ad_badge(host: Host) -> str:
    ad = host.fingerprint.ad
    if not ad or not ad.is_dc:
        return ""
    domain = ad.domain or "?"
    return f"[bold red]DC[/]/[cyan]{domain}[/]"


def build_hosts_table(
    hosts: list[Host],
    *,
    show_cves: bool = False,
    show_issues: bool = False,
) -> Table:
    table = Table(
        title="Discovered assets",
        header_style="bold bright_white",
        border_style="bright_magenta",
        show_lines=False,
        expand=True,
        pad_edge=False,
    )
    table.add_column("IP", style="bold cyan", no_wrap=True)
    table.add_column("MAC", style="dim", no_wrap=True)
    table.add_column("Hostname", style="white", overflow="fold")
    table.add_column("Vendor", style="white", overflow="fold")
    table.add_column("Category", overflow="fold")
    table.add_column("OS", style="white")
    table.add_column("Conf", no_wrap=True, justify="center")
    table.add_column("Ports", overflow="fold")
    if show_issues:
        table.add_column("Access Issues", overflow="fold")
    if show_cves:
        table.add_column("CVEs", overflow="fold")

    sorted_hosts = sorted(
        hosts,
        key=lambda h: tuple(map(int, h.ip.split("."))) if "." in h.ip else (0,),
    )
    for h in sorted_hosts:
        cat_color = _color_for_category(h.fingerprint.category)
        vendor = h.fingerprint.vendor or "[dim]—[/]"
        hostname = h.hostname or "[dim]—[/]"
        ad_badge = _ad_badge(h)
        os_hint = h.fingerprint.os_hint or "[dim]—[/]"
        if ad_badge:
            os_hint = f"{os_hint} {ad_badge}".strip()
        cat_label = f"[{cat_color}]{h.fingerprint.category or 'Unknown'}[/]"
        conf = _confidence_bar(h.fingerprint.confidence)
        ports = _ports_summary(h)
        row = [h.ip, h.mac or "[dim]?[/]", hostname, vendor, cat_label, os_hint, conf, ports]
        if show_issues:
            row.append(_issues_summary(h))
        if show_cves:
            row.append(_cves_summary(h))
        table.add_row(*row)
    return table


def build_cve_detail_table(hosts: list[Host]) -> Table | None:
    """Per-host CVE breakdown table. Returns None if no CVEs found."""
    table = Table(
        title="CVE detail",
        header_style="bold bright_white",
        border_style="red",
        show_lines=False,
        expand=True,
        pad_edge=False,
    )
    table.add_column("IP", style="bold cyan", no_wrap=True)
    table.add_column("Port", style="white", no_wrap=True)
    table.add_column("Product", style="white", overflow="fold")
    table.add_column("CVE", style="bold", no_wrap=True)
    table.add_column("Sev", no_wrap=True, justify="center")
    table.add_column("Src", style="dim", no_wrap=True)
    table.add_column("Description", overflow="fold")

    any_rows = False
    sorted_hosts = sorted(
        hosts,
        key=lambda h: tuple(map(int, h.ip.split("."))) if "." in h.ip else (0,),
    )
    for h in sorted_hosts:
        for s in sorted(h.services, key=lambda x: x.port):
            for c in s.cves:
                color = _severity_color(c.severity)
                table.add_row(
                    h.ip,
                    str(s.port),
                    f"{s.product} {s.version}".strip() or s.name or "?",
                    c.cve_id,
                    f"[{color}]{c.severity or '?'}[/]",
                    c.source,
                    c.description[:120],
                )
                any_rows = True
    return table if any_rows else None


__all__ = ["build_hosts_table", "build_cve_detail_table"]
