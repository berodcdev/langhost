"""langhost CLI entrypoint.

Usage:
    sudo langhost                              # auto-detect interface/CIDR
    sudo langhost -i eth0 --aggressive          # ICMP + M-SEARCH active
    sudo langhost --stealth --enum-attacks --cve-lookup
    sudo langhost -i wlan0 --ports 1-1000 --export metasploit --output-file hosts.rc
    langhost --no-scan                         # discovery + fingerprint only (no root)
"""

from __future__ import annotations

import time

import click

from langhost.config import ScanOptions
from langhost.fingerprint.classifier import collect_broadcast_evidence, enrich_hosts
from langhost.network.discovery import discover_hosts
from langhost.network.interface import is_root
from langhost.network.scanner import has_nmap, has_rustscan, scan_hosts
from langhost.render.console import (
    console,
    err,
    good,
    info,
    print_banner,
    section,
    summary,
    warn,
)
from langhost.render.progress import host_scan_progress, stage_progress
from langhost.render.tables import build_cve_detail_table, build_hosts_table

EXPORT_FORMATS = ["json", "csv", "metasploit", "nmap-xml"]


class LanghostCommand(click.Command):
    """Custom Command that renders --help with the rich help layout."""

    def format_help(self, ctx, formatter):
        from langhost.render.help import print_help

        print_help(console())


def _do_export(hosts, fmt: str, path: str, scan_meta: dict) -> None:
    if fmt == "json":
        from langhost.exporters import json as exp_json

        exp_json.export(hosts, path, scan_meta=scan_meta)
    elif fmt == "csv":
        from langhost.exporters import csv as exp_csv

        exp_csv.export(hosts, path)
    elif fmt == "metasploit":
        from langhost.exporters import metasploit as exp_ms

        exp_ms.export(hosts, path)
    elif fmt == "nmap-xml":
        from langhost.exporters import nmap_xml as exp_xml

        exp_xml.export(hosts, path)
    else:
        err(f"Unknown format: {fmt}")
        return
    good(f"results exported to {path} ({fmt})")


@click.command(cls=LanghostCommand, context_settings={"help_option_names": ["-h", "--help"]})
@click.option("-i", "--interface", default=None, help="Network interface (default: auto).")
@click.option("-c", "--cidr", default=None, help="Target CIDR (default: interface's network).")
@click.option("-p", "--ports", default="1-1024", show_default=True, help="Port range for TCP scan.")
@click.option(
    "--aggressive",
    is_flag=True,
    default=False,
    help="Enable ICMP echo + active SSDP M-SEARCH (noisy). Default: stealth/passive.",
)
@click.option(
    "--no-scan", is_flag=True, default=False, help="Skip port scan (discovery + fingerprint only)."
)
@click.option(
    "-t", "--threads", default=10, show_default=True, type=int, help="Concurrent scanners."
)
@click.option(
    "--timeout",
    default=5,
    show_default=True,
    type=int,
    help="Seconds for passive mDNS/UPnP listening.",
)
@click.option(
    "--stealth",
    is_flag=True,
    default=False,
    help="Stealth/Ninja mode: nmap T1, fragmentation, decoys, MAC spoofing. "
    "Disables rustscan (parallel/noisy). Slower by design.",
)
@click.option(
    "--stealth-zombie",
    "stealth_zombie",
    default=None,
    help="Idle host (IP:port) for nmap -sI idle scan. Implies --stealth.",
)
@click.option(
    "--enum-attacks",
    is_flag=True,
    default=False,
    help="Enumerate SMB null sessions, anonymous FTP, and detect AD Domain Controllers.",
)
@click.option(
    "--cve-lookup",
    is_flag=True,
    default=False,
    help="Correlate CVEs against detected service versions (searchsploit + NVD).",
)
@click.option(
    "--export",
    "export_format",
    type=click.Choice(EXPORT_FORMATS),
    default=None,
    help="Export results to a specialized format.",
)
@click.option("--output-file", "output_file", default=None, help="Path for exported results.")
@click.option(
    "--demo",
    is_flag=True,
    default=False,
    help="Render a self-contained synthetic demo network (no real scanning). "
    "Great for GIFs/screenshots.",
)
@click.option("--quiet", is_flag=True, default=False, help="Suppress non-essential output.")
@click.version_option()
def main(
    interface: str | None,
    cidr: str | None,
    ports: str,
    aggressive: bool,
    no_scan: bool,
    threads: int,
    timeout: int,
    stealth: bool,
    stealth_zombie: str | None,
    enum_attacks: bool,
    cve_lookup: bool,
    export_format: str | None,
    output_file: str | None,
    demo: bool,
    quiet: bool,
) -> None:
    """langhost — stealth-first internal network mapper & asset inventory."""
    if quiet:
        console().quiet = True

    if stealth_zombie and not stealth:
        stealth = True

    print_banner()

    if demo:
        return _run_demo(export_format, output_file)

    from langhost.network.interface import interface_cidr

    try:
        iface, ip, net = interface_cidr(interface)
    except Exception as e:
        err(str(e))
        raise SystemExit(2) from e

    target = cidr or net
    info(f"interface [bold]{iface}[/]  ip [bold]{ip}[/]  cidr [bold]{target}[/]")
    if stealth:
        warn(
            "stealth mode ON: nmap T1 + fragmentation + decoys + MAC rotation; "
            "rustscan disabled. Expect slower scans."
        )
    if not is_root():
        warn(
            "running as non-root: ARP sweep disabled, using TCP ping fallback "
            "(slower, less accurate). Re-run with sudo for full discovery."
        )

    ScanOptions(
        interface=iface,
        cidr=target,
        ports=ports,
        aggressive=aggressive,
        no_scan=no_scan,
        threads=threads,
        timeout=timeout,
        output=output_file,
        quiet=quiet,
        stealth=stealth,
        stealth_zombie=stealth_zombie,
        enum_attacks=enum_attacks,
        cve_lookup=cve_lookup,
        export_format=export_format,
    )

    start = time.time()

    # --- Stage 1: passive broadcast evidence (mDNS + UPnP) ----------------
    section("Stage 1 — passive broadcast fingerprinting (mDNS / UPnP)")
    # In stealth, only passive listening — never send M-SEARCH even if aggressive.
    do_mdns_search = aggressive and not stealth
    with stage_progress("listening") as p:
        p.start()
        mdns_pool, upnp_pool = collect_broadcast_evidence(
            seconds=timeout, aggressive=do_mdns_search
        )
        p.stop()
    info(f"mDNS records: [bold]{len(mdns_pool)}[/]  | UPnP records: [bold]{len(upnp_pool)}[/]")

    # --- Stage 2: host discovery ------------------------------------------
    section("Stage 2 — host discovery")
    with stage_progress("ARP/ICMP sweep") as p:
        p.start()
        hosts = discover_hosts(
            target,
            interface=iface,
            aggressive=aggressive and not stealth,
            threads=threads,
            stealth=stealth,
        )
        p.stop()
    good(f"{len(hosts)} hosts up")

    if not hosts:
        warn("no live hosts found. Check interface/CIDR or run as root.")
        summary(0, target, time.time() - start)
        return

    # --- Stage 3: fingerprint enrichment ----------------------------------
    section("Stage 3 — fingerprint enrichment")
    enrich_hosts(hosts, mdns_pool=mdns_pool, upnp_pool=upnp_pool)

    # --- Stage 4: port scan (optional) ------------------------------------
    if not no_scan:
        section("Stage 4 — port scanning")
        if not has_nmap():
            warn("nmap not found on PATH — skipping port scan. Install with: sudo apt install nmap")
        else:
            if stealth:
                engine = "nmap T1 + decoys + frag (stealth; rustscan disabled)"
            elif has_rustscan():
                engine = "rustscan -> nmap"
            else:
                engine = "python-nmap (fallback)"
            info(f"scan engine: [bold]{engine}[/]")
            with host_scan_progress() as p:
                task = p.add_task("scanning", total=len(hosts))

                def _cb(done: int, total: int) -> None:
                    p.update(task, completed=done)

                scan_hosts(
                    hosts,
                    ports=ports,
                    threads=threads,
                    on_progress=_cb,
                    stealth=stealth,
                    stealth_zombie=stealth_zombie,
                )
    else:
        info("port scan skipped (--no-scan)")

    # --- Stage 5: AD detection & access enumeration (optional) -------------
    if enum_attacks:
        section("Stage 5 — access enumeration (SMB null / FTP anon / AD)")
        from langhost.offensive.enum import enrich_ad, enumerate_hosts

        with stage_progress("AD detection") as p:
            p.start()
            enrich_ad(hosts)
            p.stop()
        dc_count = sum(1 for h in hosts if h.fingerprint.ad and h.fingerprint.ad.is_dc)
        if dc_count:
            good(f"detected {dc_count} Domain Controller(s)")

        with stage_progress("SMB/FTP probes") as p:
            p.start()
            enumerate_hosts(hosts, threads=threads)
            p.stop()
        allowed_issues = [(h.ip, i.kind) for h in hosts for i in h.issues if i.allowed]
        if allowed_issues:
            for ip, kind in allowed_issues:
                warn(f"[bold]{kind}[/] allowed on {ip}")
        else:
            info("no anonymous access succeeded")
    else:
        info("access enumeration skipped (enable with --enum-attacks)")

    # --- Stage 6: CVE correlation (optional) ------------------------------
    if cve_lookup and not no_scan:
        section("Stage 6 — CVE correlation")
        if not any(s for h in hosts for s in h.services):
            warn("no services enumerated — skipping CVE lookup (run without --no-scan)")
        else:
            from langhost.offensive.cve import lookup_hosts_cves

            with stage_progress("CVE lookup") as p:
                p.start()
                lookup_hosts_cves(hosts, threads=threads)
                p.stop()
            total_cves = sum(len(c) for h in hosts for s in h.services for c in s.cves)
            if total_cves:
                good(f"{total_cves} CVE findings correlated")
            else:
                info("no CVEs matched")
    elif cve_lookup and no_scan:
        warn("--cve-lookup requires port scan; skipping (run without --no-scan)")

    # --- Render results ----------------------------------------------------
    show_issues = enum_attacks and any(h.issues for h in hosts)
    show_cves = cve_lookup and any(s.cves for h in hosts for s in h.services)
    console().print(build_hosts_table(hosts, show_cves=show_cves, show_issues=show_issues))

    if show_cves:
        detail = build_cve_detail_table(hosts)
        if detail is not None:
            console().print(detail)

    duration = time.time() - start
    summary(len(hosts), target, duration)

    if export_format and output_file:
        scan_meta = {
            "interface": iface,
            "cidr": target,
            "stealth": stealth,
            "enum_attacks": enum_attacks,
            "cve_lookup": cve_lookup,
        }
        _do_export(hosts, export_format, output_file, scan_meta)
    elif export_format and not output_file:
        default_name = f"langhost-{int(time.time())}.{export_format.replace('-', '.')}"
        scan_meta = {
            "interface": iface,
            "cidr": target,
            "stealth": stealth,
            "enum_attacks": enum_attacks,
            "cve_lookup": cve_lookup,
        }
        _do_export(hosts, export_format, default_name, scan_meta)


def _run_demo(export_format: str | None, output_file: str | None) -> None:
    """Render a self-contained synthetic network. No real scanning performed.

    Pacing is tuned for screen-recording / GIF capture: short, human-readable
    delays between stages so the viewer can follow the pipeline unfold.
    """
    import time as _time

    from langhost.demo import DEMO_CIDR, build_demo_hosts
    from langhost.render.progress import stage_progress

    target = DEMO_CIDR
    info(f"[bold]DEMO MODE[/] — synthetic network [cyan]{target}[/] (no real scanning)")

    hosts = build_demo_hosts()

    # Stage 1: fingerprint
    section("Stage 1 — fingerprint enrichment")
    with stage_progress("correlating signals") as p:
        p.start()
        _time.sleep(0.6)
        p.stop()
    good(f"{len(hosts)} hosts classified")

    # Stage 2: port scan
    section("Stage 2 — port scanning (rustscan -> nmap)")
    with stage_progress("rustscan -> nmap -sV") as p:
        p.start()
        _time.sleep(0.9)
        p.stop()
    ports_total = sum(len(h.services) for h in hosts)
    good(f"{ports_total} services enumerated across {len(hosts)} hosts")

    # Stage 3: enumeration
    section("Stage 3 — access enumeration (SMB null / FTP anon / AD)")
    with stage_progress("AD detection") as p:
        p.start()
        _time.sleep(0.5)
        p.stop()
    dc_count = sum(1 for h in hosts if h.fingerprint.ad and h.fingerprint.ad.is_dc)
    if dc_count:
        good(f"detected {dc_count} Domain Controller(s)")
    with stage_progress("SMB/FTP probes") as p:
        p.start()
        _time.sleep(0.7)
        p.stop()
    for h in hosts:
        for issue in h.issues:
            if issue.allowed:
                if issue.kind == "smb-null-session":
                    warn(
                        f"[bold red]SMB null session[/] allowed on "
                        f"[cyan]{h.ip}[/] ({len(issue.shares)} shares)"
                    )
                else:
                    warn(f"[bold red]FTP anonymous[/] login allowed on [cyan]{h.ip}[/]")

    # Stage 4: CVE
    section("Stage 4 — CVE correlation")
    with stage_progress("searchsploit + NVD") as p:
        p.start()
        _time.sleep(0.8)
        p.stop()
    total_cves = sum(len(s.cves) for h in hosts for s in h.services)
    critical = sum(1 for h in hosts for s in h.services for c in s.cves if c.severity == "CRITICAL")
    high = sum(1 for h in hosts for s in h.services for c in s.cves if c.severity == "HIGH")
    good(
        f"{total_cves} CVE findings correlated — "
        f"[bold red]{critical} CRITICAL[/], [red]{high} HIGH[/]"
    )

    # Render
    console().print(build_hosts_table(hosts, show_cves=True, show_issues=True))
    detail = build_cve_detail_table(hosts)
    if detail is not None:
        console().print(detail)

    summary(len(hosts), target, 3.14)

    if export_format:
        path = output_file or f"langhost-demo.{export_format.replace('-', '.')}"
        scan_meta = {
            "interface": "demo0",
            "cidr": target,
            "stealth": False,
            "enum_attacks": True,
            "cve_lookup": True,
            "demo": True,
        }
        _do_export(hosts, export_format, path, scan_meta)


if __name__ == "__main__":
    main()
