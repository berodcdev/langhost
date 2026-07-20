"""Port scanning orchestrator: rustscan -> nmap (preferred) or python-nmap fallback."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Callable

from langhost.config import DEFAULT_RUSTSCAN_ULIMIT, NMAP_TOP_PORTS_FALLBACK
from langhost.models import Host, Service

PORT_RE = re.compile(r"Open\s+\d+\.\d+\.\d+\.\d+:(\d+)")


def has_rustscan() -> bool:
    return shutil.which("rustscan") is not None


def has_nmap() -> bool:
    return shutil.which("nmap") is not None


def _parse_rustscan_ports(stdout: str) -> list[int]:
    return [int(m) for m in PORT_RE.findall(stdout)]


def _rustscan_ports(ip: str, ports: str) -> list[int]:
    """Use rustscan to enumerate open TCP ports."""
    cmd = [
        "rustscan",
        "-a",
        ip,
        "--ulimit",
        str(DEFAULT_RUSTSCAN_ULIMIT),
        "-g",
        "--no-banner",
        "--no-config",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    found = _parse_rustscan_ports(proc.stdout)
    if found:
        return found
    # newer rustscan formats as "Open IP:port -> port -> [service]"
    for line in proc.stdout.splitlines():
        m = re.search(r":(\d+)\s*->", line)
        if m:
            found.append(int(m.group(1)))
    return list(dict.fromkeys(found))


def _nmap_version_scan(
    ip: str,
    ports_csv: str,
    extra_args: str = "",
    stealth_args: str | None = None,
) -> tuple[list[Service], str]:
    """Run nmap -sV on the given ports, parse XML, return (services, raw_xml)."""
    import nmap

    nm = nmap.PortScanner()
    parts = ["-sV", "-Pn", "-n", "--version-intensity 5"]
    if stealth_args:
        parts.append(stealth_args)
    if extra_args:
        parts.append(extra_args)
    args = " ".join(parts)
    try:
        nm.scan(hosts=ip, ports=ports_csv, arguments=args)
    except Exception:
        return [], ""
    services: list[Service] = []
    if ip not in nm.all_hosts():
        return services, ""
    for proto in nm[ip].all_protocols():
        for port in nm[ip][proto]:
            info = nm[ip][proto][port]
            cpes = info.get("cpe", [])
            services.append(
                Service(
                    port=int(port),
                    protocol=proto,
                    name=info.get("name", ""),
                    product=info.get("product", ""),
                    version=info.get("version", ""),
                    extra=info.get("extrainfo", ""),
                    cpe=cpes[0] if cpes else "",
                )
            )
    try:
        raw_xml = nm.get_nmap_scan_xml() if hasattr(nm, "get_nmap_scan_xml") else ""
    except Exception:
        raw_xml = ""
    return services, raw_xml


def scan_host(
    host: Host,
    ports: str = "1-1024",
    stealth: bool = False,
    stealth_zombie: str | None = None,
) -> tuple[list[Service], str]:
    """Scan a single host. Returns (services, raw_nmap_xml).

    In stealth mode, rustscan is disabled (parallel/noisy) and nmap runs with
    T1 timing, fragmentation, decoys, and source-port 53.
    """
    if not has_nmap():
        return [], ""

    stealth_args = None
    use_rustscan = has_rustscan() and not stealth

    if stealth:
        from langhost.offensive.stealth import nmap_stealth_args

        stealth_args = nmap_stealth_args(fast=False, zombie=stealth_zombie)

    if use_rustscan:
        open_ports = _rustscan_ports(host.ip, ports)
        if open_ports:
            ports_csv = ",".join(str(p) for p in open_ports)
            return _nmap_version_scan(host.ip, ports_csv, stealth_args=stealth_args)

    # Fallback: python-nmap doing top-ports + version detection
    return _nmap_version_scan(
        host.ip,
        ports,
        extra_args=NMAP_TOP_PORTS_FALLBACK,
        stealth_args=stealth_args,
    )


def scan_hosts(
    hosts: list[Host],
    ports: str = "1-1024",
    threads: int = 10,
    on_progress: Callable[[int, int], None] | None = None,
    stealth: bool = False,
    stealth_zombie: str | None = None,
) -> None:
    """Scan hosts concurrently, attaching Service lists in place."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    if not hosts:
        return
    # In stealth, drop concurrency: one host at a time to stay quiet.
    effective_threads = 1 if stealth else threads
    done = 0
    with ThreadPoolExecutor(max_workers=effective_threads) as pool:
        futs = {pool.submit(scan_host, h, ports, stealth, stealth_zombie): h for h in hosts}
        for f in as_completed(futs):
            h = futs[f]
            try:
                services, _xml = f.result()
                h.services = services
            except Exception:
                h.services = []
            done += 1
            if on_progress:
                on_progress(done, len(hosts))


__all__ = ["scan_host", "scan_hosts", "has_rustscan", "has_nmap"]
