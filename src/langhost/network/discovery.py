"""Active host discovery via ARP sweep (stealth) and optional ICMP echo."""

from __future__ import annotations

import contextlib
import ipaddress
import random
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from langhost.models import Host
from langhost.network.interface import is_loopback, is_root


def _arp_sweep(
    cidr: str,
    interface: str | None = None,
    timeout: int = 5,
    stealth: bool = False,
) -> dict[str, str]:
    """L2 ARP sweep. Requires root. Returns {ip: mac}.

    In stealth mode, sends one ARP per target with rotated source MAC and jitter,
    avoiding the bursty batch that's trivially detectable by IDS.
    """
    from scapy.all import srp
    from scapy.layers.l2 import ARP, Ether

    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 65536:
        net = ipaddress.ip_network(f"{net.network_address}/24", strict=False)

    if stealth:
        return _arp_sweep_stealth(net, interface, timeout)

    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net))
    kwargs = {"timeout": timeout, "verbose": False}
    if interface:
        kwargs["iface"] = interface
    ans, _ = srp(pkt, **kwargs)
    results: dict[str, str] = {}
    for _, rcv in ans:
        try:
            results[rcv.psrc] = rcv.hwsrc
        except AttributeError:
            continue
    return results


def _arp_sweep_stealth(
    net: ipaddress.IPv4Network,
    interface: str | None,
    timeout: int,
) -> dict[str, str]:
    """One ARP per target with MAC rotation + jitter. Slower but evasive."""
    import time

    from scapy.all import srp
    from scapy.layers.l2 import ARP, Ether

    from langhost.offensive.stealth import mac_stream

    results: dict[str, str] = {}
    targets = list(net.hosts())
    for target_ip, spoofed_mac in zip(targets, mac_stream(len(targets), rotate_every=50)):
        pkt = Ether(src=spoofed_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            hwsrc=spoofed_mac, pdst=str(target_ip)
        )
        kwargs = {"timeout": 1, "verbose": False, "retry": 0}
        if interface:
            kwargs["iface"] = interface
        try:
            ans, _ = srp(pkt, **kwargs)
            for _, rcv in ans:
                try:
                    results[rcv.psrc] = rcv.hwsrc
                except AttributeError:
                    continue
        except Exception:
            pass
        time.sleep(random.uniform(0.05, 0.3))
    return results


def _icmp_ping(ip: str, timeout: float = 1.0) -> bool:
    """User-space ICMP via socket (no raw needed on most kernels for DGRAM)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
        s.sendto(b"\x08\x00\x0a\x00\x00\x00\x00\x00langhost", (ip, 0))
        s.recvfrom(1024)
        s.close()
        return True
    except OSError:
        with contextlib.suppress(Exception):
            s.close()
        return False


def _tcp_ping(ip: str, ports: tuple[int, ...] = (80, 443, 22, 445), timeout: float = 0.5) -> bool:
    for p in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, p))
                return True
        except OSError:
            continue
    return False


def discover_hosts(
    cidr: str,
    interface: str | None = None,
    aggressive: bool = False,
    threads: int = 10,
    stealth: bool = False,
) -> list[Host]:
    """Discover live hosts. Prefers ARP sweep (root). Fallback to TCP/ICMP ping."""
    hosts: list[Host] = []

    if is_root():
        found = _arp_sweep(cidr, interface=interface, stealth=stealth)
        for ip, mac in found.items():
            if is_loopback(ip):
                continue
            hosts.append(Host(ip=ip, mac=mac))
        if aggressive and hosts:
            # ICMP confirmation is best-effort; ARP already authoritative.
            with ThreadPoolExecutor(max_workers=threads) as pool:
                futs = [pool.submit(_icmp_ping, h.ip) for h in hosts]
                for _f in as_completed(futs):
                    pass
        return hosts

    # Non-root fallback: TCP ping across CIDR (limited but useful)
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 4096:
        net = ipaddress.ip_network(f"{net.network_address}/24", strict=False)
    live: list[Host] = []
    ips = [str(ip) for ip in net.hosts() if not is_loopback(str(ip))]
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futs = {pool.submit(_tcp_ping, ip): ip for ip in ips}
        for f in as_completed(futs):
            ip = futs[f]
            try:
                if f.result():
                    live.append(Host(ip=ip))
            except Exception:
                continue
    return live


__all__ = ["discover_hosts"]
