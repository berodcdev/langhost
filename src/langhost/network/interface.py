"""Detect the active interface and compute the local CIDR."""

from __future__ import annotations

import ipaddress
import os

import netifaces


class NetworkError(RuntimeError):
    pass


def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def default_interface() -> str:
    """Pick the interface that owns the default route, fallback to first non-lo."""
    try:
        gw = netifaces.gateways().get("default", {})
        entry = gw.get(netifaces.AF_INET) or gw.get(netifaces.AF_INET6)
        if entry:
            return entry[1]
    except Exception:
        pass
    for name in netifaces.interfaces():
        if name == "lo":
            continue
        ifaddrs = netifaces.ifaddresses(name).get(netifaces.AF_INET)
        if ifaddrs:
            return name
    raise NetworkError("No active network interface found")


def interface_cidr(interface: str | None = None) -> tuple[str, str, str]:
    """Return (interface, ip, cidr) for the chosen interface."""
    iface = interface or default_interface()
    try:
        addrs = netifaces.ifaddresses(iface)[netifaces.AF_INET][0]
    except (KeyError, IndexError, ValueError) as e:
        raise NetworkError(f"Interface {iface!r} has no IPv4 address") from e

    ip = addrs["addr"]
    netmask = addrs.get("netmask", "255.255.255.0")
    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
    return iface, ip, str(network)
