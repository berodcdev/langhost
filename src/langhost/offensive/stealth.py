"""Stealth mode helpers: MAC spoofing temporal + nmap evasion arguments.

Stealth is orthogonal to --aggressive and takes precedence when both are set.
Design goals:
  - Rotate source MAC every N packets, using plausible OUIs from real vendors
    so that L2 correlation by OUI doesn't flag an obvious forgery.
  - Slow nmap timing (T1 by default, T2 if --stealth=fast), fragment packets,
    inject decoys, force a benign-looking source port (53/DNS).
  - Disable rustscan in stealth (it's parallel & noisy by design).
"""

from __future__ import annotations

import random
from collections.abc import Iterator

from langhost.config import (
    STEALTH_COMMON_OUIS,
    STEALTH_NMAP_ARGS,
    STEALTH_NMAP_FAST_ARGS,
    STEALTH_SOURCE_PORT,
)


def random_mac(oui: str | None = None) -> str:
    """Generate a plausible MAC using a real OUI prefix + 3 random octets."""
    prefix = oui if oui else random.choice(STEALTH_COMMON_OUIS)
    suffix = ":".join(f"{random.randint(0, 255):02x}" for _ in range(3))
    return f"{prefix}:{suffix}".upper()


def mac_stream(packet_count: int, rotate_every: int = 50) -> Iterator[str]:
    """Yield a MAC to use for each packet index. Rotates every `rotate_every` packets.

    Usage:
        for i, mac in enumerate(mac_stream(total_packets)):
            send_arp_with(src_mac=mac, ...)
    """
    if packet_count <= 0:
        return
    current = random_mac()
    for i in range(packet_count):
        if i > 0 and i % rotate_every == 0:
            current = random_mac()
        yield current


def nmap_stealth_args(fast: bool = False, zombie: str | None = None) -> str:
    """Build nmap arguments for stealth mode."""
    base = STEALTH_NMAP_FAST_ARGS if fast else STEALTH_NMAP_ARGS
    args = [base, f"--source-port {STEALTH_SOURCE_PORT}"]
    if zombie:
        args.append(f"-sI {zombie}")
    return " ".join(args)


def should_disable_rustscan(stealth: bool) -> bool:
    """RustScan is parallel & noisy by design; disable in stealth."""
    return stealth


__all__ = [
    "random_mac",
    "mac_stream",
    "nmap_stealth_args",
    "should_disable_rustscan",
]
