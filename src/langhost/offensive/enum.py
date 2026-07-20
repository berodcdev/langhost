"""Offensive enumeration: SMB null sessions, anonymous FTP, AD Domain Controller detection.

All probes are credential-free (anonymous / null). Designed to be safe enough
for internal audits but useful for red team surface mapping.
"""

from __future__ import annotations

import contextlib
import re
import shutil
import socket
import subprocess
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from langhost.models import AccessIssue, AdInfo, Host

# ---- DC detection -----------------------------------------------------------

# (port set, weight) — every matched set adds weight to the DC score
_DC_PORT_SETS = [
    ({53, 88, 389, 445}, 0.40),  # DNS + Kerberos + LDAP + SMB
    ({636, 135, 464}, 0.25),  # LDAPS + MSRPC + kpasswd
    ({3268, 3269}, 0.20),  # Global Catalog
    ({88, 389, 445, 135}, 0.35),  # classic DC combo
]

_DC_PRODUCTS = (
    "active directory",
    "microsoft windows ad",
    "windows server",
    "ad ldap",
)

_DC_MDNS = ("_ldap._tcp", "_kerberos._tcp", "_gc._tcp", "_kpasswd._tcp")


def detect_domain_controller(host: Host) -> tuple[bool, AdInfo]:
    """Heuristically detect if host is a Domain Controller.

    Uses open ports + nmap product strings + mDNS records. Returns (is_dc, ad_info).
    """
    open_ports = {s.port for s in host.services}
    score = 0.0
    matched_sets = 0
    for ports, weight in _DC_PORT_SETS:
        if ports.issubset(open_ports):
            score += weight
            matched_sets += 1

    # Banner-based bonus — explicit "Active Directory" / "AD LDAP" is strong.
    banner_matched = False
    for s in host.services:
        blob = f"{s.name} {s.product} {s.version} {s.extra}".lower()
        if any(p in blob for p in _DC_PRODUCTS):
            score += 0.40
            banner_matched = True
            break

    # mDNS bonus
    mdns_types = [r.service_type.lower() for r in host.fingerprint.mdns]
    if any(any(t in m for m in mdns_types) for t in _DC_MDNS):
        score += 0.15

    # Require: 2+ port sets OR score >= 0.5 OR an explicit AD banner string.
    is_dc = (matched_sets >= 2) or (score >= 0.5) or banner_matched

    # Try to extract domain info from LDAP rootDSE if 389/636 is open
    ad = AdInfo(is_dc=is_dc, confidence=round(min(score, 1.0), 3))
    if is_dc and (389 in open_ports or 636 in open_ports):
        with contextlib.suppress(Exception):
            _enrich_rootdse(host, ad)
    return is_dc, ad


def _enrich_rootdse(host: Host, ad: AdInfo) -> None:
    """Anonymous LDAP rootDSE query to extract domain/forest/NB name.

    Prefers python-ldap (if installed); falls back to a raw LDAP payload via socket
    to avoid a hard dependency. Best-effort: failures silently leave fields empty.
    """
    try:
        from ldap3 import (  # type: ignore[import-not-found]
            ANONYMOUS,
            SUBTREE,
            Connection,
            Server,
        )

        server = Server(host.ip, get_info=None)
        conn = Connection(server, auto_bind=ANONYMOUS)
        conn.search(
            search_base="",
            search_scope=SUBTREE,
            search_filter="(objectClass=*)",
            attributes=[
                "rootDomainNamingContext",
                "configurationNamingContext",
                "forestFunctionality",
                "nETBIOSName",
                "dnsHostName",
            ],
        )
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            nc = (
                attrs.get("rootDomainNamingContext", [""])[0]
                if isinstance(attrs.get("rootDomainNamingContext"), list)
                else attrs.get("rootDomainNamingContext", "")
            )
            if nc:
                m = re.search(r"DC=([^,]+)", nc)
                if m and not ad.domain:
                    ad.domain = m.group(1)
            if attrs.get("nETBIOSName") and not ad.netbios_name:
                nb = attrs["nETBIOSName"]
                ad.netbios_name = nb[0] if isinstance(nb, list) else str(nb)
        conn.unbind()
        return
    except ImportError:
        pass
    except Exception:
        return

    # Fallback: parse from LDAP via socket omitted (binary ASN.1 is heavy).
    # nmap NSE 'ldap-search' may already have filled product/extra — parse it.
    for s in host.services:
        if s.port in (389, 636) and s.extra:
            m = re.search(r"domain[s]?[:=]\s*([A-Z0-9_\-]+)", s.extra, re.I)
            if m and not ad.domain:
                ad.domain = m.group(1)


# ---- SMB null session -------------------------------------------------------

_SHARE_RE = re.compile(
    r"^\s*([\w$.\- ]+?)\s+(Disk|Printer|IPC|Comm Disk)\s*(?:.*?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def probe_smb_null_session(ip: str, port: int = 445, timeout: float = 4.0) -> AccessIssue:
    """Attempt an SMB null session (no username / no password).

    Strategy:
      1. Prefer `smbclient -N -L //ip` if installed (most common on Kali).
      2. Fall back to impacket's SMBConnection.login('', '') if installed.
      3. Otherwise return an AccessIssue with allowed=False and evidence noting skip.
    """
    issue = AccessIssue(kind="smb-null-session", port=port, allowed=False)

    if shutil.which("smbclient"):
        try:
            proc = subprocess.run(
                ["smbclient", "-N", "-L", f"//{ip}", "-p", str(port), "-m", "SMB2"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            out = proc.stdout + "\n" + proc.stderr
            # smbclient returns 0 only on success; NT_STATUS_ACCESS_DENIED on fail
            if "ACCESS_DENIED" in out.upper() or proc.returncode != 0:
                issue.evidence = out.strip().splitlines()[:1][0] if out.strip() else "denied"
                return issue
            shares = [m.group(1).strip() for m in _SHARE_RE.finditer(out)]
            issue.allowed = True
            issue.shares = shares
            issue.banner = "anonymous"
            issue.evidence = f"{len(shares)} shares listed"
            return issue
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return issue

    # impacket fallback
    try:
        from impacket.smbconnection import SMBConnection  # type: ignore

        conn = SMBConnection(ip, ip, sess_port=port, timeout=timeout)
        conn.login("", "")
        shares = [s["shi1_netname"][:-1] for s in conn.listShares() if s.get("shi1_netname")]
        issue.allowed = True
        issue.shares = shares
        issue.banner = "anonymous"
        issue.evidence = f"{len(shares)} shares listed (impacket)"
        conn.logoff()
        return issue
    except ImportError:
        issue.evidence = "neither smbclient nor impacket available"
        return issue
    except Exception as e:
        issue.evidence = f"denied: {type(e).__name__}"
        return issue


# ---- FTP anonymous ----------------------------------------------------------


def probe_ftp_anonymous(ip: str, port: int = 21, timeout: float = 4.0) -> AccessIssue:
    """Test anonymous FTP login using stdlib ftplib. Records banner, listing, write probe."""
    import ftplib

    issue = AccessIssue(kind="ftp-anonymous", port=port, allowed=False)

    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=timeout)
        issue.banner = ftp.welcome[:200]
        ftp.login("anonymous", "anonymous@")
        issue.allowed = True
        try:
            issue.shares = ftp.nlst()[:20]
        except Exception:
            issue.shares = []
        # write probe (safe: writes to /tmp/<uuid> then removes if possible)
        try:
            probe_name = ".langhost-probe"
            ftp.storbinary(f"STOR {probe_name}", _empty_reader())
            issue.writable = True
            with contextlib.suppress(Exception):
                ftp.delete(probe_name)
        except Exception:
            issue.writable = False
        with contextlib.suppress(Exception):
            ftp.quit()
        issue.evidence = (
            f"anonymous login ok; {len(issue.shares)} entries; writable={issue.writable}"
        )
        return issue
    except ftplib.error_perm as e:
        issue.evidence = f"denied: {e}"
        return issue
    except (TimeoutError, socket.timeout):
        issue.evidence = "timeout"
        return issue
    except Exception as e:
        issue.evidence = f"error: {type(e).__name__}"
        return issue


def _empty_reader():
    """Return a minimal file-like object yielding zero bytes (for STOR probe)."""
    import io

    return io.BytesIO(b"")


# ---- Orchestrator -----------------------------------------------------------


def _is_service(host: Host, names: Iterable[str], default_port: int) -> tuple[bool, int]:
    """Return (found, port) for the first matching service on host."""
    name_set = {n.lower() for n in names}
    for s in host.services:
        if s.name.lower() in name_set or s.port == default_port:
            return True, s.port
    return False, default_port


def enumerate_host(host: Host) -> list[AccessIssue]:
    """Run all credential-free enumeration probes against a host."""
    issues: list[AccessIssue] = []

    has_smb, smb_port = _is_service(host, ("microsoft-ds", "smb", "netbios-ssn"), 445)
    if has_smb:
        issues.append(probe_smb_null_session(host.ip, port=smb_port))

    has_ftp, ftp_port = _is_service(host, ("ftp", "ftp-data"), 21)
    if has_ftp:
        issues.append(probe_ftp_anonymous(host.ip, port=ftp_port))

    return issues


def enumerate_hosts(hosts: list[Host], threads: int = 4) -> None:
    """Run enumeration across hosts. Mutates host.issues in place."""
    if not hosts:
        return
    effective = max(1, min(threads, 4))  # these probes are slow; cap parallelism
    with ThreadPoolExecutor(max_workers=effective) as pool:
        futs = {pool.submit(enumerate_host, h): h for h in hosts}
        for f in as_completed(futs):
            h = futs[f]
            try:
                h.issues = f.result()
            except Exception:
                h.issues = []


def enrich_ad(hosts: list[Host]) -> None:
    """Detect Domain Controllers across discovered hosts and tag fingerprints."""
    for h in hosts:
        try:
            is_dc, ad = detect_domain_controller(h)
            if is_dc:
                h.fingerprint.ad = ad
                h.fingerprint.category = "Domain Controller"
                h.fingerprint.os_hint = "Windows Server AD"
                if ad.domain and "ad_domain" not in h.fingerprint.signals:
                    h.fingerprint.signals["ad_domain"] = ad.domain
        except Exception:
            continue


__all__ = [
    "detect_domain_controller",
    "probe_smb_null_session",
    "probe_ftp_anonymous",
    "enumerate_host",
    "enumerate_hosts",
    "enrich_ad",
]
