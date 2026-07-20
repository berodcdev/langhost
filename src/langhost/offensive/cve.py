"""CVE correlation: searchsploit offline-first + NVD online fallback with cache.

Strategy:
  1. Offline-first: if `searchsploit` is on PATH, query local exploitdb by
     product/version. Returns EDB-IDs that we map to CVEs when possible.
  2. Online fallback: when searchsploit misses or is unavailable, query the
     NVD 2.0 API by CPE (preferred) or product string. Cached for 7 days
     under ~/.cache/langhost/cve/ to respect rate limits.

All queries return list[CveFinding] and mutate Service.cves in place.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from langhost.config import CVE_CACHE_DIR, CVE_CACHE_TTL_DAYS, NVD_API_URL
from langhost.models import CveFinding, Host, Service

_EMBEDDED_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_EDB_ID_RE = re.compile(r"EDB-(\d+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# searchsploit (offline)
# ---------------------------------------------------------------------------


def _searchsploit_query(query: str, timeout: int = 15) -> list[CveFinding]:
    """Run `searchsploit --json <query>` and return CveFindings.

    searchsploit returns Exploit-DB entries; we map to CVEs via the `--cve`
    flag when available. Best-effort: not every EDB maps to a CVE.
    """
    if not shutil.which("searchsploit"):
        return []
    try:
        proc = subprocess.run(
            ["searchsploit", "--json", query],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    items = data.get("RESULTS_EXPLOIT") or data.get("results_exploit") or []
    findings: list[CveFinding] = []
    for item in items:
        title = item.get("Title", "")
        edb = item.get("EDB-ID") or item.get("edb-id")
        cve_match = _EMBEDDED_CVE_RE.search(title)
        cve_id = cve_match.group(0).upper() if cve_match else ""
        findings.append(
            CveFinding(
                cve_id=cve_id or f"EDB-{edb}" if edb else "unknown",
                cvss=None,
                severity="",
                source="searchsploit",
                exploit_db_id=str(edb) if edb else None,
                description=title,
                matched_product=query,
                confidence="medium" if cve_id else "low",
            )
        )
    return findings[:10]


def _service_query(service: Service) -> str:
    """Build a searchsploit query string from a Service."""
    parts = [p for p in (service.product, service.version) if p]
    if not parts:
        parts = [service.name]
    return " ".join(parts).strip()


# ---------------------------------------------------------------------------
# NVD online (with cache)
# ---------------------------------------------------------------------------


def _cache_key_cpe(cpe: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", cpe)
    return CVE_CACHE_DIR / f"cpe_{safe}.json"


def _cache_key_text(query: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", query)[:120]
    return CVE_CACHE_DIR / f"txt_{safe}.json"


def _cache_fresh(path: Path) -> bool:
    return path.exists() and (time.time() - path.stat().st_mtime) < CVE_CACHE_TTL_DAYS * 86400


def _cache_get(path: Path) -> list[CveFinding] | None:
    if not _cache_fresh(path):
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [CveFinding(**d) for d in data]
    except Exception:
        return None


def _cache_put(path: Path, findings: list[CveFinding]) -> None:
    try:
        CVE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps([vars(f) for f in findings], indent=2), encoding="utf-8")
    except Exception:
        pass


def _severity_from_cvss(cvss: float | None) -> str:
    if cvss is None:
        return ""
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _nvd_query_cpe(cpe: str, timeout: float = 8.0) -> list[CveFinding]:
    """Query NVD by exact CPE (preferred path)."""
    url = f"{NVD_API_URL}?cpeName={cpe}"
    return _nvd_fetch(url, _cache_key_cpe(cpe), timeout)


def _nvd_query_text(query: str, timeout: float = 8.0) -> list[CveFinding]:
    """Query NVD by keyword (fallback when CPE unavailable)."""
    url = f"{NVD_API_URL}?keywordSearch={query}"
    return _nvd_fetch(url, _cache_key_text(query), timeout)


def _nvd_fetch(url: str, cache_path: Path, timeout: float) -> list[CveFinding]:
    cached = _cache_get(cache_path)
    if cached is not None:
        return cached
    try:
        import urllib.request

        req = urllib.request.Request(url, headers={"User-Agent": "langhost/0.2"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return []
    findings: list[CveFinding] = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        cvss = None
        for m in cve.get("metrics", {}).values():
            if m:
                cvss = m[0].get("cvssData", {}).get("baseScore")
                break
        descs = cve.get("descriptions", [])
        desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        findings.append(
            CveFinding(
                cve_id=cve_id,
                cvss=cvss,
                severity=_severity_from_cvss(cvss),
                source="nvd",
                description=desc[:300],
                confidence="high",
            )
        )
    _cache_put(cache_path, findings)
    return findings[:20]


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def lookup_service_cves(service: Service) -> list[CveFinding]:
    """Correlate CVEs for a single Service. Returns findings, dedup by cve_id."""
    findings: list[CveFinding] = []
    seen: set[str] = set()

    # 1) searchsploit offline-first
    query = _service_query(service)
    if query and shutil.which("searchsploit"):
        findings.extend(_searchsploit_query(query))

    # 2) NVD online: prefer exact CPE, fallback to product string
    if service.cpe:
        findings.extend(_nvd_query_cpe(service.cpe))
    elif service.product:
        findings.extend(_nvd_query_text(f"{service.product} {service.version}".strip()))

    # Dedup by CVE id (or EDB-XXX when no CVE)
    deduped: list[CveFinding] = []
    for f in findings:
        key = f.cve_id.upper()
        if key in seen or not key or key == "UNKNOWN":
            continue
        seen.add(key)
        deduped.append(f)
    return deduped


def lookup_host_cves(host: Host) -> None:
    """Populate Service.cves for every service on the host."""
    for s in host.services:
        try:
            s.cves = lookup_service_cves(s)
        except Exception:
            s.cves = []


def lookup_hosts_cves(hosts: list[Host], threads: int = 4) -> None:
    """Run CVE lookup across hosts concurrently. Mutates services in place."""
    if not hosts:
        return
    effective = max(1, min(threads, 4))  # respect NVD rate limits
    with ThreadPoolExecutor(max_workers=effective) as pool:
        futs = {pool.submit(lookup_host_cves, h): h for h in hosts}
        for f in as_completed(futs):
            try:
                f.result()
            except Exception:
                continue


__all__ = [
    "lookup_service_cves",
    "lookup_host_cves",
    "lookup_hosts_cves",
]
