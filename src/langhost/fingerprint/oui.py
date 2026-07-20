"""OUI (MAC vendor) lookup with local IEEE cache + mac-vendor-lookup fallback."""

from __future__ import annotations

import time

from langhost.config import CACHE_DIR, OUI_CACHE, OUI_FALLBACK_URL, OUI_TTL_DAYS

_cache: dict[str, str] = {}


def _ensure_cache_file() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if OUI_CACHE.exists() and _cache_fresh():
        return
    _download_oui()


def _cache_fresh() -> bool:
    return (time.time() - OUI_CACHE.stat().st_mtime) < OUI_TTL_DAYS * 86400


def _download_oui() -> bool:
    import urllib.request

    try:
        urllib.request.urlretrieve(OUI_FALLBACK_URL, OUI_CACHE)  # noqa: S310
        return True
    except Exception:
        return False


def _load_cache() -> dict[str, str]:
    global _cache
    if _cache:
        return _cache
    if not OUI_CACHE.exists() and not _download_oui():
        return _cache
    try:
        for line in OUI_CACHE.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line or "(hex)" not in line:
                continue
            try:
                prefix, vendor = line.split("(hex)", 1)
                prefix = prefix.strip().replace("-", ":").upper()
                _cache[prefix] = vendor.strip()
            except ValueError:
                continue
    except OSError:
        pass
    return _cache


def lookup_vendor(mac: str) -> str:
    """Return vendor name for a MAC address, or '' if unknown."""
    if not mac:
        return ""
    oui = mac.upper().replace("-", ":")[:8]
    cache = _load_cache()
    if oui in cache:
        return cache[oui]
    # fallback online
    try:
        from mac_vendor_lookup import MacLookup

        return MacLookup().lookup(mac) or ""
    except Exception:
        return ""


def vendor_category_hint(vendor: str) -> str:
    """Coarse category hint from vendor name (used as a fallback signal)."""
    v = vendor.lower()
    if any(k in v for k in ("apple", "iphone")):
        return "Apple"
    if "espressif" in v or "tuya" in v or "xiaomi" in v:
        return "IoT"
    if "samsung" in v:
        return "Samsung"
    if "microsoft" in v:
        return "Microsoft"
    if "intel" in v or "realtek" in v or "asus" in v or "msi" in v:
        return "PC"
    return ""


__all__ = ["lookup_vendor", "vendor_category_hint"]
