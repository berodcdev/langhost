"""Declarative fingerprint rules. Each rule matches signals and adds score to a category.

Signals come from:
  - oui_vendor:    normalized vendor string from OUI lookup
  - mdns_service:  mDNS service type (e.g. _airplay._tcp.local.)
  - mdns_name:     mDNS service name (e.g. 'Kitchen-Fridge')
  - mdns_host:     mDNS server hostname (.local)
  - upnp_device:   UPnP deviceType
  - upnp_name:     UPnP friendlyName
  - upnp_server:   UPnP SERVER header
  - service_port:  open TCP port
  - service_product: nmap product string
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass
class Rule:
    category: str
    os_hint: str
    weight: float
    strength: float = 1.0
    signal: str = ""
    contains: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    custom: Callable[[dict], bool] | None = None

    def matches(self, signals: dict[str, object]) -> bool:
        if self.custom is not None:
            try:
                return bool(self.custom(signals))
            except Exception:
                return False
        if self.signal and self.contains:
            val = signals.get(self.signal)
            if val is None:
                return False
            if isinstance(val, (list, tuple)):
                return any(any(c.lower() in str(v).lower() for c in self.contains) for v in val)
            return any(c.lower() in str(val).lower() for c in self.contains)
        if self.ports:
            open_ports = signals.get("open_ports") or []
            return any(p in open_ports for p in self.ports)
        return False


RULES: list[Rule] = [
    # --- Apple family ---
    Rule(
        "Workstation/macOS",
        "macOS",
        0.45,
        signal="oui_vendor",
        contains=("apple, inc", "apple inc"),
    ),
    Rule(
        "Smart TV/Apple TV",
        "tvOS",
        0.35,
        signal="mdns_service",
        contains=("_airplay._tcp", "_raop._tcp"),
    ),
    Rule("Mobile/iOS", "iOS", 0.35, signal="service_port", ports=(62078,)),
    Rule("Smart Speaker/HomePod", "HomePodOS", 0.30, signal="mdns_name", contains=("homepod",)),
    # --- Windows family ---
    Rule("Workstation/Windows", "Windows", 0.35, signal="mdns_service", contains=("_smb._tcp",)),
    Rule("Workstation/Windows", "Windows", 0.30, signal="service_port", ports=(3389, 445, 139)),
    Rule(
        "Workstation/Windows",
        "Windows",
        0.30,
        signal="oui_vendor",
        contains=("microsoft", "dell", "hp", "hewlett", "lenovo", "asusrock"),
    ),
    # --- Linux family ---
    Rule(
        "Workstation/Linux",
        "Linux",
        0.25,
        signal="mdns_service",
        contains=("_ssh._tcp", "_sftp-ssh._tcp"),
    ),
    Rule(
        "Server/Linux",
        "Linux",
        0.30,
        custom=lambda s: any(p in (s.get("open_ports") or []) for p in (22, 80, 443, 3000))
        and _no_gui_signals(s),
    ),
    Rule(
        "Server/Linux",
        "Linux",
        0.25,
        signal="service_product",
        contains=("openssh", "apache httpd", "nginx"),
    ),
    # --- Smart TV / Cast ---
    Rule(
        "Smart TV",
        "Chromecast/AndroidTV",
        0.45,
        signal="mdns_service",
        contains=("_googlecast._tcp",),
    ),
    Rule(
        "Smart TV",
        "Tizen/WebOS",
        0.30,
        signal="oui_vendor",
        contains=("samsung", "lg", "vizio", "hisense", "tcl"),
    ),
    Rule("Smart TV", "SmartTV", 0.25, signal="mdns_name", contains=("tv", "television")),
    Rule(
        "Smart TV",
        "SmartTV",
        0.20,
        signal="mdns_service",
        contains=("_dial._tcp", "_mediareceiver._tcp", "_dlna._tcp"),
    ),
    # --- Smart speakers ---
    Rule(
        "Smart Speaker (Alexa)",
        "Alexa",
        0.50,
        signal="mdns_service",
        contains=("_alexa._tcp", "_amznplay._tcp"),
    ),
    Rule(
        "Smart Speaker (Google)",
        "GoogleHome",
        0.40,
        signal="mdns_service",
        contains=("_googlecast._tcp",),
    ),
    Rule(
        "Smart Speaker (Alexa)",
        "Alexa",
        0.35,
        signal="mdns_name",
        contains=("echo", "alexa", "amazon"),
    ),
    # --- IoT ---
    Rule(
        "IoT Device", "Tuya/ESP", 0.35, signal="oui_vendor", contains=("espressif", "tuya", "esp")
    ),
    Rule("IoT Device", "HomeKit", 0.35, signal="mdns_service", contains=("_hap._tcp", "_hap._udp")),
    Rule("IoT Device", "SmartThings", 0.30, signal="upnp_name", contains=("smartthings",)),
    Rule(
        "IoT Device",
        "IoT",
        0.25,
        signal="mdns_name",
        contains=("thermostat", "fridge", "garage", "sensor", "switch", "plug"),
    ),
    # --- Network gear ---
    Rule(
        "Router/Gateway",
        "RouterOS",
        0.45,
        signal="oui_vendor",
        contains=(
            "tp-link",
            "asus",
            "netgear",
            "d-link",
            "linksys",
            "cisco",
            "huawei",
            "mercusys",
            "tenda",
            "technicolor",
            "sagemcom",
            "zyxel",
            "avm",
        ),
    ),
    Rule(
        "Router/Gateway",
        "RouterOS",
        0.35,
        signal="upnp_server",
        contains=("upnp/1.0", "miniupnpd", "linux-igd", "router"),
    ),
    Rule("Router/Gateway", "RouterOS", 0.30, signal="service_port", ports=(53, 67, 68, 1900)),
    # --- Printers ---
    Rule(
        "Printer",
        "Printer",
        0.40,
        signal="mdns_service",
        contains=("_ipp._tcp", "_ipps._tcp", "_printer._tcp"),
    ),
    Rule("Printer", "Printer", 0.30, signal="service_port", ports=(9100, 631, 515)),
    Rule("Printer", "Printer", 0.25, signal="upnp_name", contains=("printer", "mfp")),
    # --- NAS ---
    Rule(
        "NAS",
        "Synology/QNAP",
        0.40,
        signal="service_product",
        contains=("synology", "qnap", "trueNAS", "freenas"),
    ),
    Rule("NAS", "NAS", 0.30, signal="service_port", ports=(5000, 5001, 8080, 8443)),
    # --- IP cameras ---
    Rule(
        "IP Camera",
        "IPCamera",
        0.35,
        signal="mdns_name",
        contains=("camera", "nvr", "dvr", "hikvision", "dahua"),
    ),
    Rule("IP Camera", "IPCamera", 0.25, signal="service_port", ports=(554, 8000, 8080)),
    # --- Gaming ---
    Rule(
        "Game Console",
        "Console",
        0.40,
        signal="oui_vendor",
        contains=("sony", "nintendo", "microsoft"),
    ),
    Rule(
        "Game Console",
        "Console",
        0.35,
        signal="mdns_name",
        contains=("playstation", "xbox", "nintendo"),
    ),
]


def _no_gui_signals(signals: dict) -> bool:
    """Heuristic: server-like if SSH open and no RDP/SMB."""
    ports = signals.get("open_ports") or []
    return 22 in ports and 3389 not in ports


__all__ = ["Rule", "RULES"]
