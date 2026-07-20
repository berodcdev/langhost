from langhost.fingerprint.classifier import enrich_host
from langhost.fingerprint.rules import RULES
from langhost.models import Fingerprint, Host, MdnsRecord, Service


def test_rules_have_categories():
    cats = {r.category for r in RULES}
    assert "Router/Gateway" in cats
    assert any("Apple" in c or "macOS" in c for c in cats)


def test_classify_apple_via_oui_and_airplay():
    h = Host(ip="192.168.1.10", mac="00:1C:B3:AA:BB:CC")
    h.fingerprint = Fingerprint(vendor="Apple, Inc.")
    mdns = [MdnsRecord(service_type="_airplay._tcp.local.", name="Apple-TV", host="apple-tv.local")]
    fp = enrich_host(h, mdns_pool=mdns, upnp_pool=[])
    assert fp.category in ("Workstation/macOS", "Smart TV/Apple TV")


def test_classify_router_via_vendor():
    h = Host(ip="192.168.1.1", mac="50:C7:BF:11:22:33")
    h.fingerprint = Fingerprint(vendor="TP-LINK Technologies Co.,Ltd.")
    fp = enrich_host(h, mdns_pool=[], upnp_pool=[])
    assert "Router" in fp.category


def test_classify_iot_via_hap():
    h = Host(ip="192.168.1.50", mac="24:0A:C4:AA:BB:CC")
    mdns = [
        MdnsRecord(
            service_type="_hap._tcp.local.",
            name="Living-Light",
            addresses=["192.168.1.50"],
        )
    ]
    fp = enrich_host(h, mdns_pool=mdns, upnp_pool=[])
    assert "IoT" in fp.category


def test_classify_windows_via_smb_port():
    h = Host(ip="192.168.1.20", mac="00:11:22:33:44:55")
    h.fingerprint = Fingerprint(vendor="Dell Inc.")
    h.services = [Service(port=445, name="microsoft-ds"), Service(port=3389, name="ms-wbt-server")]
    fp = enrich_host(h, mdns_pool=[], upnp_pool=[])
    assert fp.category == "Workstation/Windows"


def test_unknown_when_no_signals():
    h = Host(ip="10.0.0.5", mac="")
    fp = enrich_host(h, mdns_pool=[], upnp_pool=[])
    assert fp.category == "Unknown"
    assert fp.confidence == 0.0


def test_host_as_dict_serializable():
    h = Host(ip="1.2.3.4", mac="00:11:22:33:44:55", hostname="host")
    h.fingerprint = Fingerprint(vendor="Acme", category="Router/Gateway", confidence=0.5)
    d = h.as_dict()
    assert d["ip"] == "1.2.3.4"
    assert d["category"] == "Router/Gateway"
