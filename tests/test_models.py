from langhost.models import Host


def test_host_empty_services():
    h = Host(ip="1.1.1.1")
    assert h.services == []
    assert h.fingerprint.category == "Unknown"


def test_as_dict_structure():
    h = Host(ip="1.1.1.1", mac="aa:bb:cc:dd:ee:ff")
    d = h.as_dict()
    for key in (
        "ip",
        "mac",
        "hostname",
        "vendor",
        "category",
        "os_hint",
        "confidence",
        "mdns",
        "upnp",
        "services",
    ):
        assert key in d
