from langhost.models import AdInfo, Fingerprint, Host, Service
from langhost.offensive.enum import detect_domain_controller


def _host_with_services(services: list[Service]) -> Host:
    h = Host(ip="192.168.1.10", mac="00:11:22:33:44:55")
    h.services = services
    h.fingerprint = Fingerprint()
    return h


def test_detect_dc_via_port_combo():
    # 53 + 88 + 389 + 445 + 135 + 464 + 3268 = full AD port set
    h = _host_with_services(
        [
            Service(port=53, name="domain"),
            Service(port=88, name="kerberos"),
            Service(port=389, name="ldap"),
            Service(port=445, name="microsoft-ds"),
            Service(port=135, name="msrpc"),
            Service(port=464, name="kpasswd"),
            Service(port=3268, name="global-cat"),
        ]
    )
    is_dc, ad = detect_domain_controller(h)
    assert is_dc is True
    assert isinstance(ad, AdInfo)
    assert ad.confidence > 0.5


def test_detect_dc_via_product_banner():
    h = _host_with_services(
        [
            Service(port=389, name="ldap", product="Microsoft Windows AD LDAP"),
            Service(port=445, name="microsoft-ds", product="Windows Server 2016"),
        ]
    )
    is_dc, _ = detect_domain_controller(h)
    assert is_dc is True


def test_detect_not_dc_for_random_workstation():
    h = _host_with_services(
        [
            Service(port=445, name="microsoft-ds"),
            Service(port=3389, name="ms-wbt-server"),
        ]
    )
    is_dc, ad = detect_domain_controller(h)
    assert is_dc is False
    assert ad.is_dc is False


def test_detect_not_dc_when_only_one_port():
    h = _host_with_services([Service(port=445, name="microsoft-ds")])
    is_dc, _ = detect_domain_controller(h)
    assert is_dc is False
