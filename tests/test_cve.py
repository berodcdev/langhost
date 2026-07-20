from langhost.models import CveFinding, Host, Service
from langhost.offensive.cve import _severity_from_cvss, lookup_service_cves


def test_severity_thresholds():
    assert _severity_from_cvss(9.5) == "CRITICAL"
    assert _severity_from_cvss(7.0) == "HIGH"
    assert _severity_from_cvss(4.0) == "MEDIUM"
    assert _severity_from_cvss(2.0) == "LOW"
    assert _severity_from_cvss(None) == ""


def test_lookup_service_cves_returns_list_type(monkeypatch):
    # searchsploit likely absent in test env -> empty list, no crash
    monkeypatch.setattr("langhost.offensive.cve.shutil.which", lambda x: None)
    monkeypatch.setattr("langhost.offensive.cve._nvd_query_cpe", lambda *a, **k: [])
    monkeypatch.setattr("langhost.offensive.cve._nvd_query_text", lambda *a, **k: [])
    svc = Service(port=22, name="ssh", product="OpenBSD OpenSSH", version="7.4")
    findings = lookup_service_cves(svc)
    assert isinstance(findings, list)


def test_lookup_service_cves_dedups(monkeypatch):
    f1 = CveFinding(cve_id="CVE-2021-1234", severity="HIGH", source="searchsploit")
    f2 = CveFinding(cve_id="CVE-2021-1234", severity="HIGH", source="nvd")
    monkeypatch.setattr("langhost.offensive.cve.shutil.which", lambda x: "searchsploit")
    monkeypatch.setattr("langhost.offensive.cve._searchsploit_query", lambda *a, **k: [f1])
    monkeypatch.setattr("langhost.offensive.cve._nvd_query_text", lambda *a, **k: [f2])
    svc = Service(port=80, name="http", product="Apache httpd", version="2.4.49")
    findings = lookup_service_cves(svc)
    # dedup by cve_id
    assert len(findings) == 1
    assert findings[0].cve_id == "CVE-2021-1234"


def test_host_cves_aggregation():
    h = Host(ip="1.2.3.4")
    h.services = [
        Service(
            port=22,
            name="ssh",
            product="OpenSSH",
            version="7.4",
            cves=[CveFinding(cve_id="CVE-2023-1", severity="HIGH", source="nvd")],
        ),
        Service(
            port=80,
            name="http",
            product="nginx",
            version="1.0",
            cves=[CveFinding(cve_id="CVE-2023-2", severity="MEDIUM", source="nvd")],
        ),
    ]
    all_cves = [c for s in h.services for c in s.cves]
    assert len(all_cves) == 2
    assert {c.cve_id for c in all_cves} == {"CVE-2023-1", "CVE-2023-2"}
