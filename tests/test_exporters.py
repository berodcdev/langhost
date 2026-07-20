import json
from pathlib import Path

from langhost.models import AccessIssue, AdInfo, CveFinding, Fingerprint, Host, Service


def _sample_hosts():
    h = Host(ip="192.168.1.10", mac="00:1C:B3:AA:BB:CC", hostname="dc01.corp.local")
    h.fingerprint = Fingerprint(
        vendor="Microsoft Corporation",
        category="Domain Controller",
        os_hint="Windows Server AD",
        confidence=0.9,
        ad=AdInfo(is_dc=True, confidence=0.9, domain="CORP", forest="corp.local"),
    )
    h.services = [
        Service(
            port=445,
            name="microsoft-ds",
            product="Windows Server 2016",
            version="6.1",
            cpe="cpe:/o:microsoft:windows_server_2016:-",
            cves=[
                CveFinding(
                    cve_id="CVE-2017-0144",
                    cvss=8.1,
                    severity="HIGH",
                    source="searchsploit",
                    exploit_db_id="41891",
                    description="EternalBlue SMBv1",
                    confidence="high",
                ),
            ],
        ),
        Service(port=22, name="ssh", product="OpenSSH", version="7.4"),
    ]
    h.issues = [
        AccessIssue(
            kind="smb-null-session",
            port=445,
            allowed=True,
            shares=["NETLOGON", "SYSVOL", "C$"],
            evidence="3 shares listed",
        ),
    ]
    return [h]


def test_json_export_writes_canonical_schema(tmp_path: Path):
    from langhost.exporters import json as exp

    out = tmp_path / "scan.json"
    exp.export(_sample_hosts(), out, scan_meta={"cidr": "192.168.1.0/24"})
    data = json.loads(out.read_text())
    assert data["schema_version"] == "1.0"
    assert data["scan"]["tool"] == "langhost"
    assert data["scan"]["cidr"] == "192.168.1.0/24"
    assert len(data["hosts"]) == 1
    h = data["hosts"][0]
    assert h["category"] == "Domain Controller"
    assert h["ad"]["is_dc"] is True
    assert h["ad"]["domain"] == "CORP"
    assert h["issues"][0]["kind"] == "smb-null-session"
    assert h["issues"][0]["allowed"] is True
    assert h["services"][0]["cves"][0]["cve_id"] == "CVE-2017-0144"


def test_metasploit_export_emits_rc_script(tmp_path: Path):
    from langhost.exporters import metasploit as exp

    out = tmp_path / "scan.rc"
    exp.export(_sample_hosts(), out)
    text = out.read_text()
    assert "workspace -t langhost" in text
    assert "hosts -a 192.168.1.10" in text
    assert "services" in text
    assert "smb-null-session" in text
    assert "CVE-2017-0144" in text
    assert "ad_domain" in text


def test_nmap_xml_export_valid_xml(tmp_path: Path):
    from langhost.exporters import nmap_xml as exp

    out = tmp_path / "scan.xml"
    exp.export(_sample_hosts(), out)
    text = out.read_text()
    assert "<?xml" in text
    assert "<nmaprun" in text
    assert 'addr="192.168.1.10"' in text
    assert 'portid="445"' in text
    assert "cpe:/o:microsoft:windows_server_2016:-" in text
    assert "langhost-cves" in text
    assert "langhost-smb-null-session" in text
    assert "Domain Controller" in text or "Windows Server AD" in text


def test_csv_export_includes_new_columns(tmp_path: Path):
    from langhost.exporters import csv as exp

    out = tmp_path / "scan.csv"
    exp.export(_sample_hosts(), out)
    text = out.read_text()
    assert "ip,mac,hostname,vendor,category,os_hint,confidence,open_ports,services" in text
    assert "192.168.1.10" in text
    assert "Domain Controller" in text
