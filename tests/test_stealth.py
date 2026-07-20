from langhost.offensive.stealth import (
    mac_stream,
    nmap_stealth_args,
    random_mac,
    should_disable_rustscan,
)


def test_random_mac_uses_real_oui():
    mac = random_mac()
    assert mac.count(":") == 5
    # OUI prefix should be 8 chars (XX:XX:XX)
    assert len(mac.split(":")[0]) == 2


def test_random_mac_with_explicit_oui():
    mac = random_mac(oui="00:1C:B3")
    assert mac.startswith("00:1C:B3:")


def test_mac_stream_rotates():
    macs = list(mac_stream(150, rotate_every=50))
    assert len(macs) == 150
    # rotation at index 50 and 100 -> at least 3 distinct macs total
    assert len(set(macs)) >= 3


def test_mac_stream_zero_returns_empty():
    macs = list(mac_stream(0))
    assert macs == []


def test_nmap_stealth_args_default_t1():
    args = nmap_stealth_args(fast=False)
    assert "-T1" in args
    assert "-f -f" in args
    assert "-D ME,RND:5" in args
    assert "--source-port 53" in args


def test_nmap_stealth_args_fast_uses_t2():
    args = nmap_stealth_args(fast=True)
    assert "-T2" in args
    assert "-T1" not in args


def test_nmap_stealth_args_zombie_adds_idle_scan():
    args = nmap_stealth_args(zombie="10.0.0.5:80")
    assert "-sI 10.0.0.5:80" in args


def test_should_disable_rustscan_in_stealth():
    assert should_disable_rustscan(stealth=True) is True
    assert should_disable_rustscan(stealth=False) is False
