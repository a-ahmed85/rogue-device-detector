"""Week 1 tests. Discovery is simulated, so these need no network access or admin rights."""

import json

import pytest
from click.testing import CliRunner

from rdd.cli import cli
from rdd.core import run_scan
from rdd.db import connect, list_devices, list_scans
from rdd.inventory import Allowlist, is_locally_administered, lookup_vendor
from rdd.scanner import DiscoveredHost, normalize_mac

ROUTER = DiscoveredHost(ip="192.168.56.1", mac="08:00:27:00:00:01")
WS1 = DiscoveredHost(ip="192.168.56.10", mac="08:00:27:00:00:10")
ROGUE = DiscoveredHost(ip="192.168.56.66", mac="52:54:00:de:ad:01")


@pytest.fixture
def env(tmp_path):
    conn = connect(tmp_path / "rdd.sqlite3")
    al = Allowlist(tmp_path / "allowlist.yaml")
    al.add(ROUTER.mac, "lab-router", ip="192.168.56.1")
    al.add(WS1.mac, "corp-ws-01")
    yield conn, al, tmp_path
    conn.close()


def scan(conn, al, hosts):
    return run_scan(conn, al, subnet="192.168.56.0/24", discover=lambda: list(hosts))


def test_normalize_mac_formats():
    assert normalize_mac("08-00-27-AA-BB-CC") == "08:00:27:aa:bb:cc"
    assert normalize_mac("0800.27aa.bbcc") == "08:00:27:aa:bb:cc"
    assert normalize_mac("080027aabbcc") == "08:00:27:aa:bb:cc"
    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")


def test_vendor_lookup_hypervisors():
    assert "VirtualBox" in lookup_vendor("08:00:27:12:34:56")
    assert lookup_vendor("52:54:00:12:34:56") == "QEMU/KVM"
    assert is_locally_administered("02:00:00:00:00:01")
    assert not is_locally_administered("08:00:27:00:00:01")


def test_unknown_device_flagged(env):
    conn, al, _ = env
    report = scan(conn, al, [ROUTER, WS1, ROGUE])
    assert report.authorized_count == 2
    assert report.unknown_count == 1
    assert report.devices[0].mac == ROGUE.mac  # unknown devices sort first
    assert report.devices[0].status == "unknown"


def test_first_seen_then_repeat(env):
    conn, al, _ = env
    r1 = scan(conn, al, [ROUTER, ROGUE])
    assert r1.new_count == 2
    r2 = scan(conn, al, [ROUTER, ROGUE])
    assert r2.new_count == 0
    rows = {r["mac"]: r for r in list_devices(conn)}
    assert rows[ROGUE.mac]["seen_count"] == 2
    assert [s["devices_found"] for s in list_scans(conn)] == [2, 2]


def test_ip_mismatch_note(env):
    conn, al, _ = env
    moved = DiscoveredHost(ip="192.168.56.200", mac=ROUTER.mac)
    report = scan(conn, al, [moved])
    assert report.devices[0].ip_mismatch
    assert "expected 192.168.56.1" in report.devices[0].notes


def test_scan_results_history(env):
    conn, al, _ = env
    r = scan(conn, al, [ROUTER, WS1, ROGUE])
    rows = conn.execute("SELECT * FROM scan_results WHERE scan_id = ?", (r.scan_id,)).fetchall()
    assert len(rows) == 3


def test_allowlist_roundtrip(tmp_path):
    al = Allowlist(tmp_path / "a.yaml")
    al.add("08-00-27-AA-BB-CC", "box")
    al2 = Allowlist(tmp_path / "a.yaml")
    assert al2.is_authorized("08:00:27:aa:bb:cc")
    assert al2.remove("08:00:27:aa:bb:cc")
    assert not Allowlist(tmp_path / "a.yaml").is_authorized("08:00:27:aa:bb:cc")


def test_cli_scan_approve_flow(tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("network:\n  subnet: 192.168.56.0/24\n", encoding="utf-8")
    monkeypatch.setattr("rdd.cli.arp_sweep", lambda *a, **k: [ROUTER, ROGUE])
    runner = CliRunner()

    res = runner.invoke(cli, ["-c", str(cfg), "scan", "--json", "--no-resolve"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["summary"] == {"total": 2, "authorized": 0, "unknown": 2, "new": 2}

    res = runner.invoke(cli, ["-c", str(cfg), "scan", "--no-resolve", "--fail-on-unknown"])
    assert res.exit_code == 2

    res = runner.invoke(cli, ["-c", str(cfg), "approve", ROUTER.mac, "--name", "lab-router"])
    assert res.exit_code == 0, res.output

    res = runner.invoke(cli, ["-c", str(cfg), "scan", "--json", "--no-resolve"])
    assert json.loads(res.output)["summary"]["authorized"] == 1

    res = runner.invoke(cli, ["-c", str(cfg), "devices", "--unknown", "--json"])
    assert [d["mac"] for d in json.loads(res.output)] == [ROGUE.mac]
