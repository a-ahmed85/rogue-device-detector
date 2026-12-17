"""Week 2 tests: detection rules, engine dedupe, packet parsing, pcap replay.

Packets are built in memory (and written to a temp pcap for the replay test).
Nothing is sent on the network.
"""

import json
import sqlite3

import pytest
from click.testing import CliRunner

from rdd.cli import cli
from rdd.config import DetectionSettings
from rdd.db import connect, list_alerts, list_devices
from rdd.detectors import DetectionEngine
from rdd.events import ArpEvent, DhcpEvent, DnsResponseEvent
from rdd.inventory import Allowlist
from rdd.monitor import packet_to_event

GW_IP, GW_MAC = "192.168.56.2", "08:00:27:00:00:02"
WS_IP, WS_MAC = "192.168.56.10", "08:00:27:00:00:10"
ROGUE_MAC = "52:54:00:de:ad:01"


@pytest.fixture
def env(tmp_path):
    conn = connect(tmp_path / "rdd.sqlite3")
    al = Allowlist(tmp_path / "allowlist.yaml")
    al.add(GW_MAC, "lab-gateway", ip=GW_IP)
    al.add(WS_MAC, "corp-ws-01", ip=WS_IP)
    settings = DetectionSettings(
        subnet="192.168.56.0/24",
        gateway_ip=GW_IP,
        approved_dhcp_servers=["192.168.56.100"],
        approved_dns_servers=[GW_IP],
    )
    yield conn, al, settings
    conn.close()


def make_engine(env, **kw):
    conn, al, settings = env
    return DetectionEngine(conn, al, settings, **kw)


def arp(ts, mac, ip, eth=None):
    return ArpEvent(ts=ts, op=2, eth_src=eth or mac, sender_mac=mac, sender_ip=ip)


def types(alerts):
    return [a.type for a in alerts]


# -- unknown devices --------------------------------------------------------
def test_authorized_device_is_quiet(env):
    eng = make_engine(env)
    assert eng.process(arp(1000, WS_MAC, WS_IP)) == []


def test_unknown_device_new_then_deduped(env):
    eng = make_engine(env)
    first = eng.process(arp(1000, ROGUE_MAC, "192.168.56.66"))
    assert types(first) == ["unknown_device"]
    assert first[0].severity == "high"          # never seen before
    assert eng.process(arp(1010, ROGUE_MAC, "192.168.56.66")) == []  # cooldown
    # Passive sighting landed in the inventory.
    assert ROGUE_MAC in {r["mac"] for r in list_devices(env[0])}


def test_new_device_burst(env):
    eng = make_engine(env)
    fired = []
    for i in range(5):
        fired += eng.process(arp(1000 + i, f"52:54:00:00:00:{i:02x}", f"192.168.56.{150 + i}"))
    assert "new_device_burst" in types(fired)


# -- ARP / IP spoofing ------------------------------------------------------
def test_gateway_mac_change_is_critical(env):
    eng = make_engine(env)
    eng.process(arp(1000, GW_MAC, GW_IP))
    fired = eng.process(arp(1001, ROGUE_MAC, GW_IP))
    gw = [a for a in fired if a.type == "gateway_mac_change"]
    assert gw and gw[0].severity == "critical"
    assert gw[0].details["expected_mac"] == GW_MAC


def test_ip_conflict(env):
    eng = make_engine(env)
    eng.process(arp(1000, WS_MAC, WS_IP))
    fired = eng.process(arp(1005, ROGUE_MAC, WS_IP))
    assert "ip_conflict" in types(fired)


def test_ip_reuse_after_window_is_not_conflict(env):
    eng = make_engine(env)
    eng.process(arp(1000, ROGUE_MAC, "192.168.56.70"))
    later = eng.process(arp(1000 + 3600, "52:54:00:aa:aa:aa", "192.168.56.70"))
    assert "ip_conflict" not in types(later)   # old lease expired, new device got the IP


def test_mac_claiming_many_ips(env):
    eng = make_engine(env)
    fired = []
    for i in range(3):
        fired += eng.process(arp(1000 + i, ROGUE_MAC, f"192.168.56.{20 + i}"))
    assert "mac_multi_ip" in types(fired)


def test_arp_header_mismatch(env):
    eng = make_engine(env)
    fired = eng.process(arp(1000, WS_MAC, WS_IP, eth=ROGUE_MAC))
    assert "arp_header_mismatch" in types(fired)


def test_allowlisted_device_on_wrong_ip(env):
    eng = make_engine(env)
    fired = eng.process(arp(1000, WS_MAC, "192.168.56.99"))
    assert types(fired) == ["ip_mismatch"]


def test_arp_probe_and_off_subnet_ignored(env):
    eng = make_engine(env)
    assert eng.process(arp(1000, ROGUE_MAC, "0.0.0.0")) == []
    assert eng.process(arp(1000, ROGUE_MAC, "10.0.0.5")) == []


# -- DHCP -------------------------------------------------------------------
def dhcp(ts, server_ip, server_mac, msg="offer"):
    return DhcpEvent(ts=ts, msg_type=msg, server_ip=server_ip, server_mac=server_mac,
                     server_id=server_ip, client_mac=WS_MAC, offered_ip="192.168.56.120")


def test_approved_dhcp_quiet_rogue_critical(env):
    eng = make_engine(env)
    assert eng.process(dhcp(1000, "192.168.56.100", "08:00:27:00:01:00")) == []
    fired = eng.process(dhcp(1001, "192.168.56.200", ROGUE_MAC))
    assert types(fired) == ["rogue_dhcp"] and fired[0].severity == "critical"


def test_multiple_dhcp_servers_without_allowlist(env):
    conn, al, settings = env
    settings.approved_dhcp_servers = []
    eng = DetectionEngine(conn, al, settings)
    assert eng.process(dhcp(1000, "192.168.56.100", "08:00:27:00:01:00")) == []
    assert types(eng.process(dhcp(1001, "192.168.56.200", ROGUE_MAC))) == ["multiple_dhcp_servers"]


# -- DNS --------------------------------------------------------------------
def dns(ts, src_ip, src_mac, answers, txid=0x1234):
    return DnsResponseEvent(ts=ts, src_ip=src_ip, src_mac=src_mac, dst_ip=WS_IP, dst_port=50000,
                            txid=txid, qname="intranet.lab", answers=tuple(sorted(answers)))


def test_dns_unapproved_resolver(env):
    eng = make_engine(env)
    assert eng.process(dns(1000, GW_IP, GW_MAC, ["192.168.56.50"])) == []
    fired = eng.process(dns(1001, "192.168.56.66", ROGUE_MAC, ["192.168.56.50"], txid=1))
    assert types(fired) == ["dns_unapproved_resolver"]


def test_dns_conflicting_answers(env):
    eng = make_engine(env)
    eng.process(dns(1000.0, GW_IP, GW_MAC, ["192.168.56.50"]))
    fired = eng.process(dns(1000.2, GW_IP, ROGUE_MAC, ["192.168.56.66"]))
    spoof = [a for a in fired if a.type == "dns_spoof"]
    assert spoof and spoof[0].details["second"]["answers"] == ["192.168.56.66"]


def test_dns_duplicate_identical_answer_is_fine(env):
    eng = make_engine(env)
    eng.process(dns(1000.0, GW_IP, GW_MAC, ["192.168.56.50"]))
    assert eng.process(dns(1000.5, GW_IP, GW_MAC, ["192.168.56.50"])) == []


# -- engine / storage -------------------------------------------------------
def test_alerts_persisted_with_message(env):
    eng = make_engine(env)
    eng.process(arp(1000, ROGUE_MAC, "192.168.56.66"))
    rows = list_alerts(env[0])
    assert len(rows) == 1
    assert "unauthorized" in json.loads(rows[0]["details"])["message"].lower()


def test_persistent_dedupe_across_engines(env):
    make_engine(env).process(arp(1000, ROGUE_MAC, "192.168.56.66"))
    # A second run (e.g. the next `rdd scan`) shouldn't re-raise inside the cooldown.
    assert make_engine(env).process(arp(1100, ROGUE_MAC, "192.168.56.66")) == []


def test_week1_database_is_migrated(tmp_path):
    path = tmp_path / "old.sqlite3"
    old = sqlite3.connect(path)
    old.execute("""CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
                   severity TEXT NOT NULL, type TEXT NOT NULL, src_mac TEXT, src_ip TEXT, details TEXT)""")
    old.commit()
    old.close()
    conn = connect(path)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    conn.close()
    assert "dedupe_key" in cols


# -- packet parsing + pcap replay ------------------------------------------
def _packets():
    from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, IP, UDP, Ether

    def a(t, mac, ip):
        p = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=mac, psrc=ip, pdst=WS_IP)
        p.time = t
        return p

    offer = (Ether(src=ROGUE_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="192.168.56.200", dst="255.255.255.255")
             / UDP(sport=67, dport=68)
             / BOOTP(op=2, yiaddr="192.168.56.120", chaddr=bytes.fromhex(WS_MAC.replace(":", "")))
             / DHCP(options=[("message-type", 2), ("server_id", "192.168.56.200"), "end"]))
    offer.time = 1003

    def d(t, mac, answer):
        p = (Ether(src=mac) / IP(src=GW_IP, dst=WS_IP) / UDP(sport=53, dport=50000)
             / DNS(id=7, qr=1, qd=DNSQR(qname="intranet.lab"),
                   an=DNSRR(rrname="intranet.lab", type="A", rdata=answer)))
        p.time = t
        return p

    return [
        a(1000, GW_MAC, GW_IP),
        a(1001, ROGUE_MAC, GW_IP),           # gateway hijack
        offer,                               # rogue DHCP
        d(1004.0, GW_MAC, "192.168.56.50"),
        d(1004.1, ROGUE_MAC, "192.168.56.66"),  # racing forged answer
    ]


def test_packet_parser():
    events = [packet_to_event(p) for p in _packets()]
    assert isinstance(events[0], ArpEvent) and events[0].sender_ip == GW_IP
    assert isinstance(events[2], DhcpEvent)
    assert events[2].msg_type == "offer" and events[2].server_id == "192.168.56.200"
    assert events[2].client_mac == WS_MAC
    assert isinstance(events[3], DnsResponseEvent)
    assert events[3].qname == "intranet.lab" and events[3].answers == ("192.168.56.50",)


def test_monitor_pcap_replay_cli(tmp_path):
    from scapy.all import wrpcap

    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), _packets())
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "network:\n  subnet: 192.168.56.0/24\n"
        f"detection:\n  gateway_ip: {GW_IP}\n  approved_dhcp_servers: ['192.168.56.100']\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["-c", str(cfg), "monitor", "--pcap", str(pcap)])
    assert res.exit_code == 0, res.output

    res = runner.invoke(cli, ["-c", str(cfg), "alerts", "--json"])
    found = {a["type"] for a in json.loads(res.output)}
    assert {"gateway_mac_change", "rogue_dhcp", "dns_spoof"} <= found


def test_scan_runs_detectors(tmp_path, monkeypatch):
    from rdd.scanner import DiscoveredHost

    cfg = tmp_path / "config.yaml"
    cfg.write_text("network:\n  subnet: 192.168.56.0/24\n", encoding="utf-8")
    # Two MACs answering for the same IP in one sweep = IP conflict.
    monkeypatch.setattr("rdd.cli.arp_sweep", lambda *a, **k: [
        DiscoveredHost(ip="192.168.56.10", mac=WS_MAC),
        DiscoveredHost(ip="192.168.56.10", mac=ROGUE_MAC),
    ])
    res = CliRunner().invoke(cli, ["-c", str(cfg), "scan", "--json", "--no-resolve"])
    assert res.exit_code == 0, res.output
    assert "ip_conflict" in {a["type"] for a in json.loads(res.output)["alerts"]}
