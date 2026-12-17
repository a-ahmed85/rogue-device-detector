from contextlib import closing
from rdd.monitor.sniffer import run_monitor

import pytest
from rdd.config import load_config
from rdd.db import connect
from rdd.demo import seed
from rdd.detectors import DetectionEngine
from rdd.inventory import Allowlist
from rdd.monitor.simulation import Simulation, scenario
from rdd.monitor.status import session, status
from rdd.scanner import ScannerError
from rdd.web import create_app


def test_separation_lease_and_stale(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    with closing(connect(cfg.database)) as db:
        engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
        with pytest.raises(ScannerError):
            Simulation(cfg).start()
        with session(db, cfg.database, "Live", engine) as update:
            update("running")
            with pytest.raises(ScannerError):
                with session(db, cfg.database, "Live", engine):
                    pytest.fail("duplicate owner")
            db.execute("UPDATE collector SET beat=0")
            assert status(db)["state"] == "stale"
        assert status(db)["state"] == "stopped"


def test_scenarios(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    with closing(connect(cfg.database)) as db:
        engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection, source="simulation")
        types = {alert.type for i in range(10) for event in scenario(i, 200+i)
                 for alert in engine.process(event)}
        assert {"unknown_device", "dns_spoof", "ip_conflict"} <= types
        assert not db.execute("SELECT * FROM events WHERE source!='simulation'").fetchall()


def test_stream_api(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    with closing(connect(cfg.database)) as db:
        seed(db, cfg)
    auth = ("operator", "a"*24)
    sim = Simulation(cfg)
    sim.start()
    try:
        client = create_app(cfg, auth[1], sim).test_client()
        state = client.get("/api/state", auth=auth).json
        assert state["collector"]["state"] == "running"
        assert state["feed"][0]["source"] == "simulation"
        assert state["arrivals"][0]["mac"].startswith("02:56")
        assert client.post("/api/pause", auth=auth, json={}).status_code == 403
        assert client.post("/api/pause", auth=auth, json={}, headers={"X-RDD":"console"}).status_code == 204
        assert not sim.enabled.is_set()
        assert client.get("/api/state", auth=auth).json["collector"]["state"] == "paused"
        assert client.post("/api/resume", auth=auth, json={}, headers={"X-RDD":"console"}).status_code == 204
        assert client.get("/api/state", auth=auth).json["collector"]["state"] == "running"
    finally:
        sim.close()


def test_passive_pipeline_without_network(tmp_path, monkeypatch):
    import scapy.all as scapy
    cfg = load_config(tmp_path / "config.yaml")

    def capture(**opts):
        assert opts["promisc"] is False
        assert opts["store"] is False and opts["iface"] == "test"
        opts["started_callback"]()
        opts["prn"](scapy.Ether(src="02:01:02:03:04:05") /
                    scapy.ARP(hwsrc="02:01:02:03:04:05", psrc="192.168.56.14", op=2))

    monkeypatch.setattr(scapy, "sniff", capture)
    with closing(connect(cfg.database)) as db:
        engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
        with session(db, cfg.database, "Live", engine) as update:
            run_monitor(engine, iface="test", on_started=lambda: update("running"))
            assert status(db)["state"] == "running"
            assert db.execute("SELECT source FROM events").fetchone()[0] == "sniff"
            assert db.execute("SELECT ip FROM devices").fetchone()[0] == "192.168.56.14"
            assert db.execute("SELECT type FROM alerts").fetchone()[0] == "unknown_device"


def test_storage_error_rolls_back_entire_observation(tmp_path):
    import sqlite3
    cfg = load_config(tmp_path / "config.yaml")
    with closing(connect(cfg.database)) as db:
        db.execute("""CREATE TRIGGER fail BEFORE INSERT ON events BEGIN
                      SELECT RAISE(ABORT, 'synthetic storage failure'); END""")
        sent = []
        engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection,
                                 on_alert=lambda a, t: sent.append(a))
        with pytest.raises(sqlite3.IntegrityError):
            engine.process(next(scenario(0, 100)))
        assert not sent
        for table in ("events", "alerts", "devices"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
