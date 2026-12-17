from rdd.config import load_config
from rdd.db import connect
from rdd.inventory.service import change_trust, Allowlist
from rdd.detectors import DetectionEngine
from rdd.events import ArpEvent

MAC = "02:00:00:00:00:01"
IP = "192.168.56.22"


def observation(ts):
    return ArpEvent(ts, 2, MAC, MAC, IP)


def test_live_trust(tmp_path):
    db = connect(":memory:")
    cfg = load_config(tmp_path / "config.yaml")
    engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
    change_trust(db, cfg.allowlist, MAC.upper(), "Printer", IP)
    assert not engine.process(observation(100))
    change_trust(db, cfg.allowlist, MAC, revoke=True)
    assert engine.process(observation(101))[0].type == "unknown_device"
    assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 2
