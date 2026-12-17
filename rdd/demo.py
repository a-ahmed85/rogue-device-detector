"""Explicitly seed an empty installation with offline sample observations."""
from time import time

from rdd.detectors import DetectionEngine
from rdd.events import ArpEvent
from rdd.inventory.service import Allowlist, change_trust


def seed(conn, cfg):
    baseline = Allowlist(cfg.allowlist)
    if len(baseline) or any(conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                            for table in ("events", "devices", "scans", "alerts", "actions")):
        raise ValueError("Demo requires an empty database and trust list")
    if cfg.subnet != "192.168.56.0/24":
        raise ValueError("Use the default demo subnet 192.168.56.0/24")
    change_trust(conn, cfg.allowlist, "02:00:00:00:00:01", "Lab printer", "192.168.56.11")
    engine = DetectionEngine(conn, Allowlist(cfg.allowlist), cfg.detection)
    now = int(time())
    for hour in range(23, -1, -1):
        for device in range(1, 2 + hour % 4):
            mac = f"02:00:00:00:00:{device:02x}"
            engine.process(ArpEvent(now - hour * 3600, 2, mac, mac,
                                    f"192.168.56.{10 + device}", source="demo"))
