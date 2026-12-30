from rdd.config import load_config
from rdd.db import connect
from rdd.events import DnsResponseEvent
from rdd.detectors import DetectionEngine
from rdd.inventory.service import Allowlist
from rdd.reviews import summary
from rdd.web import create_app


def test_estimate():
    assert summary(19, 0, 20)["percent"] is None
    result = summary(5, 15, 9)
    assert result["percent"] == 25
    assert result["interval"] == [11.2, 46.9]


def test_review_context(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    auth = ("operator", "x" * 24)
    client = create_app(cfg, auth[1]).test_client()
    db = connect(cfg.database)
    engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
    ip = "192.168.56.12"
    for i in (1, 2):
        engine.process(DnsResponseEvent(1000+i/2, f"192.168.56.{i}", None, ip,
                       50000, 7, "example.test", (f"192.0.2.{i}",), 1))
    with db:
        for t in ("00:16:40", "00:30:00"):
            db.execute("INSERT INTO events(at,kind,ip,source,fired,suppressed) VALUES(?, 'ARP',?,'demo',0,0)",
                       (f"1970-01-01T{t}+00:00", ip))
    db.close()
    assert client.get("/api/context/1").status_code == 401
    data = client.get("/api/context/1", auth=auth).json
    assert data["ip"] == ip and data["dns"]["gap_ms"] == 500
    assert len(data["observations"]) == 1 and data["observations"][0]["total"] == 1

    def save(revision, outcome):
        return client.post("/api/review", auth=auth, headers={"X-RDD": "console"},
                           json=dict(id="1", revision=str(revision), outcome=outcome, reason="Checked logs"))

    assert save(0, "resolved").status_code == 400
    assert save(0, "false_positive").status_code == 204
    assert save(0, "confirmed").status_code == 409
    assert save(1, "uncertain").status_code == 204
    state = client.get("/api/state", auth=auth).json
    assert state["alerts"][0]["history"] == summary(0, 0, 1)
    assert state["pending"] == 1 and len(state["actions"]) == 2
