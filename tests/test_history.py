from time import time

from rdd.db.history import activity, triage
from rdd.events import DnsResponseEvent
from test_operations import connect, DetectionEngine, Allowlist, load_config, observation, MAC, IP


def test_history_and_triage(tmp_path):
    path = tmp_path / "history.db"
    db = connect(path)
    engine = DetectionEngine(db, Allowlist(tmp_path / "a"), load_config(tmp_path / 'config.yaml').detection)
    now = int(time())
    engine.process(observation(now - 1))
    engine.process(observation(now))
    triage(db, 1, "resolved")
    db.close()
    db = connect(path)
    assert db.execute("SELECT status FROM alerts").fetchone()[0] == "resolved"
    assert sum(row["suppressed"] for row in activity(db)) == 1
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 2


def test_dns_delayed_and_duplicate_answers(tmp_path):
    engine = DetectionEngine(connect(":memory:"), Allowlist(tmp_path / "a"), load_config(tmp_path / 'config.yaml').detection)
    for ts, answers in [(100, ("a",)), (101, ("a", "a")), (50, ("b",))]:
        assert not engine.process(DnsResponseEvent(ts, IP, MAC, IP, 1234, 9, "lab.test", answers))


def test_separate_dns_question_types(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    engine = DetectionEngine(connect(":memory:"), Allowlist(cfg.allowlist), cfg.detection)
    for kind, answer in [(1, "192.0.2.1"), (28, "2001:db8::1")]:
        event = DnsResponseEvent(100, IP, MAC, IP, 1234, 9, "lab.test", (answer,), kind)
        assert not engine.process(event)


def test_prune_preserves_alerts(tmp_path):
    from click.testing import CliRunner
    from rdd.cli import cli

    path = tmp_path / "config.yaml"
    cfg = load_config(path)
    db = connect(cfg.database)
    engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
    engine.process(observation(100))
    engine.process(observation(time()))
    result = CliRunner().invoke(cli, ["-c", str(path), "prune-events", "--days", "2", "--yes"])
    assert result.exit_code == 0, result.output
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1
    assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 2
    db.close()
