from contextlib import closing
import hashlib
import io
import json
import zipfile

import pytest
from pypdf import PdfReader
from rdd.web import create_app
from rdd.db import connect
from rdd.db.investigation import prune, verify
from rdd.demo import seed
from rdd.config import load_config

AUTH = ("operator", "x"*32)
MAC = "02:00:00:00:00:02"
URL = "/api/device/" + MAC


@pytest.fixture
def env(tmp_path):
    cfg = load_config(tmp_path/"config.yaml")
    with closing(connect(cfg.database)) as db:
        seed(db,cfg)
    client = create_app(cfg,AUTH[1]).test_client()
    def post(action,url=URL,**kwargs):
        return client.post(url,auth=AUTH,json=dict(action=action,**kwargs),headers={"X-RDD":"console"})
    return client, post, cfg


def test_case(env):
    client, post, cfg = env
    assert client.get(URL).status_code == 401
    assert client.post(URL,auth=AUTH,json={}).status_code == 403
    assert post("label",label="TV",category="Media").status_code == 204
    assert post("create",title="Owner review").status_code == 204
    assert post("note",URL[:-1]+"3",case_id="1",detail="cross-device").status_code == 400
    assert post("note",case_id="1",detail="Check invoice").status_code == 204
    state = client.get(URL,auth=AUTH).json
    assert state["trusted"] is None and state["device"]["label"] == "TV"
    assert state["priority"]["level"] == "high" and state["activity"]
    assert state["valid"] and state["cases"][0]["status"] == "open"
    with closing(connect(cfg.database)) as db:
        with db:
            db.execute("UPDATE events SET at='2000-01-01T00:00:00+00:00'")
        with db:
            assert prune(db, 1, True)>0
        assert db.execute("SELECT DISTINCT mac FROM events").fetchone()[0]==MAC
    assert post("close",case_id="1",detail="Reviewed").status_code == 204
    with closing(connect(cfg.database)) as db:
        assert prune(db,1)>0
    assert post("reopen",case_id="1",detail="Follow up").status_code == 204


def test_bundle(env):
    client,post,cfg = env
    post("create",title="Review")
    post("note",case_id="1",detail="=1+1")
    response = post("export")
    assert response.status_code==200
    digest = hashlib.sha256(response.data).hexdigest()
    assert digest==response.headers["X-Archive-SHA256"]
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        for line in archive.read("manifest.sha256").decode().splitlines():
            sha, name = line.split()
            assert hashlib.sha256(archive.read(name)).hexdigest()==sha
        raw = json.loads(archive.read("evidence.json"))
        assert raw["events"] and all(e["mac"]==MAC for e in raw["events"])
        assert verify(raw["custody"])
        assert "'=1+1" in archive.read("timeline.csv").decode()
        assert MAC in PdfReader(io.BytesIO(archive.read("report.pdf"))).pages[0].extract_text()
    assert post("transfer",artifact=digest,recipient="Reviewer",reason="Review").status_code==204
    assert client.get(URL,auth=AUTH).json["valid"]
    with closing(connect(cfg.database)) as db, db:
        db.execute("UPDATE custody SET detail='changed' WHERE id=1")
    assert not client.get(URL,auth=AUTH).json["valid"]
    assert post("export").status_code==400
    assert post("label",label="Rejected").status_code==400


def test_policy_preview_and_apply(env):
    from click.testing import CliRunner
    from rdd.cli import cli
    _, _, cfg=env
    path=cfg.allowlist.parent/"config.yaml"
    runner=CliRunner()
    args=["-c",str(path),"retention"]
    assert "disabled" in runner.invoke(cli,args).output
    path.write_text("retention_days: 30")
    with closing(connect(cfg.database)) as db:
        with db:
            db.execute("UPDATE events SET at='2000-01-01T00:00:00+00:00'")
        assert "60 events eligible" in runner.invoke(cli,args).output
        assert db.execute("SELECT count(*) FROM events").fetchone()[0]==60
        assert "60 events removed" in runner.invoke(cli,args+["--apply"]).output
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0]>0


def test_paused_restart(env):
    from rdd.monitor.simulation import Simulation
    _, _, cfg = env
    sim = Simulation(cfg)
    sim.start(paused=True)
    try:
        with closing(connect(cfg.database)) as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 60
            assert db.execute("SELECT state FROM collector").fetchone()[0] == "paused"
    finally:
        sim.close()
