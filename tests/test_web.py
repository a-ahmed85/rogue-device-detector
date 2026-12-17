from rdd.web import create_app
from test_operations import MAC, observation, connect, load_config, DetectionEngine, Allowlist


def test_operator_workflow(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    auth = ("operator", "x" * 24)
    client = create_app(cfg, auth[1]).test_client()
    assert client.get("/api/state").status_code == 401
    assert client.post("/api/approve", auth=auth, json={}).status_code == 403
    for url in ("/", "/static/app.js", "/static/app.css"):
        assert client.get(url, auth=auth).status_code == 200
    db = connect(cfg.database)
    engine = DetectionEngine(db, Allowlist(cfg.allowlist), cfg.detection)
    engine.process(observation(100))

    def post(action, **body):
        return client.post("/api/" + action, auth=auth, headers={"X-RDD": "console"}, json=body)

    assert post("approve", mac="bad").status_code == 400
    assert post("approve", mac=MAC, name="Lab").status_code == 204
    assert post("triage", id="1", status="acknowledged").status_code == 204
    state = client.get("/api/state", auth=auth).json
    assert state["events"][0]["mac"] == state["trusted"][0]["mac"] == MAC
    assert state["pending"] == 0
    assert post("revoke", mac=MAC).status_code == 204
    assert not client.get("/api/state", auth=auth).json["trusted"]
