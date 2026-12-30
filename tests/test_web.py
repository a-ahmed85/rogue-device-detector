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


def test_queue_and_conflict(tmp_path):
    cfg = load_config(tmp_path / "config.yaml")
    auth = ("operator", "x" * 24)
    client = create_app(cfg, auth[1]).test_client()
    db = connect(cfg.database)
    with db:
        db.executemany("INSERT INTO alerts(created_at,severity,type,status) "
                       "VALUES(CURRENT_TIMESTAMP,'high','test',?)",
                       [("open",)] * 101 + [("resolved",)])
    db.close()

    def state(view, **params):
        return client.get("/api/state", auth=auth, query_string=dict(view=view, **params))

    first = state("Alerts").json
    assert first["more"] and first["alerts"][0]["id"] == 101
    assert len(first["alerts"]) == 100
    assert not {"devices", "trusted", "actions", "cases", "events"}.intersection(first)
    last = state("Alerts", status="open", page=1).json
    assert not last["more"] and [a["id"] for a in last["alerts"]] == [1]
    assert state("Alerts", status="invalid").status_code == 400
    assert state("invalid").status_code == 400
    for status, code in [("acknowledged", 204), ("resolved", 409)]:
        response = client.post("/api/triage", auth=auth, headers={"X-RDD": "console"},
                               json=dict(id="1", expected="open", status=status))
        assert response.status_code == code
    assert len(state("Audit").json["actions"]) == 1
    assert state("Alerts", status="acknowledged").json["alerts"][0]["id"] == 1


def test_dashboard_payload(tmp_path):
    from statistics import median
    from time import perf_counter
    from rdd.demo import seed

    cfg = load_config(tmp_path / "config.yaml")
    auth = ("operator", "x" * 24)
    client = create_app(cfg, auth[1]).test_client()
    db = connect(cfg.database)
    seed(db, cfg)
    with db:
        db.executemany("INSERT INTO devices(mac,ip,first_seen,last_seen) "
                       "VALUES(?, '192.168.56.10', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                       [(f"02:01:00:00:{i//256:02x}:{i%256:02x}",) for i in range(1000)])
    db.close()
    sizes = {}
    for view in ("all", "Alerts"):
        samples = []
        for _ in range(11):
            start = perf_counter()
            result = client.get("/api/state", query_string={"view": view}, auth=auth)
            sizes[view] = len(result.data)
            samples.append((perf_counter() - start) * 1000)
            assert result.status_code == 200
        print(view, sizes[view], "bytes", round(median(samples[1:]), 2), "ms median")
    assert result.json["counts"] == dict(observed=1004, trusted=1, unknown=1003)
    assert sizes["Alerts"] < sizes["all"] / 2
