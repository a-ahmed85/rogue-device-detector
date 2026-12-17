"""Local operator console. Each HTTP request owns a database connection."""
import hmac
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict

from flask import Flask, abort, jsonify, render_template, request

from rdd.db import connect
from rdd.db.history import activity, triage
from rdd.inventory.service import Allowlist, change_trust


from rdd.monitor.status import status
from rdd.investigate_api import register


def create_app(cfg, token, simulation=None):
    if not token or len(token) < 20 or not token.isascii():
        raise ValueError("Set RDD_TOKEN to a random ASCII password of at least 20 characters")
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    connect(cfg.database).close()

    @app.before_request
    def authorize():
        auth = request.authorization
        if not (auth and auth.type == "basic" and auth.username == "operator"
                and hmac.compare_digest((auth.password or "").encode(), token.encode())):
            return "Authentication required", 401, {"WWW-Authenticate": 'Basic realm="RDD"'}
        if request.method == "POST" and request.headers.get("X-RDD") != "console":
            abort(403)

    @app.after_request
    def protect(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def state():
        page = max(0, min(request.args.get("page", 0, type=int), 1000000))
        mac = request.args.get("mac", "")
        with closing(sqlite3.connect(cfg.database)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")

            def rows(query, args=()):
                return [dict(row) for row in db.execute(query, args)]

            events = rows("SELECT * FROM events " + ("WHERE mac=? " if mac else "")
                          + "ORDER BY id DESC LIMIT 51 OFFSET ?",
                          ([mac] if mac else []) + [page * 50])
            alerts = rows("""SELECT * FROM alerts ORDER BY status='resolved', id DESC LIMIT 100""")
            for item in alerts:
                try:
                    item["message"] = json.loads(item["details"] or "{}").get("message")
                except (ValueError, AttributeError):
                    item["message"] = item["details"]
            return jsonify(collector=status(db), can_simulate=simulation is not None,
                           feed=rows("SELECT * FROM events ORDER BY id DESC LIMIT 6"),
                           arrivals=rows("SELECT mac,ip,first_seen FROM devices ORDER BY first_seen DESC,rowid DESC LIMIT 5"),
                           minute=db.execute("""SELECT count(*) FROM events WHERE
                               at >= strftime('%Y-%m-%dT%H:%M:%S','now','-60 seconds')
                               AND at <= strftime('%Y-%m-%dT%H:%M:%S','now') || '+00:00'""").fetchone()[0],
                           events=events[:50], more=len(events) > 50, alerts=alerts,
                           devices=rows("""SELECT d.*,p.label,p.category FROM devices d
                                         LEFT JOIN profiles p ON d.mac=p.mac ORDER BY last_seen DESC"""),
                           cases=rows("SELECT * FROM cases ORDER BY updated DESC"),
                           trusted=[asdict(d) for d in Allowlist(cfg.allowlist)],
                           actions=rows("SELECT * FROM actions ORDER BY id DESC LIMIT 25"),
                           activity=activity(db),
                           latest=db.execute("SELECT max(at) FROM events").fetchone()[0],
                           pending=db.execute("SELECT count(*) FROM alerts WHERE status='open'").fetchone()[0])

    @app.post("/api/<operation>")
    def mutate(operation):
        data = request.get_json()
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            abort(400)
        if operation in ("pause", "resume"):
            if simulation is None or not simulation.thread.is_alive():
                abort(409)
            if not simulation.control(operation == "resume"):
                abort(503)
            return "", 204
        try:
            with closing(sqlite3.connect(cfg.database)) as db:
                if operation == "triage":
                    triage(db, int(data["id"]), data["status"])
                elif operation in ("approve", "revoke"):
                    change_trust(db, cfg.allowlist, data["mac"], data.get("name"),
                                 data.get("ip"), revoke=operation == "revoke")
                else:
                    abort(404)
        except (KeyError, ValueError, OverflowError):
            abort(400)
        return "", 204

    register(app, cfg)
    return app
