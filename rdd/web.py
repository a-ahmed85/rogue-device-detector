"""Local operator console. Each HTTP request owns a database connection."""
import hmac
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict

from flask import Flask, abort, jsonify, render_template, request

from rdd.db import connect
from rdd import reviews
from rdd.db.history import StaleAlert, activity, triage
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
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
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
        view = request.args.get("view", "all")
        queue = request.args.get("status", "")
        if view not in ("all", "Alerts", "Inventory", "History", "Cases", "Audit"):
            abort(400)
        if queue not in ("", "open", "acknowledged", "resolved"):
            abort(400)
        page = max(0, min(request.args.get("page", 0, type=int), 1000000))
        mac = request.args.get("mac", "")
        with closing(sqlite3.connect(cfg.database)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")

            def rows(query, args=()):
                return [dict(row) for row in db.execute(query, args)]

            extra = {}
            if view in ("all", "History"):
                events = rows("SELECT * FROM events " + ("WHERE mac=? " if mac else "")
                          + "ORDER BY id DESC LIMIT 51 OFFSET ?",
                          ([mac] if mac else []) + [page * 50])
                extra.update(events=events[:50], more=len(events) > 50)
            if view in ("all", "Alerts"):
                offset = page * 100 if view == "Alerts" else 0
                if queue:
                    alerts = rows("SELECT * FROM alerts WHERE status=? ORDER BY id DESC LIMIT 101 OFFSET ?",
                                  (queue, offset))
                else:
                    alerts = rows("SELECT * FROM alerts ORDER BY status='resolved', id DESC LIMIT 101 OFFSET ?",
                                  (offset,))
                if view == "Alerts":
                    extra["more"] = len(alerts) > 100
                extra["alerts"] = alerts[:100]
                reviews.annotate(db, extra["alerts"])
                for item in extra["alerts"]:
                    try:
                        item["message"] = json.loads(item["details"] or "{}").get("message")
                    except (ValueError, AttributeError):
                        item["message"] = item["details"]
            if view in ("all", "Cases"):
                extra["cases"] = rows("SELECT * FROM cases ORDER BY updated DESC")
            if view in ("all", "Audit"):
                extra["actions"] = rows("SELECT * FROM actions ORDER BY id DESC LIMIT 25")
            trusted = list(Allowlist(cfg.allowlist))
            if view in ("all", "Inventory"):
                extra["trusted"] = [asdict(d) for d in trusted]
                extra["devices"] = rows("""SELECT d.*,p.label,p.category FROM devices d
                    LEFT JOIN profiles p ON d.mac=p.mac ORDER BY last_seen DESC""")
            else:
                known = list({d.mac for d in trusted})
                observed = db.execute("SELECT count(*) FROM devices").fetchone()[0]
                matched = 0
                for start in range(0, len(known), 500):
                    batch = known[start:start+500]
                    marks = ",".join("?" for _ in batch)
                    matched += db.execute(f"SELECT count(*) FROM devices WHERE mac IN ({marks})",
                                          batch).fetchone()[0]
                extra["counts"] = dict(observed=observed, trusted=len(trusted), unknown=observed-matched)
            return jsonify(collector=status(db), can_simulate=simulation is not None,
                           feed=rows("SELECT * FROM events ORDER BY id DESC LIMIT 6"),
                           arrivals=rows("SELECT mac,ip,first_seen FROM devices ORDER BY first_seen DESC,rowid DESC LIMIT 5"),
                           minute=db.execute("""SELECT count(*) FROM events WHERE
                               at >= strftime('%Y-%m-%dT%H:%M:%S','now','-60 seconds')
                               AND at <= strftime('%Y-%m-%dT%H:%M:%S','now') || '+00:00'""").fetchone()[0],
                           **extra,
                           activity=activity(db),
                           latest=db.execute("SELECT max(at) FROM events").fetchone()[0],
                           pending=db.execute("SELECT count(*) FROM alerts WHERE status='open'").fetchone()[0])

    @app.get("/api/context/<int:key>")
    def context(key):
        if key > 2**63-1:
            abort(404)
        with closing(sqlite3.connect(cfg.database)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            return jsonify(reviews.context(db, key, cfg))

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
                if operation == "review":
                    reviews.save(db, data)
                elif operation == "triage":
                    triage(db, int(data["id"]), data["status"], data.get("expected"))
                elif operation in ("approve", "revoke"):
                    change_trust(db, cfg.allowlist, data["mac"], data.get("name"),
                                 data.get("ip"), revoke=operation == "revoke")
                else:
                    abort(404)
        except StaleAlert:
            abort(409)
        except (KeyError, ValueError, OverflowError):
            abort(400)
        return "", 204

    register(app, cfg)
    return app
