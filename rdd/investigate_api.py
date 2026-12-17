from contextlib import closing
from dataclasses import asdict
import sqlite3

from flask import abort, jsonify, request, send_file

from rdd.db import investigation as inv
from rdd.inventory import Allowlist
from rdd.scanner import normalize_mac


def register(app, cfg):
    @app.route("/api/device/<address>", methods=["GET", "POST"])
    def investigation(address):
        try:
            mac = normalize_mac(address)
            with closing(sqlite3.connect(cfg.database)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                data = request.get_json() if request.method == "POST" else {}
                if not isinstance(data, dict) or not all(isinstance(v,str) for v in data.values()):
                    abort(400)
                exporting = data.get("action") == "export"
                if request.method == "POST" and not exporting:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        inv.device(db, mac)
                        inv.revise(db, mac, data)
                    return "", 204
                db.execute("BEGIN")
                inv.device(db, mac)
                trusted = Allowlist(cfg.allowlist).get(mac)
                trust = asdict(trusted) if trusted else None
                if not exporting:
                    page = min(1000000,max(0,request.args.get("page",0,type=int)))
                    return jsonify(inv.snapshot(db, mac, trust, page))
                from rdd.evidence import build
                file, digest, created = build(db, mac, trust)
                try:
                    db.commit()
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        inv.append(db, mac, "export", "Archive generated for snapshot " + created,
                                   artifact=digest)
                    name = f"RDD-{mac.replace(':','')}-{digest[:12]}.zip"
                    response = send_file(file, mimetype="application/zip", as_attachment=True,
                                         download_name=name, conditional=False)
                    response.headers["X-Archive-SHA256"] = digest
                    return response
                except Exception:
                    file.close()
                    raise
        except (ValueError, KeyError, OverflowError) as exc:
            return jsonify(error=str(exc)), 400
