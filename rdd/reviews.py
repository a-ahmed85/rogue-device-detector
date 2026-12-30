"""Local review statistics and time-bounded IP evidence."""
import json
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from math import sqrt

from flask import abort


def summary(false, confirmed, uncertain):
    n = false + confirmed
    result = dict(false=false, decided=n, uncertain=uncertain, percent=None, interval=None)
    if n >= 20:
        p, z = false / n, 1.96
        center = p + z*z/(2*n)
        width = z * sqrt((p*(1-p) + z*z/(4*n))/n)
        result.update(percent=round(100*p, 1), interval=[
            round(100*x/(1+z*z/n), 1) for x in (center-width, center+width)])
    return result


def annotate(db, alerts):
    if not alerts:
        return
    stats = {(kind, severity): summary(f, c, u) for kind, severity, f, c, u in db.execute("""
        SELECT a.type, a.severity, sum(r.outcome='false_positive'),
               sum(r.outcome='confirmed'), sum(r.outcome='uncertain')
        FROM alert_reviews r CROSS JOIN alerts a ON a.id=r.alert_id
        GROUP BY a.type,a.severity""")}
    marks = ",".join("?" for _ in alerts)
    outcomes = dict(db.execute(f"SELECT alert_id,outcome FROM alert_reviews WHERE alert_id IN ({marks})",
                               [a["id"] for a in alerts]))
    for a in alerts:
        a["history"] = stats.get((a["type"], a["severity"]), summary(0, 0, 0))
        a["outcome"] = outcomes.get(a["id"])


def save(db, data):
    key, revision = int(data["id"]), int(data["revision"])
    outcome, reason = data["outcome"], data["reason"].strip()
    if outcome not in ("false_positive", "confirmed", "uncertain") or not 3 <= len(reason) <= 300:
        abort(400)
    with db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM alerts WHERE id=?", (key,)).fetchone():
            abort(404)
        row = db.execute("SELECT revision FROM alert_reviews WHERE alert_id=?", (key,)).fetchone()
        if revision != (row[0] if row else 0):
            abort(409)
        db.execute("""INSERT INTO alert_reviews VALUES(?,?,?,?)
            ON CONFLICT(alert_id) DO UPDATE SET outcome=excluded.outcome,
            reason=excluded.reason,revision=excluded.revision""", (key, outcome, reason, revision+1))
        db.execute("INSERT INTO actions(action,subject,label) VALUES(?,?,?)",
                   ("review_"+outcome, str(key), reason))


def context(db, key, cfg):
    alert = db.execute("SELECT * FROM alerts WHERE id=?", (key,)).fetchone()
    if not alert:
        abort(404)
    review = db.execute("SELECT * FROM alert_reviews WHERE alert_id=?", (key,)).fetchone()
    try:
        detail = json.loads(alert["details"] or "{}")
    except ValueError:
        detail = {}
    if not isinstance(detail, dict):
        detail = {}
    dns = alert["type"] in ("dns_spoof", "dns_unapproved_resolver")
    result = dict(review=dict(review) if review else None, dns=detail if dns else None,
                  approved=cfg.detection.approved_dns_servers, ip=None, observations=[])
    try:
        ip = str(IPv4Address(detail.get("client") if dns else alert["src_ip"]))
        t = datetime.fromisoformat(alert["created_at"])
        t = t.replace(tzinfo=t.tzinfo or timezone.utc).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return result
    result.update(ip=ip, gateway=ip == cfg.detection.gateway_ip)
    bounds = [(t + timedelta(minutes=m)).isoformat() for m in (-5, 5)]
    result["observations"] = [dict(r) for r in db.execute("""
        SELECT mac, kind, source, count(*) AS total, min(at) AS first, max(at) AS last
        FROM events WHERE ip=? AND at BETWEEN ? AND ?
        GROUP BY mac,kind,source ORDER BY last DESC LIMIT 25""", (ip, *bounds))]
    return result
