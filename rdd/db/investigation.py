"""Device-specific investigation records. Keys are observations, not proof of identity."""
import hashlib
import json
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS profiles(
  mac TEXT PRIMARY KEY, label TEXT NOT NULL, category TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT NOT NULL, title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS cases_device ON cases(mac,status);
CREATE TABLE IF NOT EXISTS custody(
  id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT NOT NULL, at TEXT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, case_id INTEGER REFERENCES cases(id),
  detail TEXT NOT NULL, artifact TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS custody_device ON custody(mac,id);
CREATE INDEX IF NOT EXISTS alerts_device ON alerts(src_mac,id);
CREATE INDEX IF NOT EXISTS actions_subject ON actions(subject);
CREATE INDEX IF NOT EXISTS events_device_time ON events(mac,at);
"""


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def field(data, name, limit, required=True):
    value = data.get(name, "").strip()
    if (required and not value) or len(value) > limit or any(ord(c) < 32 and c != "\n" for c in value):
        raise ValueError(f"Invalid {name} (maximum {limit} characters)")
    return value


def digest(entry):
    fields = {k: v for k, v in entry.items() if k not in ("id", "digest")}
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify(entries):
    previous = ""
    for entry in entries:
        if entry["previous"] != previous or digest(entry) != entry["digest"]:
            return False
        previous = entry["digest"]
    return True


def append(db, mac, action, detail, case_id=None, artifact=""):
    last = db.execute("SELECT digest FROM custody WHERE mac=? ORDER BY id DESC LIMIT 1", (mac,)).fetchone()
    entry = dict(mac=mac, at=utc(), actor="operator", action=action, case_id=case_id,
                 detail=detail, artifact=artifact, previous=last[0] if last else "")
    entry["digest"] = digest(entry)
    db.execute("""INSERT INTO custody(mac,at,actor,action,case_id,detail,artifact,previous,digest)
                  VALUES(:mac,:at,:actor,:action,:case_id,:detail,:artifact,:previous,:digest)""", entry)


def revise(db, mac, data):
    if not verify(rows(db, "SELECT * FROM custody WHERE mac=? ORDER BY id", (mac,))):
        raise ValueError("Custody check failed. Preserve the database and investigate.")
    action = data["action"]
    if action == "label":
        label = field(data, "label", 100)
        category = field(data, "category", 60, False)
        db.execute("INSERT OR REPLACE INTO profiles VALUES(?,?,?)", (mac, label, category))
        append(db, mac, action, json.dumps(dict(label=label, category=category), ensure_ascii=False))
        return
    now = utc()
    if action == "create":
        title = field(data, "title", 140)
        case_id = db.execute("INSERT INTO cases(mac,title,created,updated) VALUES(?,?,?,?)",
                             (mac, title, now, now)).lastrowid
        append(db, mac, action, title, case_id)
        return
    if action == "transfer":
        artifact = data["artifact"]
        if not db.execute("SELECT 1 FROM custody WHERE mac=? AND artifact=? AND action='export'",
                          (mac, artifact)).fetchone():
            raise ValueError("Unknown export")
        recipient = field(data, "recipient", 100)
        append(db, mac, action, f"To {recipient} / {field(data, 'reason', 500)}", artifact=artifact)
        return
    case_id = int(data["case_id"])
    case = db.execute("SELECT status FROM cases WHERE id=? AND mac=?", (case_id, mac)).fetchone()
    if not case or action not in ("close", "reopen", "note"):
        raise ValueError("Invalid case or action")
    if (case[0] == "closed") != (action == "reopen"):
        raise ValueError("Case status changed. Refresh the investigation.")
    detail = field(data, "detail", 1500)
    db.execute("UPDATE cases SET status=?,updated=? WHERE id=?",
               ("closed" if action == "close" else "open", now, case_id))
    append(db, mac, action, detail, case_id)


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def device(db, mac):
    row = db.execute("""SELECT d.*,p.label,p.category FROM devices d
                        LEFT JOIN profiles p ON d.mac=p.mac WHERE d.mac=?""", (mac,)).fetchone()
    if not row:
        raise ValueError("Device has no recorded sightings")
    return dict(row)


def priority(db, mac, trusted):
    groups = rows(db, """SELECT severity,count(*) AS n FROM alerts
                    WHERE src_mac=? AND status!='resolved' GROUP BY severity""", (mac,))
    counts = {g["severity"]: g["n"] for g in groups}
    reasons = [f"{counts[s]} unresolved {s}" for s in ("critical","high","medium","low","info") if s in counts]
    if not trusted:
        reasons.append("Outside the trusted inventory")
    level = ("critical" if "critical" in counts else "high" if "high" in counts else
             "medium" if "medium" in counts or not trusted else "low")
    return dict(level=level, reasons=reasons or ["Trusted with no unresolved alerts"])


TIMELINE = """
SELECT at, 'observation' AS kind, id AS ref, kind || ' / ' || source AS description, ip,
       'raised ' || fired || ', suppressed ' || suppressed AS detail FROM events WHERE mac=:mac
UNION ALL SELECT created_at,'alert',id,type,src_ip,severity || ' / ' || status || ' / ' || coalesce(details,'')
    FROM alerts WHERE src_mac=:mac
UNION ALL SELECT a.created_at,'decision',a.id,a.action,a.ip,coalesce(a.label,'Alert #' || a.subject)
    FROM actions a WHERE a.subject=:mac OR a.subject IN
        (SELECT cast(id AS TEXT) FROM alerts WHERE src_mac=:mac)
UNION ALL SELECT at,'custody',id,action || coalesce(' / case #' || case_id,''),NULL,detail FROM custody WHERE mac=:mac
UNION ALL SELECT s.finished_at,'scan',s.id,s.subnet,r.ip,
    CASE WHEN r.authorized THEN 'trusted' ELSE 'unknown' END
    FROM scan_results r JOIN scans s ON s.id=r.scan_id WHERE r.mac=:mac
"""


def snapshot(db, mac, trusted, page=0):
    info = device(db, mac)
    args = (mac,)
    entries = rows(db, "SELECT * FROM custody WHERE mac=? ORDER BY id", args)
    timeline = rows(db, "SELECT * FROM (" + TIMELINE + ") ORDER BY julianday(at) DESC,kind,ref DESC LIMIT 51 OFFSET :offset",
                    {"mac": mac, "offset": page * 50})
    activity = rows(db, """SELECT substr(at,1,13) AS hour, count(*) AS total
        FROM events WHERE mac=? AND at >= strftime('%Y-%m-%dT%H','now','-23 hours')
        AND at < strftime('%Y-%m-%dT%H','now','+1 hour') GROUP BY hour ORDER BY hour""", args)
    sources = rows(db, "SELECT source,count(*) AS n FROM events WHERE mac=? GROUP BY source", args)
    return dict(as_of=utc(), sources=sources, device=info, trusted=trusted, priority=priority(db, mac, bool(trusted)),
                timeline=timeline[:50], more=len(timeline)>50, activity=activity,
                cases=rows(db, "SELECT * FROM cases WHERE mac=? ORDER BY updated DESC", args),
                custody=entries, valid=verify(entries))


def prune(db, days, apply=False):
    db.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
    eligible = """ FROM events WHERE at < strftime('%Y-%m-%dT%H:%M:%S','now',?)
                  AND NOT EXISTS (SELECT 1 FROM cases WHERE cases.mac=events.mac AND cases.status='open')"""
    args = (f"-{days} days",)
    if not apply:
        return db.execute("SELECT count(*)" + eligible, args).fetchone()[0]
    count = db.execute("DELETE" + eligible, args).rowcount
    db.execute("INSERT INTO actions(action,subject,label) VALUES('retention','events',?)",
               (f"{count} removed, {days} day policy",))
    return count
