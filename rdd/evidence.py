"""Produce a consistent device snapshot and record the resulting archive digest."""
import csv
import hashlib
import io
import json
import tempfile
import textwrap
import zipfile
from contextlib import contextmanager

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas

from rdd.db import investigation as inv


def report(snapshot):
    buf = io.BytesIO()
    pdf = Canvas(buf, pagesize=A4)
    info = snapshot["device"]
    pdf.setTitle("RDD device investigation " + info["mac"])
    width, height = A4
    y = 0

    def line(value, heading=False):
        nonlocal y
        for chunk in textwrap.wrap(str(value), width=70 if heading else 88) or [""]:
            if y < 72:
                if y:
                    pdf.showPage()
                pdf.setFillColorRGB(.04, .13, .21)
                pdf.rect(0, height-76, width, 76, fill=1, stroke=0)
                pdf.setFont("Helvetica-Bold", 15)
                pdf.setFillColorRGB(.5, .94, .84)
                pdf.drawString(42, height-46, "RDD    /    DEVICE INVESTIGATION")
                pdf.setFont("Helvetica", 9)
                pdf.drawRightString(width-42, height-46, info["mac"])
                pdf.setFillColorRGB(.25, .35, .45)
                pdf.drawString(42, 36, "Sensitive   /   UTC   /   " + snapshot["as_of"])
                pdf.drawRightString(width-42, 36, f"Page {pdf.getPageNumber()}")
                y = height - 100
            if heading:
                y -= 8
            pdf.setFillColorRGB(.02, .38 if heading else .17, .34 if heading else .24)
            pdf.setFont("Helvetica-Bold" if heading else "Courier", 12 if heading else 9)
            pdf.drawString(42, y, chunk.encode("cp1252", "replace").decode("cp1252"))
            y -= 17 if heading else 13

    line("Device profile", True)
    line("Retained sources  /  " + (", ".join(f"{s['source']} ({s['n']})" for s in snapshot["sources"]) or "None"))
    for key in ("label","category","hostname","vendor","ip","first_seen","last_seen"):
        line(f"{key.replace('_',' ').title()}  /  {info[key] or 'Unknown'}")
    line("Trusted entry  /  " + (snapshot["trusted"] or {}).get("name", "None"))
    line("Investigation priority  /  " + snapshot["priority"]["level"].upper(), True)
    for reason in snapshot["priority"]["reasons"]:
        line(reason)
    line("Priority is a triage aid. A MAC address alone cannot establish identity.")
    line("Cases and analyst notes", True)
    for case in snapshot["cases"]:
        line(f"#{case['id']}  {case['status']}  {case['title']}")
        for entry in snapshot["custody"]:
            if entry["case_id"] == case["id"] and entry["action"] != "create":
                line(f"{entry['at']}  {entry['action']}  {entry['detail']}")
    if not snapshot["cases"]:
        line("No cases recorded")
    line("Latest activity  /  up to 20 records", True)
    for row in snapshot["timeline"][:20]:
        line(f"{row['at']}  {row['kind']}  {row['description']}  {row['ip'] or ''}")
    line("Scope and integrity", True)
    line("See evidence.json for full retained records and original Unicode text. "
         "Timeline includes direct MAC matches only. Review manifest.sha256 before use.")
    pdf.save()
    return buf.getvalue()


@contextmanager
def member(archive, name, manifest):
    sha = hashlib.sha256()
    with archive.open(name, "w", force_zip64=True) as stream:
        def write(data):
            sha.update(data)
            stream.write(data)
        yield write
    manifest.append(f"{sha.hexdigest()}  {name}\n")


def safe_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def build(db, mac, trusted):
    """Caller owns a read transaction. Spill large archives to a temporary file."""
    snapshot = inv.snapshot(db, mac, trusted)
    if not snapshot["valid"]:
        raise ValueError("Custody check failed. Preserve the database and investigate.")
    file = tempfile.SpooledTemporaryFile(max_size=2**20)
    manifest = []
    try:
        with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
            with member(archive, "report.pdf", manifest) as write:
                write(report(snapshot))
            with member(archive, "timeline.csv", manifest) as write:
                buf = io.StringIO()
                writer = csv.writer(buf)
                cursor = db.execute("SELECT * FROM (" + inv.TIMELINE +
                                    ") ORDER BY julianday(at),kind,ref", {"mac":mac})
                writer.writerow([col[0] for col in cursor.description])
                for row in cursor:
                    writer.writerow([safe_cell(v) for v in row])
                    write(buf.getvalue().encode())
                    buf.seek(0)
                    buf.truncate()
                write(buf.getvalue().encode())
            with member(archive, "evidence.json", manifest) as write:
                snapshot.pop("timeline")
                snapshot.pop("more")
                write(json.dumps(snapshot, ensure_ascii=False).encode()[:-1])
                for name, query in {
                    "events": "SELECT * FROM events WHERE mac=:mac ORDER BY id",
                    "alerts": "SELECT * FROM alerts WHERE src_mac=:mac ORDER BY id",
                    "actions": """SELECT * FROM actions WHERE subject=:mac OR subject IN
                        (SELECT cast(id AS TEXT) FROM alerts WHERE src_mac=:mac) ORDER BY id""",
                    "scans": """SELECT s.*,r.mac,r.ip,r.authorized,r.is_new FROM scans s
                        JOIN scan_results r ON s.id=r.scan_id WHERE r.mac=:mac ORDER BY s.id"""
                }.items():
                    write(f',"{name}":['.encode())
                    for i, row in enumerate(db.execute(query, {"mac":mac})):
                        if i:
                            write(b",")
                        write(json.dumps(dict(row), ensure_ascii=False).encode())
                    write(b"]")
                write(b"}")
            archive.writestr("manifest.sha256", "".join(manifest))
        file.seek(0)
        sha = hashlib.sha256()
        for chunk in iter(lambda: file.read(65536), b""):
            sha.update(chunk)
        file.seek(0)
        return file, sha.hexdigest(), snapshot["as_of"]
    except Exception:
        file.close()
        raise
