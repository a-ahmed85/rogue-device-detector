"""Event metadata and operator workflow. Never persist raw frames here."""
from contextlib import nullcontext

from rdd.events import ArpEvent, DhcpEvent


def record_event(conn, event, timestamp, fired, suppressed, replay, origin=None):
    if isinstance(event, ArpEvent):
        kind, mac, ip = "ARP", event.sender_mac, event.sender_ip
    elif isinstance(event, DhcpEvent):
        kind, mac, ip = "DHCP", event.server_mac, event.server_ip
    else:
        kind, mac, ip = "DNS", event.src_mac, event.src_ip
    source = "replay" if replay else origin or getattr(event, "source", "sniff")
    with nullcontext() if conn.in_transaction else conn:
        conn.execute("""INSERT INTO events(at,kind,mac,ip,source,fired,suppressed)
                        VALUES(?,?,?,?,?,?,?)""",
                     (timestamp, kind, mac, ip, source, fired, suppressed))


class StaleAlert(Exception):
    """Another operator changed the displayed status."""


def triage(conn, alert_id, status, expected=None):
    if status not in ("open", "acknowledged", "resolved"):
        raise ValueError("Invalid status")
    with conn:
        result = conn.execute("UPDATE alerts SET status=? WHERE id=? AND (? IS NULL OR status=?)",
                              (status, alert_id, expected, expected))
        if not result.rowcount:
            if expected is not None:
                raise StaleAlert
            raise ValueError("Unknown alert")
        conn.execute("INSERT INTO actions(action,subject) VALUES(?,?)",
                     (status, str(alert_id)))


def activity(conn):
    return [dict(row) for row in conn.execute("""
        SELECT substr(at,1,13) AS hour, count(*) AS total,
               sum(fired) AS fired, sum(suppressed) AS suppressed
        FROM events WHERE at >= strftime('%Y-%m-%dT%H','now','-23 hours')
          AND at < strftime('%Y-%m-%dT%H','now','+1 hour')
        GROUP BY hour ORDER BY hour""")]
