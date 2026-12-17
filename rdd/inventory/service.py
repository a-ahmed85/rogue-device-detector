"""Serialize operator changes using the shared SQLite writer lock."""
from ipaddress import IPv4Address

from rdd.scanner.arp import normalize_mac
from .allowlist import Allowlist


def change_trust(conn, path, mac, name=None, ip=None, *, revoke=False):
    mac = normalize_mac(mac)
    ip = str(IPv4Address(ip)) if ip else None
    name = (name or mac).strip()
    if not name or len(name) > 100:
        raise ValueError("Name must contain 1 to 100 characters")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        baseline = Allowlist(path)
        if revoke:
            changed = baseline.remove(mac)
        else:
            baseline.add(mac, name, ip)
            changed = True
        conn.execute("UPDATE devices SET authorized=?, name=? WHERE mac=?",
                     (int(not revoke), None if revoke else name, mac))
        if changed:
            conn.execute("INSERT INTO actions(action,subject,label,ip) VALUES(?,?,?,?)",
                         ("revoke" if revoke else "approve", mac, None if revoke else name, ip))
        return changed
