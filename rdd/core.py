"""Scan orchestration: discover, enrich, classify, persist.

Discovery is passed in as a function, so tests (and the Week 2 passive
monitor) can supply hosts without sending packets.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

from rdd.db import record_scan
from rdd.inventory import Allowlist, is_locally_administered, lookup_vendor
from rdd.scanner import DiscoveredHost

Discover = Callable[[], list[DiscoveredHost]]
Resolver = Callable[[list[str]], dict[str, "str | None"]]


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class DeviceResult:
    ip: str
    mac: str
    vendor: str | None
    hostname: str | None
    authorized: bool
    name: str | None
    is_new: bool = False
    locally_administered: bool = False
    expected_ip: str | None = None

    @property
    def status(self) -> str:
        return "authorized" if self.authorized else "unknown"

    @property
    def ip_mismatch(self) -> bool:
        return bool(self.authorized and self.expected_ip and self.expected_ip != self.ip)

    @property
    def notes(self) -> list[str]:
        notes = []
        if self.is_new:
            notes.append("first seen")
        if self.ip_mismatch:
            notes.append(f"expected {self.expected_ip}")
        if self.locally_administered:
            notes.append("random/LAA MAC")
        return notes


@dataclass
class ScanReport:
    scan_id: int
    subnet: str
    interface: str | None
    started_at: str
    finished_at: str
    duration_sec: float
    devices: list[DeviceResult] = field(default_factory=list)

    @property
    def authorized_count(self) -> int:
        return sum(1 for d in self.devices if d.authorized)

    @property
    def unknown_count(self) -> int:
        return sum(1 for d in self.devices if not d.authorized)

    @property
    def new_count(self) -> int:
        return sum(1 for d in self.devices if d.is_new)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "subnet": self.subnet,
            "interface": self.interface,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": self.duration_sec,
            "summary": {
                "total": len(self.devices),
                "authorized": self.authorized_count,
                "unknown": self.unknown_count,
                "new": self.new_count,
            },
            "devices": [
                {**asdict(d), "status": d.status, "notes": d.notes} for d in self.devices
            ],
        }


def run_scan(
    conn: sqlite3.Connection,
    allowlist: Allowlist,
    *,
    subnet: str,
    discover: Discover,
    interface: str | None = None,
    resolver: Resolver | None = None,
) -> ScanReport:
    started_at = utcnow()
    t0 = time.monotonic()

    hosts = discover()

    hostnames = resolver([h.ip for h in hosts]) if resolver else {}

    results: list[DeviceResult] = []
    for h in hosts:
        allowed = allowlist.get(h.mac)
        results.append(DeviceResult(
            ip=h.ip,
            mac=h.mac,
            vendor=lookup_vendor(h.mac),
            hostname=h.hostname or hostnames.get(h.ip),
            authorized=allowed is not None,
            name=allowed.name if allowed else None,
            locally_administered=is_locally_administered(h.mac),
            expected_ip=allowed.ip if allowed else None,
        ))

    duration = round(time.monotonic() - t0, 2)
    finished_at = utcnow()

    scan_id, new_macs = record_scan(
        conn,
        started_at=started_at,
        finished_at=finished_at,
        subnet=subnet,
        interface=interface,
        duration_sec=duration,
        devices=[
            {"mac": r.mac, "ip": r.ip, "vendor": r.vendor, "hostname": r.hostname,
             "name": r.name, "authorized": r.authorized}
            for r in results
        ],
    )
    for r in results:
        r.is_new = r.mac in new_macs

    # Unknown devices first, then by IP.
    results.sort(key=lambda r: (r.authorized, tuple(int(o) for o in r.ip.split("."))))

    return ScanReport(
        scan_id=scan_id,
        subnet=subnet,
        interface=interface,
        started_at=started_at,
        finished_at=finished_at,
        duration_sec=duration,
        devices=results,
    )
