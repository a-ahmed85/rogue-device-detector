"""The detection engine: event -> sighting -> rules -> dedupe -> SQLite alerts."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from typing import Callable

from rdd.config import DetectionSettings
from rdd.db import insert_alert, upsert_sighting
from rdd.db.history import record_event
from rdd.events import ArpEvent
from rdd.inventory import Allowlist, lookup_vendor

from .base import Alert, Context, Detector
from .rules import ArpSpoofDetector, default_detectors

SIGHTING_WRITE_INTERVAL = 30.0  # seconds between DB writes for the same (mac, ip)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


class DetectionEngine:
    def __init__(
        self,
        conn: sqlite3.Connection,
        allowlist: Allowlist,
        settings: DetectionSettings,
        *,
        detectors: list[Detector] | None = None,
        update_inventory: bool = True,
        persistent_dedupe: bool = True,
        source: str | None = None,
        on_alert: Callable[[Alert, float], None] | None = None,
    ):
        """
        update_inventory:  write passive sightings to the devices table
        persistent_dedupe: also check the DB for recent identical alerts, so separate
                           `rdd scan` runs don't re-raise the same alert. Off for pcap
                           replays, whose timestamps are in the past.
        """
        self.owner = None
        self.failed = False
        self.source = source
        self.conn = conn
        self.allowlist = allowlist
        self.settings = settings
        self.net = ipaddress.ip_network(settings.subnet, strict=False)
        self.detectors = detectors if detectors is not None else default_detectors(settings, allowlist)
        self.update_inventory = update_inventory
        self.persistent_dedupe = persistent_dedupe
        self.on_alert = on_alert
        self._last_fired: dict[tuple[str, str], float] = {}
        self._last_write: dict[str, tuple[str, float]] = {}
        self._revision = self._action_id()
        self.stats: Counter = Counter()

    def _action_id(self):
        return self.conn.execute("SELECT max(id) FROM actions WHERE action IN ('approve','revoke')").fetchone()[0]

    def _refresh(self):
        revision = self._action_id()
        if revision != self._revision:
            self.allowlist.load()
            for detector in self.detectors:
                if isinstance(detector, ArpSpoofDetector):
                    detector.refresh_gateway(self.allowlist)
            self._last_write.clear()
            self._revision = revision

    # -- sightings ----------------------------------------------------------
    def _sighting(self, event, is_new: bool | None) -> Context:
        ctx = Context(settings=self.settings, allowlist=self.allowlist, now=event.ts)
        if not isinstance(event, ArpEvent):
            return ctx
        ip, mac = event.sender_ip, event.sender_mac
        try:
            if ip == "0.0.0.0" or ipaddress.ip_address(ip) not in self.net:
                return ctx
        except ValueError:
            return ctx

        allowed = self.allowlist.get(mac)
        ctx.mac, ctx.ip = mac, ip
        ctx.authorized = allowed is not None
        ctx.vendor = lookup_vendor(mac)

        if is_new is not None:          # caller (rdd scan) already recorded it
            ctx.is_new = is_new
        elif self.update_inventory:
            last = self._last_write.get(mac)
            if last is None or last[0] != ip or event.ts - last[1] >= SIGHTING_WRITE_INTERVAL:
                ctx.is_new = upsert_sighting(
                    self.conn, mac=mac, ip=ip, vendor=ctx.vendor,
                    name=allowed.name if allowed else None,
                    authorized=ctx.authorized, seen_at=iso(event.ts),
                )
                self._last_write[mac] = (ip, event.ts)
                if ctx.is_new:
                    self.stats["new_devices"] += 1
        return ctx

    # -- dedupe -------------------------------------------------------------
    def _should_fire(self, alert: Alert, ts: float) -> bool:
        cooldown = alert.cooldown if alert.cooldown is not None else self.settings.alert_cooldown
        key = (alert.type, alert.dedupe_key)
        last = self._last_fired.get(key)
        if last is not None and ts - last < cooldown:
            return False
        if last is None and self.persistent_dedupe:
            row = self.conn.execute(
                "SELECT created_at FROM alerts WHERE type = ? AND dedupe_key = ? ORDER BY id DESC LIMIT 1",
                key,
            ).fetchone()
            if row is not None:
                prev = datetime.fromisoformat(row["created_at"]).timestamp()
                if 0 <= ts - prev < cooldown:
                    self._last_fired[key] = prev
                    return False
        self._last_fired[key] = ts
        return True

    # -- main entry point ---------------------------------------------------
    def process(self, event, *, is_new: bool | None = None) -> list[Alert]:
        if self.failed:
            raise RuntimeError("Restart the detector after a failed transaction")
        try:
            with self.conn:
                if not self.conn.in_transaction:
                    self.conn.execute("BEGIN IMMEDIATE")
                if self.owner and not self.conn.execute(
                    "SELECT 1 FROM collector WHERE owner=?", (self.owner,)
                ).fetchone():
                    raise RuntimeError("Collector ownership changed")
                fired = self._persist(event, is_new)
        except Exception:
            # Rule caches can no longer be assumed consistent with disk.
            self.failed = True
            raise
        if self.on_alert:
            for alert in fired:
                self.on_alert(alert, event.ts)
        return fired

    def _persist(self, event, is_new):
        self.stats["events"] += 1
        self.stats[type(event).__name__] += 1
        if isinstance(event, ArpEvent) and self.update_inventory:
            self._refresh()
        ctx = self._sighting(event, is_new)

        raised: list[Alert] = []
        for det in self.detectors:
            raised.extend(det.handle(event, ctx))

        fired = [a for a in raised if self._should_fire(a, event.ts)]
        self.stats["suppressed"] += len(raised) - len(fired)
        for a in fired:
            insert_alert(
                self.conn, created_at=iso(event.ts), severity=a.severity, type=a.type,
                src_mac=a.src_mac, src_ip=a.src_ip, dedupe_key=a.dedupe_key,
                details=json.dumps({"message": a.message, **a.details}),
            )
            self.stats[f"alert:{a.severity}"] += 1
        record_event(self.conn, event, iso(event.ts), len(fired),
                     len(raised) - len(fired), not self.persistent_dedupe, self.source)
        return fired
