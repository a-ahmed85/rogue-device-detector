"""Shared types for detectors."""

from __future__ import annotations

from dataclasses import dataclass, field

from rdd.config import DetectionSettings
from rdd.inventory import Allowlist


@dataclass
class Alert:
    type: str                   # e.g. "ip_conflict", "rogue_dhcp"
    severity: str               # info | low | medium | high | critical
    message: str                # one line, human-readable
    src_mac: str | None = None
    src_ip: str | None = None
    details: dict = field(default_factory=dict)
    dedupe_key: str = ""        # same type + same key within cooldown = suppressed
    cooldown: float | None = None  # override the global cooldown for this alert


@dataclass
class Context:
    """What the engine knows about the event's sender when a detector runs."""

    settings: DetectionSettings
    allowlist: Allowlist
    now: float
    mac: str | None = None
    ip: str | None = None
    is_new: bool = False        # first time this MAC has ever been seen
    authorized: bool = False
    vendor: str | None = None


class Detector:
    """One detection rule. Subclasses override handle() and keep their own state."""

    name = "detector"

    def handle(self, event, ctx: Context) -> list[Alert]:
        return []
