"""Load config.yaml and merge it over sane defaults."""

from __future__ import annotations

import copy
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULTS: dict = {
    "network": {"subnet": "192.168.56.0/24", "interface": None},
    "scan": {"timeout": 2.0, "retry": 1, "resolve_hostnames": True},
    "detection": {
        "gateway_ip": None,
        "approved_dhcp_servers": [],
        "approved_dns_servers": [],
        "alert_cooldown": 300,
        "ip_conflict_window": 300,
        "mac_multi_ip_threshold": 3,
        "mac_multi_ip_window": 60,
        "new_device_burst_count": 5,
        "new_device_burst_window": 60,
        "dns_conflict_window": 5,
    },
    "paths": {"database": "data/rdd.sqlite3", "allowlist": "allowlist.yaml"},
}


class ConfigError(Exception):
    pass


@dataclass
class DetectionSettings:
    """Tunables for the Week 2 detectors. Defaults here match DEFAULTS above."""

    subnet: str = "192.168.56.0/24"
    gateway_ip: str | None = None
    approved_dhcp_servers: list[str] = field(default_factory=list)
    approved_dns_servers: list[str] = field(default_factory=list)
    alert_cooldown: float = 300
    ip_conflict_window: float = 300
    mac_multi_ip_threshold: int = 3
    mac_multi_ip_window: float = 60
    new_device_burst_count: int = 5
    new_device_burst_window: float = 60
    dns_conflict_window: float = 5


@dataclass
class Config:
    subnet: str
    interface: str | None
    timeout: float
    retry: int
    resolve_hostnames: bool
    database: Path
    allowlist: Path
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    retention_days: int = 0


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, val in (override or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], val)
        else:
            out[key] = val
    return out


def validate_subnet(subnet: str) -> str:
    try:
        return str(ipaddress.ip_network(subnet, strict=False))
    except ValueError as e:
        raise ConfigError(f"Invalid subnet {subnet!r}: {e}") from e


def _str_list(value) -> list[str]:
    return [str(v).strip().lower() for v in (value or [])]


def load_config(path: str | Path = "config.yaml") -> Config:
    path = Path(path)
    raw: dict = {}
    if path.exists():
        with path.open("r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    data = _merge(DEFAULTS, raw)
    base_dir = path.resolve().parent

    def resolve(p: str) -> Path:
        p = Path(p)
        return p if p.is_absolute() else base_dir / p

    subnet = validate_subnet(data["network"]["subnet"])
    det = data["detection"]
    try:
        detection = DetectionSettings(
            subnet=subnet,
            gateway_ip=det.get("gateway_ip") or None,
            approved_dhcp_servers=_str_list(det.get("approved_dhcp_servers")),
            approved_dns_servers=_str_list(det.get("approved_dns_servers")),
            alert_cooldown=float(det["alert_cooldown"]),
            ip_conflict_window=float(det["ip_conflict_window"]),
            mac_multi_ip_threshold=int(det["mac_multi_ip_threshold"]),
            mac_multi_ip_window=float(det["mac_multi_ip_window"]),
            new_device_burst_count=int(det["new_device_burst_count"]),
            new_device_burst_window=float(det["new_device_burst_window"]),
            dns_conflict_window=float(det["dns_conflict_window"]),
        )
    except (TypeError, ValueError) as e:
        raise ConfigError(f"Invalid detection setting: {e}") from e

    days = data.get('retention_days', 0)
    if type(days) is not int or not 0 <= days <= 36500:
        raise ConfigError('retention_days must be an integer from 0 to 36500')
    return Config(
        retention_days=days,
        subnet=subnet,
        interface=data["network"]["interface"] or None,
        timeout=float(data["scan"]["timeout"]),
        retry=int(data["scan"]["retry"]),
        resolve_hostnames=bool(data["scan"]["resolve_hostnames"]),
        database=resolve(data["paths"]["database"]),
        allowlist=resolve(data["paths"]["allowlist"]),
        detection=detection,
    )
