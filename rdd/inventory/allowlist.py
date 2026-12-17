"""The allowlist is the known-good baseline. Anything not listed in it is a candidate rogue device."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from tempfile import NamedTemporaryFile

import yaml

from rdd.scanner.arp import normalize_mac


@dataclass
class AllowedDevice:
    mac: str
    name: str
    ip: str | None = None


class Allowlist:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._devices: dict[str, AllowedDevice] = {}
        self.load()

    def load(self) -> None:
        self._devices.clear()
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        for entry in data.get("devices") or []:
            mac = normalize_mac(str(entry["mac"]))
            self._devices[mac] = AllowedDevice(
                mac=mac,
                name=str(entry.get("name") or mac),
                ip=entry.get("ip"),
            )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        devices = []
        for d in sorted(self._devices.values(), key=lambda d: d.mac):
            item = {"mac": d.mac, "name": d.name}
            if d.ip:
                item["ip"] = d.ip
            devices.append(item)
        header = (
            "# Authorized devices (the \"known-good\" baseline).\n"
            "# Managed by `rdd approve` / `rdd revoke`; hand edits are fine too.\n\n"
        )
        with NamedTemporaryFile("w", dir=self.path.parent, delete=False, encoding="utf8") as f:
            f.write(header)
            yaml.safe_dump({"devices": devices}, f, sort_keys=False)

        Path(f.name).replace(self.path)

    def get(self, mac: str) -> AllowedDevice | None:
        return self._devices.get(normalize_mac(mac))

    def is_authorized(self, mac: str) -> bool:
        return self.get(mac) is not None

    def add(self, mac: str, name: str, ip: str | None = None) -> AllowedDevice:
        dev = AllowedDevice(mac=normalize_mac(mac), name=name, ip=ip)
        self._devices[dev.mac] = dev
        self.save()
        return dev

    def remove(self, mac: str) -> bool:
        removed = self._devices.pop(normalize_mac(mac), None) is not None
        if removed:
            self.save()
        return removed

    def __len__(self) -> int:
        return len(self._devices)

    def __iter__(self):
        return iter(self._devices.values())
