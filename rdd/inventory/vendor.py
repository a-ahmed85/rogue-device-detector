"""MAC vendor (OUI) lookup.

Uses the `manuf` package (Wireshark's OUI database) if it's installed and falls
back to a small built-in table otherwise. The built-in table lists hypervisor
OUIs, which is what you see in a VM lab.
"""

from __future__ import annotations

from functools import lru_cache

_BUILTIN_OUI = {
    "08:00:27": "VirtualBox (Oracle)",
    "0a:00:27": "VirtualBox host-only adapter",
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "00:1c:14": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "52:54:00": "QEMU/KVM",
    "00:16:3e": "Xen",
    "b8:27:eb": "Raspberry Pi Foundation",
    "dc:a6:32": "Raspberry Pi Trading",
    "e4:5f:01": "Raspberry Pi Trading",
    "d8:3a:dd": "Raspberry Pi Trading",
}


def is_locally_administered(mac: str) -> bool:
    """True if the U/L bit is set: a randomized (phone privacy), VM-assigned, or manually set MAC."""
    return bool(int(mac.split(":")[0], 16) & 0x02)


@lru_cache(maxsize=1)
def _manuf_parser():
    try:
        from manuf import manuf  # type: ignore
        return manuf.MacParser(update=False)
    except Exception:
        return None


@lru_cache(maxsize=4096)
def lookup_vendor(mac: str) -> str | None:
    mac = mac.lower()
    builtin = _BUILTIN_OUI.get(mac[:8])
    if builtin:
        return builtin
    parser = _manuf_parser()
    if parser is not None:
        try:
            name = None
            if hasattr(parser, "get_manuf_long"):
                name = parser.get_manuf_long(mac)
            name = name or parser.get_manuf(mac)
            if name:
                return name
        except Exception:
            pass
    if is_locally_administered(mac):
        return "(locally administered)"
    return None
