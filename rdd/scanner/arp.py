"""Active discovery: broadcast an ARP who-has for every address in a subnet.

Every live IPv4 host on the local L2 segment must answer ARP to communicate,
so an ARP sweep finds devices even when they block ICMP ping or have no open
ports. That makes it the standard first step for rogue-device discovery.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


class ScannerError(Exception):
    """Raised when the scan can't run (missing Scapy/Npcap, permissions, bad iface)."""


@dataclass
class DiscoveredHost:
    ip: str
    mac: str
    hostname: str | None = None


def normalize_mac(mac: str) -> str:
    """Return a MAC as lowercase colon-separated (aa:bb:cc:dd:ee:ff)."""
    m = mac.strip().lower().replace("-", ":").replace(".", "")
    if ":" not in m and len(m) == 12:  # aabbccddeeff or Cisco aabb.ccdd.eeff
        m = ":".join(m[i : i + 2] for i in range(0, 12, 2))
    if not _MAC_RE.match(m):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return m


def arp_sweep(
    subnet: str,
    iface: str | None = None,
    timeout: float = 2.0,
    retry: int = 1,
) -> list[DiscoveredHost]:
    """Send ARP requests to every host in `subnet` and collect the replies."""
    try:
        from scapy.all import ARP, Ether, conf, srp
    except ImportError as e:
        raise ScannerError("Scapy is not installed. Run: pip install scapy") from e

    conf.verb = 0
    if iface is None:
        iface = pick_interface(subnet)
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)

    try:
        answered, _ = srp(packet, iface=iface, timeout=timeout, retry=retry, verbose=False)
    except PermissionError as e:
        raise ScannerError(
            "Permission denied sending raw packets. Run as root (Linux: sudo) "
            "or from an Administrator terminal (Windows)."
        ) from e
    except (OSError, RuntimeError, ValueError) as e:
        hint = ""
        if "winpcap" in str(e).lower() or "npcap" in str(e).lower() or "libpcap" in str(e).lower():
            hint = " On Windows, install Npcap (https://npcap.com) with WinPcap-compatible mode."
        raise ScannerError(f"ARP sweep failed: {e}.{hint}") from e

    # Keep one entry per (ip, mac). Duplicates for the same pair come from retries.
    # A MAC answering for several IPs is kept as separate entries on purpose:
    # that pattern is an ARP-spoofing indicator the Week 2 detectors will use.
    seen: dict[tuple[str, str], DiscoveredHost] = {}
    for _sent, received in answered:
        arp = received[ARP]
        mac = normalize_mac(arp.hwsrc)
        ip = arp.psrc
        seen.setdefault((ip, mac), DiscoveredHost(ip=ip, mac=mac))

    return sorted(seen.values(), key=lambda h: tuple(int(o) for o in h.ip.split(".")))


def pick_interface(subnet: str):
    """Choose the interface whose route covers `subnet`.

    srp() works at layer 2 and otherwise sends on Scapy's default interface
    (usually Wi-Fi or a VPN tunnel), not the adapter attached to the subnet.
    """
    import ipaddress

    from scapy.all import conf

    net = ipaddress.ip_network(subnet, strict=False)

    # 1) Prefer an interface that has an address inside the subnet.
    for iface in conf.ifaces.values():
        ip = getattr(iface, "ip", None)
        try:
            if ip and ipaddress.ip_address(ip) in net and not ipaddress.ip_address(ip).is_loopback:
                return iface
        except ValueError:
            continue

    # 2) Otherwise use the routing table (e.g. subnet reached via a gateway on-link).
    try:
        for probe in net.hosts():
            iface = conf.route.route(str(probe))[0]
            if "loopback" not in str(getattr(iface, "name", iface)).lower():
                return iface
            break
    except Exception:
        pass
    return None


def list_interfaces() -> list[dict]:
    """Return Scapy's view of usable interfaces (name, ip, mac)."""
    try:
        # Import scapy.all (not just scapy.interfaces) so the platform's
        # interface provider (Npcap on Windows) gets registered.
        from scapy.all import conf
    except ImportError as e:
        raise ScannerError("Scapy is not installed. Run: pip install scapy") from e
    out = []
    for iface in conf.ifaces.values():
        out.append({
            "name": getattr(iface, "name", str(iface)),
            "description": getattr(iface, "description", "") or "",
            "ip": getattr(iface, "ip", "") or "",
            "mac": getattr(iface, "mac", "") or "",
        })
    return out
