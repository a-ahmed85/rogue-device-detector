"""Detection rules.

Each class is one rule with its own small in-memory state. All time windows
use the event's timestamp (not wall-clock time), so a pcap replay behaves
exactly as the live capture would have.
"""

from __future__ import annotations

import ipaddress
from collections import deque

from rdd.config import DetectionSettings
from rdd.events import ArpEvent, DhcpEvent, DnsResponseEvent

from .base import Alert, Context, Detector


def _in_subnet(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


# --------------------------------------------------------------------------
# 1. Rogue / unknown devices
# --------------------------------------------------------------------------
class UnknownDeviceDetector(Detector):
    """A device that's talking on the network but isn't on the allowlist."""

    name = "unknown_device"

    def handle(self, event, ctx: Context) -> list[Alert]:
        if not isinstance(event, ArpEvent) or ctx.mac is None or ctx.authorized:
            return []
        vendor = ctx.vendor or "unknown vendor"
        if ctx.is_new:
            sev, msg = "high", f"First sighting of unverified device {ctx.mac} ({vendor}) at {ctx.ip}"
        else:
            sev, msg = "medium", f"Unverified device {ctx.mac} ({vendor}) active at {ctx.ip}"
        return [Alert(
            type="unknown_device", severity=sev, message=msg,
            src_mac=ctx.mac, src_ip=ctx.ip,
            details={"vendor": ctx.vendor, "first_seen": ctx.is_new, "via": event.source},
            dedupe_key=ctx.mac,
            cooldown=3600,  # remind at most hourly per device
        )]


class NewDeviceBurstDetector(Detector):
    """Many never-before-seen MACs in a short window: mass plug-in, MAC flooding, or a rogue switch/AP."""

    name = "new_device_burst"

    def __init__(self, settings: DetectionSettings):
        self.count = settings.new_device_burst_count
        self.window = settings.new_device_burst_window
        self.recent: deque[tuple[float, str]] = deque()

    def handle(self, event, ctx: Context) -> list[Alert]:
        if not ctx.is_new or ctx.mac is None:
            return []
        self.recent.append((ctx.now, ctx.mac))
        while self.recent and ctx.now - self.recent[0][0] > self.window:
            self.recent.popleft()
        if len(self.recent) < self.count:
            return []
        macs = [m for _, m in self.recent]
        self.recent.clear()
        return [Alert(
            type="new_device_burst", severity="high",
            message=f"{len(macs)} new devices appeared within {int(self.window)}s",
            details={"macs": macs, "window_sec": self.window},
            dedupe_key="burst",
        )]


# --------------------------------------------------------------------------
# 2. ARP / IP spoofing indicators
# --------------------------------------------------------------------------
class ArpSpoofDetector(Detector):
    """Watches IP<->MAC bindings learned from ARP.

    - ip_conflict:          one IP answered from two MACs at the same time
    - gateway_mac_change:   the gateway's IP moved to a different MAC (MITM sign)
    - mac_multi_ip:         one MAC claiming many IPs (ARP poisoning or a rogue router)
    - arp_header_mismatch:  Ethernet source MAC differs from the MAC inside the ARP payload
    - ip_mismatch:          an allowlisted device showed up on an unexpected IP
    """

    name = "arp_spoof"

    def __init__(self, settings: DetectionSettings, allowlist):
        self.s = settings
        self.net = ipaddress.ip_network(settings.subnet, strict=False)
        self.ip_macs: dict[str, dict[str, float]] = {}   # ip  -> {mac: last_seen}
        self.mac_ips: dict[str, dict[str, float]] = {}   # mac -> {ip: last_seen}
        self.gateway_mac: str | None = None
        self.refresh_gateway(allowlist)

    def refresh_gateway(self, allowlist):
        settings = self.s
        if settings.gateway_ip:
            # Pin the gateway to its allowlisted MAC if there is one.
            for dev in allowlist:
                if dev.ip == settings.gateway_ip:
                    self.gateway_mac = dev.mac
                    break

    def handle(self, event, ctx: Context) -> list[Alert]:
        if not isinstance(event, ArpEvent):
            return []
        ip, mac, now = event.sender_ip, event.sender_mac, event.ts
        if ip in ("0.0.0.0", "") or not _in_subnet(ip, self.net):
            return []  # ARP probes and off-subnet noise
        alerts: list[Alert] = []

        if event.eth_src and event.eth_src != mac:
            alerts.append(Alert(
                type="arp_header_mismatch", severity="medium",
                message=f"ARP for {ip} claims {mac} but frame came from {event.eth_src}",
                src_mac=event.eth_src, src_ip=ip,
                details={"arp_mac": mac, "eth_src": event.eth_src},
                dedupe_key=f"{event.eth_src}|{mac}",
            ))

        # Gateway pinning: the first MAC seen for the gateway IP (or the allowlisted one) is trusted.
        if self.s.gateway_ip and ip == self.s.gateway_ip:
            if self.gateway_mac is None:
                self.gateway_mac = mac
            elif mac != self.gateway_mac:
                alerts.append(Alert(
                    type="gateway_mac_change", severity="critical",
                    message=f"Gateway {ip} is now at {mac} (expected {self.gateway_mac}): possible ARP spoofing / MITM",
                    src_mac=mac, src_ip=ip,
                    details={"expected_mac": self.gateway_mac, "observed_mac": mac},
                    dedupe_key=f"{ip}|{mac}",
                ))

        # IP conflict: another MAC held this IP recently.
        macs = self.ip_macs.setdefault(ip, {})
        others = [m for m, t in macs.items() if m != mac and now - t <= self.s.ip_conflict_window]
        if others and not (self.s.gateway_ip and ip == self.s.gateway_ip):
            alerts.append(Alert(
                type="ip_conflict", severity="high",
                message=f"IP {ip} claimed by multiple MACs: {', '.join(sorted(others + [mac]))}",
                src_mac=mac, src_ip=ip,
                details={"macs": sorted(others + [mac])},
                dedupe_key=f"{ip}|{'|'.join(sorted(others + [mac]))}",
            ))
        macs[mac] = now

        # One MAC claiming many IPs.
        ips = self.mac_ips.setdefault(mac, {})
        ips[ip] = now
        for old_ip in [i for i, t in ips.items() if now - t > self.s.mac_multi_ip_window]:
            del ips[old_ip]
        if len(ips) >= self.s.mac_multi_ip_threshold:
            alerts.append(Alert(
                type="mac_multi_ip", severity="high",
                message=f"{mac} claimed {len(ips)} IPs within {int(self.s.mac_multi_ip_window)}s",
                src_mac=mac, src_ip=ip,
                details={"ips": sorted(ips)},
                dedupe_key=mac,
            ))

        # Allowlisted device on an unexpected IP.
        allowed = ctx.allowlist.get(mac)
        if allowed and allowed.ip and allowed.ip != ip:
            alerts.append(Alert(
                type="ip_mismatch", severity="low",
                message=f"{allowed.name} ({mac}) seen at {ip}, expected {allowed.ip}",
                src_mac=mac, src_ip=ip,
                details={"expected_ip": allowed.ip},
                dedupe_key=f"{mac}|{ip}",
            ))
        return alerts


# --------------------------------------------------------------------------
# 3. Rogue DHCP
# --------------------------------------------------------------------------
class RogueDhcpDetector(Detector):
    """DHCP OFFER/ACK/NAK from a server that isn't approved.

    A rogue DHCP server can hand clients a malicious gateway or DNS server.
    With no approved list configured, it alerts when more than one server is seen.
    """

    name = "rogue_dhcp"

    def __init__(self, settings: DetectionSettings):
        self.approved = set(settings.approved_dhcp_servers)
        self.seen_servers: dict[str, float] = {}

    def handle(self, event, ctx: Context) -> list[Alert]:
        if not isinstance(event, DhcpEvent):
            return []
        ids = {x.lower() for x in (event.server_ip, event.server_id, event.server_mac) if x}
        server = event.server_id or event.server_ip or event.server_mac or "?"
        details = {
            "server_ip": event.server_ip, "server_id": event.server_id,
            "server_mac": event.server_mac, "msg_type": event.msg_type,
            "client_mac": event.client_mac, "offered_ip": event.offered_ip,
        }
        if self.approved:
            if ids & self.approved:
                return []
            return [Alert(
                type="rogue_dhcp", severity="critical",
                message=f"Unapproved DHCP server {server} ({event.server_mac}) sent {event.msg_type.upper()}",
                src_mac=event.server_mac, src_ip=event.server_ip,
                details=details, dedupe_key=server,
            )]
        self.seen_servers[server] = event.ts
        if len(self.seen_servers) > 1:
            return [Alert(
                type="multiple_dhcp_servers", severity="high",
                message=f"Multiple DHCP servers active: {', '.join(sorted(self.seen_servers))}",
                src_mac=event.server_mac, src_ip=event.server_ip,
                details={**details, "servers": sorted(self.seen_servers)},
                dedupe_key="|".join(sorted(self.seen_servers)),
            )]
        return []


# --------------------------------------------------------------------------
# 4. DNS spoofing indicators
# --------------------------------------------------------------------------
class DnsSpoofDetector(Detector):
    """Two signals:

    - dns_unapproved_resolver: an answer came from a resolver that isn't approved
    - dns_spoof: two responses to the *same* query (client, port, txid, name) with
      different answers. A legitimate resolver answers once; a second, different
      answer racing it is the signature of an injected/forged response.
    """

    name = "dns_spoof"
    MAX_TRACKED = 10_000

    def __init__(self, settings: DetectionSettings):
        self.approved = set(settings.approved_dns_servers)
        self.window = settings.dns_conflict_window
        self.responses: dict[tuple, tuple[float, tuple[str, ...], str, str | None]] = {}

    def _prune(self, now: float) -> None:
        if len(self.responses) <= self.MAX_TRACKED:
            return
        for k in [k for k, v in self.responses.items() if now - v[0] > self.window]:
            del self.responses[k]
        while len(self.responses) > self.MAX_TRACKED:
            del self.responses[next(iter(self.responses))]

    def handle(self, event, ctx: Context) -> list[Alert]:
        if not isinstance(event, DnsResponseEvent):
            return []
        alerts: list[Alert] = []

        if self.approved and event.src_ip.lower() not in self.approved:
            alerts.append(Alert(
                type="dns_unapproved_resolver", severity="medium",
                message=f"DNS answer for {event.qname} from unapproved resolver {event.src_ip}",
                src_mac=event.src_mac, src_ip=event.src_ip,
                details={"qname": event.qname, "answers": list(event.answers), "client": event.dst_ip},
                dedupe_key=event.src_ip,
            ))

        key = (event.dst_ip, event.dst_port, event.txid, event.qname.lower(), event.qtype)
        prev = self.responses.get(key)
        if prev and event.ts < prev[0]:
            return alerts
        if prev and event.ts - prev[0] <= self.window:
            _, prev_answers, prev_src, prev_mac = prev
            if set(prev_answers) != set(event.answers) or (prev_mac and event.src_mac and prev_mac != event.src_mac):
                alerts.append(Alert(
                    type="dns_spoof", severity="high",
                    message=(f"Conflicting DNS answers for {event.qname} to {event.dst_ip}: "
                             f"{list(prev_answers)} vs {list(event.answers)}"),
                    src_mac=event.src_mac, src_ip=event.src_ip,
                    details={
                        "qname": event.qname, "txid": event.txid, "client": event.dst_ip,
                        "gap_ms": round((event.ts - prev[0]) * 1000, 2),
                        "client_port": event.dst_port, "qtype": event.qtype,
                        "first": {"answers": list(prev_answers), "src_ip": prev_src, "src_mac": prev_mac},
                        "second": {"answers": list(event.answers), "src_ip": event.src_ip, "src_mac": event.src_mac},
                    },
                    dedupe_key=f"{event.dst_ip}|{event.qname.lower()}",
                ))
        else:
            self.responses[key] = (event.ts, event.answers, event.src_ip, event.src_mac)
            self._prune(event.ts)
        return alerts


def default_detectors(settings: DetectionSettings, allowlist) -> list[Detector]:
    return [
        UnknownDeviceDetector(),
        NewDeviceBurstDetector(settings),
        ArpSpoofDetector(settings, allowlist),
        RogueDhcpDetector(settings),
        DnsSpoofDetector(settings),
    ]
