"""Network events the detectors understand.

Raw packets are parsed into these small records first (see rdd/monitor/parse.py),
so the detectors never touch Scapy. They're easy to unit-test, and the same
detectors work for live sniffing, pcap replay, and active scan results.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ArpEvent:
    ts: float                 # epoch seconds (packet capture time)
    op: int                   # 1 = who-has (request), 2 = is-at (reply)
    eth_src: str | None       # Ethernet header source MAC (None for scan results)
    sender_mac: str           # ARP hwsrc: "this IP is at this MAC"
    sender_ip: str            # ARP psrc
    target_ip: str = ""       # ARP pdst
    source: str = "sniff"     # "sniff" or "scan"


@dataclass(frozen=True)
class DhcpEvent:
    ts: float
    msg_type: str             # "offer", "ack", "nak"
    server_ip: str | None     # IP header source
    server_mac: str | None    # Ethernet source
    server_id: str | None     # DHCP option 54 (server identifier)
    client_mac: str | None
    offered_ip: str | None    # yiaddr


@dataclass(frozen=True)
class DnsResponseEvent:
    ts: float
    src_ip: str               # resolver that answered
    src_mac: str | None
    dst_ip: str               # client that asked
    dst_port: int
    txid: int                 # DNS transaction ID
    qname: str
    answers: tuple[str, ...]  # sorted A/AAAA answers
    qtype: int | None = None


Event = ArpEvent | DhcpEvent | DnsResponseEvent
