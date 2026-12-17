"""Turn Scapy packets into rdd.events records. Anything irrelevant becomes None."""

from __future__ import annotations

from rdd.events import ArpEvent, DhcpEvent, DnsResponseEvent
from rdd.scanner.arp import normalize_mac

DHCP_TYPES = {1: "discover", 2: "offer", 3: "request", 4: "decline",
              5: "ack", 6: "nak", 7: "release", 8: "inform"}
SERVER_MSG_TYPES = {"offer", "ack", "nak"}  # only servers send these


def _mac(value) -> str | None:
    try:
        return normalize_mac(str(value)) if value else None
    except ValueError:
        return None


def _dhcp_options(dhcp_layer) -> dict:
    opts = {}
    for opt in dhcp_layer.options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            opts[opt[0]] = opt[1]
    return opts


def _iter_records(field):
    """DNS record sections: a list in Scapy >= 2.6, a linked chain in older versions."""
    if field is None:
        return
    if isinstance(field, (list, tuple)):
        yield from field
        return
    rr = field
    while rr is not None and rr.__class__.__name__ != "NoPayload":
        yield rr
        rr = rr.payload


def _text(value) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value).rstrip(".")


def packet_to_event(pkt):
    from scapy.all import ARP, BOOTP, DHCP, DNS, IP, UDP, Ether

    ts = float(pkt.time)
    eth_src = _mac(pkt[Ether].src) if Ether in pkt else None

    if ARP in pkt:
        arp = pkt[ARP]
        if arp.op not in (1, 2):
            return None
        sender = _mac(arp.hwsrc)
        if sender is None:
            return None
        return ArpEvent(ts=ts, op=int(arp.op), eth_src=eth_src, sender_mac=sender,
                        sender_ip=str(arp.psrc), target_ip=str(arp.pdst))

    if DHCP in pkt and BOOTP in pkt:
        opts = _dhcp_options(pkt[DHCP])
        msg_type = DHCP_TYPES.get(opts.get("message-type"))
        if msg_type not in SERVER_MSG_TYPES:
            return None
        bootp = pkt[BOOTP]
        chaddr = bytes(bootp.chaddr)[:6]
        return DhcpEvent(
            ts=ts, msg_type=msg_type,
            server_ip=str(pkt[IP].src) if IP in pkt else None,
            server_mac=eth_src,
            server_id=str(opts["server_id"]) if opts.get("server_id") else None,
            client_mac=":".join(f"{b:02x}" for b in chaddr) if len(chaddr) == 6 else None,
            offered_ip=str(bootp.yiaddr) if bootp.yiaddr else None,
        )

    if DNS in pkt and UDP in pkt and IP in pkt:
        udp, dns = pkt[UDP], pkt[DNS]
        if udp.sport != 53 or dns.qr != 1:   # responses from port 53 only (skips mDNS/LLMNR)
            return None
        questions = list(_iter_records(dns.qd))
        if not questions:
            return None
        answers = tuple(sorted(
            _text(rr.rdata) for rr in _iter_records(dns.an)
            if getattr(rr, "type", None) in (1, 28)   # A, AAAA
        ))
        return DnsResponseEvent(
            ts=ts, src_ip=str(pkt[IP].src), src_mac=eth_src,
            dst_ip=str(pkt[IP].dst), dst_port=int(udp.dport), txid=int(dns.id),
            qname=_text(questions[0].qname), answers=answers,
            qtype=int(questions[0].qtype),
        )

    return None
