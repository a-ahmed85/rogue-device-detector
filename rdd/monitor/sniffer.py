"""Passive monitoring: sniff live traffic (or replay a pcap) through the detection engine.

Passive mode sends nothing. It only listens, so it also catches devices that
come and go between active scans.
"""

from __future__ import annotations

from typing import Callable

from rdd.detectors import DetectionEngine
from rdd.scanner import ScannerError

from .parse import packet_to_event

# Kernel-level (BPF) filter: only the traffic the detectors care about reaches Python.
BPF_FILTER = "arp or (udp and (port 67 or port 68 or port 53))"


def run_monitor(
    engine: DetectionEngine,
    *,
    iface=None,
    pcap: str | None = None,
    duration: float | None = None,
    on_started=None,
    on_error: Callable[[Exception], None] | None = None,
) -> None:
    """Blocks until `duration` elapses, the pcap ends, or Ctrl+C."""
    try:
        from scapy.all import sniff
    except ImportError as e:
        raise ScannerError("Scapy is not installed. Run: pip install scapy") from e

    failure = []

    def handle(pkt):
        if failure:
            return
        if getattr(engine, "lease_lost", None) and engine.lease_lost.is_set():
            failure.append(ScannerError("Collector heartbeat failed"))
            return
        try:
            event = packet_to_event(pkt)
        except Exception as e:  # one bad packet must not stop the monitor
            engine.stats["errors"] += 1
            if on_error:
                on_error(e)
            return
        if event is not None:
            try:
                engine.process(event)
            except Exception as exc:
                engine.stats["errors"] += 1
                failure.append(exc)

    kwargs = {"prn": handle, "store": False}
    kwargs["stop_filter"] = lambda pkt: bool(failure)
    if on_started:
        kwargs["started_callback"] = on_started
    if pcap:
        # No BPF filter offline: on Windows it would require tcpdump. The parser drops irrelevant packets.
        kwargs["offline"] = pcap
    else:
        kwargs["filter"] = BPF_FILTER
        kwargs["promisc"] = False
        if iface is not None:
            kwargs["iface"] = iface
        if duration:
            kwargs["timeout"] = duration

    try:
        sniff(**kwargs)
        if failure:
            raise ScannerError("Collector stopped after processing failure: " +
                               type(failure[0]).__name__) from failure[0]
    except PermissionError as e:
        raise ScannerError(
            "Permission denied opening the capture. Run as root (Linux: sudo) "
            "or from an Administrator terminal (Windows)."
        ) from e
    except FileNotFoundError as e:
        raise ScannerError(f"pcap not found: {pcap}") from e
    except (OSError, RuntimeError, ValueError) as e:
        raise ScannerError(f"Capture failed: {e}") from e
