"""Generate typed observations only. No sockets, packets or network calls."""
from queue import Empty, Queue
import threading
import time
from contextlib import closing
from dataclasses import replace

from rdd.db import connect
from rdd.detectors import DetectionEngine
from rdd.events import ArpEvent, DhcpEvent, DnsResponseEvent
from rdd.inventory import Allowlist
from rdd.monitor.status import session, require_mode
from rdd.scanner import ScannerError


def scenario(step, now):
    cycle, phase = divmod(step, 10)
    host = 20 + cycle % 180
    mac = f"02:56:00:00:00:{host:02x}"
    ip = f"192.168.56.{host}"
    if phase == 3:
        yield DhcpEvent(now, "offer", "192.168.56.210", "02:56:00:00:00:d2",
                        "192.168.56.210", mac, ip)
    elif phase == 6:
        for answer in ("192.0.2.1", "192.0.2.2"):
            yield DnsResponseEvent(now, "192.168.56.1", None, ip, 53000,
                                   cycle % 65536, "service.test", (answer,), 1)
    elif phase == 8:
        yield ArpEvent(now, 2, mac, mac, "192.168.56.11", source="simulation")
    elif phase % 2:
        printer = "02:00:00:00:00:01"
        yield ArpEvent(now, 2, printer, printer, "192.168.56.11", source="simulation")
    else:
        yield ArpEvent(now, 2, mac, mac, ip, source="simulation")


class Simulation:
    def __init__(self, cfg):
        self.cfg = cfg
        self.commands = Queue(maxsize=8)
        self.enabled = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.ready = threading.Event()
        self.failure = None

    def start(self, paused=False):
        if not paused:
            self.enabled.set()
        self.thread.start()
        if not self.ready.wait(12) or self.failure:
            self.close()
            raise ScannerError("Simulation unavailable. Use an idle database initialized with demo.") from self.failure

    def control(self, running):
        """Wake the worker immediately and confirm the committed state."""
        from queue import Full
        ack = threading.Event()
        try:
            self.commands.put_nowait((running, ack))
        except Full:
            return False
        return ack.wait(6)

    def close(self):
        if self.thread.is_alive():
            self.commands.put(None, timeout=6)
        self.thread.join(timeout=8)

    def run(self):
        try:
            with closing(connect(self.cfg.database)) as db:
                require_mode(db, True)
                settings = replace(self.cfg.detection, approved_dhcp_servers=["192.168.56.100"])
                engine = DetectionEngine(db, Allowlist(self.cfg.allowlist), settings,
                                         source="simulation")
                with session(db, self.cfg.database, "Simulation", engine) as update:
                    step = db.execute(
                        "SELECT count(*) FROM devices WHERE mac LIKE '02:56:00:00:00:%'"
                    ).fetchone()[0] * 10
                    running = self.enabled.is_set()
                    deadline = time.monotonic() + 3600
                    update("running" if running else "paused")
                    while True:
                        if engine.lease_lost.is_set():
                            raise ScannerError("Simulation lost ownership")
                        if running:
                            for event in scenario(step, time.time()):
                                engine.process(event)
                            step += 1
                        self.ready.set()
                        try:
                            command = self.commands.get(timeout=2 if running else 3)
                        except Empty:
                            if running and time.monotonic() >= deadline:
                                running = False
                                self.enabled.clear()
                                update("paused")
                            continue
                        if command is None:
                            return
                        running, ack = command
                        if running:
                            self.enabled.set()
                            deadline = time.monotonic() + 3600
                        else:
                            self.enabled.clear()
                        update("running" if running else "paused")
                        ack.set()
        except Exception as exc:
            self.failure = exc
            self.ready.set()
