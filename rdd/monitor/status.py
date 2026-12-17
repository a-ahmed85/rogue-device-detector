"""One renewable producer lease per database, independent of packet traffic."""
import sqlite3
import threading
import time
import uuid
from contextlib import closing, contextmanager

from rdd.scanner import ScannerError

STALE = 15


def status(db):
    row = db.execute("SELECT mode,state,beat,errors FROM collector WHERE id=1").fetchone()
    if not row:
        return dict(mode="History", state="idle", errors=0)
    mode, state, beat, errors = row
    if state in ("running", "starting", "paused") and time.time() - beat > STALE:
        state = "stale"
    return dict(mode=mode, state=state, errors=errors)


def require_mode(db, simulation):
    mode = db.execute("SELECT mode FROM collector WHERE id=1").fetchone()
    if mode:
        demo = mode[0] == "Simulation"
    else:
        demo = bool(db.execute("SELECT 1 FROM events WHERE source='demo' LIMIT 1").fetchone())
    if simulation != demo:
        raise ScannerError("Keep simulation separate from monitoring. Use a dedicated seeded demo database.")


@contextmanager
def session(db, path, mode, engine):
    owner = uuid.uuid4().hex
    stop = threading.Event()
    with db:
        db.execute("BEGIN IMMEDIATE")
        require_mode(db, mode == "Simulation")
        if status(db)["state"] in ("starting", "running", "paused"):
            raise ScannerError("Another collector is active for this database")
        db.execute("INSERT OR REPLACE INTO collector VALUES(1,?,?,?,?,0)",
                   (owner, mode, "starting", time.time()))

    def update(state):
        with db:
            if not db.execute("UPDATE collector SET state=?,beat=?,errors=? WHERE owner=?",
                              (state, time.time(), engine.stats["errors"], owner)).rowcount:
                raise ScannerError("Collector lost ownership")

    lost = threading.Event()

    def heartbeat():
        with closing(sqlite3.connect(path)) as writer:
            while not stop.wait(3):
                try:
                    with writer:
                        if not writer.execute("UPDATE collector SET beat=?,errors=? WHERE owner=?",
                                              (time.time(), engine.stats["errors"], owner)).rowcount:
                            lost.set()
                            return
                except sqlite3.Error:
                    lost.set()
                    return

    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    engine.lease_lost = lost
    engine.owner = owner
    final = "stopped"
    try:
        yield update
    except Exception:
        final = "failed"
        raise
    finally:
        stop.set()
        thread.join()
        update("failed" if lost.is_set() else final)
