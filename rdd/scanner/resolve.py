"""Reverse-DNS lookups, run in parallel with an overall time budget."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, wait


def _lookup(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def resolve_hostnames(ips: list[str], budget: float = 3.0, workers: int = 32) -> dict[str, str | None]:
    """Map each IP to a hostname (or None). Lookups still running after `budget` seconds are given up on."""
    if not ips:
        return {}
    pool = ThreadPoolExecutor(max_workers=min(workers, len(ips)))
    futures = {pool.submit(_lookup, ip): ip for ip in ips}
    done, _pending = wait(futures, timeout=budget)
    pool.shutdown(wait=False, cancel_futures=True)
    result: dict[str, str | None] = {ip: None for ip in ips}
    for fut in done:
        result[futures[fut]] = fut.result()
    return result
