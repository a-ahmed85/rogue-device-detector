"""Command-line interface.

    rdd init                 create the database + allowlist
    rdd interfaces           list network interfaces Scapy can use
    rdd scan                 ARP-sweep the subnet and flag unknown devices
    rdd devices [--unknown]  show the stored device inventory
    rdd scans                show scan history
    rdd approve MAC          add a device to the allowlist
    rdd revoke MAC           remove a device from the allowlist
    rdd monitor              passive sniffing -> real-time spoofing/rogue alerts
    rdd monitor --pcap F     replay a capture file through the detectors
    rdd alerts               show stored alerts
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import time
from datetime import datetime
from functools import partial

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from rdd import __version__
from rdd.config import ConfigError, load_config, validate_subnet
from rdd.core import run_scan
from rdd.db import (
    SEVERITY_ORDER,
    alert_counts,
    connect,
    get_device,
    list_alerts,
    list_devices,
    list_scans,
)
from rdd.detectors import DetectionEngine
from rdd.events import ArpEvent
from rdd.monitor.status import session, require_mode
from rdd.inventory import Allowlist
from rdd.inventory.service import change_trust
from rdd.scanner import ScannerError, arp_sweep, normalize_mac, resolve_hostnames
from rdd.scanner.arp import list_interfaces, pick_interface

SEVERITY_STYLE = {
    "info": "dim", "low": "cyan", "medium": "yellow", "high": "bold red", "critical": "bold white on red",
}

console = Console()
err = Console(stderr=True)


def _status_cell(authorized: bool) -> str:
    return "[bold green]AUTHORIZED[/]" if authorized else "[bold red]UNKNOWN[/]"


def _fmt_time(iso: str | None) -> str:
    return (iso or "").replace("T", " ").replace("+00:00", "Z")


class Ctx:
    def __init__(self, config_path: str):
        try:
            self.cfg = load_config(config_path)
        except ConfigError as e:
            raise click.ClickException(str(e))
        self.config_path = config_path

    def conn(self):
        return connect(self.cfg.database)

    def allowlist(self) -> Allowlist:
        return Allowlist(self.cfg.allowlist)


@click.group()
@click.version_option(__version__, prog_name="rdd")
@click.option("--config", "-c", "config_path",
              default=lambda: os.environ.get("RDD_CONFIG", "config.yaml"),
              show_default="config.yaml or $RDD_CONFIG",
              help="Path to config.yaml.")
@click.pass_context
def cli(ctx: click.Context, config_path: str):
    """Rogue Device Detector - find unauthorized devices on your network."""
    ctx.obj = Ctx(config_path)


@cli.command()
@click.pass_obj
def init(obj: Ctx):
    """Create the SQLite database and an empty allowlist if missing."""
    obj.conn().close()
    al = obj.allowlist()
    if not obj.cfg.allowlist.exists():
        al.save()
    console.print(f"[green]Database:[/]  {obj.cfg.database}")
    console.print(f"[green]Allowlist:[/] {obj.cfg.allowlist} ({len(al)} devices)")


@cli.command()
def interfaces():
    """List network interfaces Scapy can send on."""
    try:
        ifaces = list_interfaces()
    except ScannerError as e:
        raise click.ClickException(str(e))
    t = Table(title="Interfaces")
    for col in ("Name", "Description", "IP", "MAC"):
        t.add_column(col)
    for i in ifaces:
        t.add_row(i["name"], i["description"], i["ip"], i["mac"])
    console.print(t)


@cli.command()
@click.option("--subnet", "-s", help="CIDR to sweep (overrides config), e.g. 192.168.56.0/24")
@click.option("--iface", "-i", help="Interface name (overrides config).")
@click.option("--timeout", "-t", type=float, help="Seconds to wait for replies.")
@click.option("--no-resolve", is_flag=True, help="Skip reverse-DNS lookups.")
@click.option("--json", "as_json", is_flag=True, help="Print the report as JSON.")
@click.option("--fail-on-unknown", is_flag=True, help="Exit with code 2 if any unknown device is found.")
@click.pass_obj
def scan(obj: Ctx, subnet, iface, timeout, no_resolve, as_json, fail_on_unknown):
    """ARP-sweep the subnet, compare against the allowlist, and store results."""
    cfg = obj.cfg
    try:
        subnet = validate_subnet(subnet) if subnet else cfg.subnet
    except ConfigError as e:
        raise click.BadParameter(str(e), param_hint="--subnet")
    iface = iface or cfg.interface
    timeout = timeout if timeout is not None else cfg.timeout
    resolve = cfg.resolve_hostnames and not no_resolve

    allowlist = obj.allowlist()
    conn = obj.conn()

    discover = partial(arp_sweep, subnet, iface=iface, timeout=timeout, retry=cfg.retry)
    try:
        require_mode(conn, False)
        if as_json:
            report = run_scan(conn, allowlist, subnet=subnet, interface=iface,
                              discover=discover, resolver=resolve_hostnames if resolve else None)
        else:
            with console.status(f"Sweeping [bold]{subnet}[/] via ARP..."):
                report = run_scan(conn, allowlist, subnet=subnet, interface=iface,
                                  discover=discover, resolver=resolve_hostnames if resolve else None)
        alerts = _analyze_scan(conn, allowlist, report, dataclasses.replace(cfg.detection, subnet=subnet))
    except ScannerError as e:
        raise click.ClickException(str(e))
    finally:
        conn.close()

    if as_json:
        out = report.to_dict()
        out["alerts"] = [{"type": a.type, "severity": a.severity, "message": a.message} for a in alerts]
        click.echo(json.dumps(out, indent=2))
    else:
        _print_report(report, allowlist_size=len(allowlist))
        if alerts:
            console.print(f"[bold red]{len(alerts)} alert(s) raised[/] - see [bold]rdd alerts[/]")
            for a in alerts:
                _print_alert(a, time.time())

    if fail_on_unknown and report.unknown_count:
        sys.exit(2)


def _analyze_scan(conn, allowlist, report, settings) -> list:
    """Feed scan results through the same detectors the passive monitor uses.

    Each ARP reply is an IP->MAC binding, so an active sweep can also catch IP
    conflicts and one MAC answering for several IPs. The scan has already
    updated the inventory, so the engine doesn't write sightings again.
    """
    engine = DetectionEngine(conn, allowlist, settings, update_inventory=False)
    now = time.time()
    fired = []
    for d in report.devices:
        event = ArpEvent(ts=now, op=2, eth_src=None, sender_mac=d.mac,
                         sender_ip=d.ip, source="scan")
        fired.extend(engine.process(event, is_new=d.is_new))
    return fired


def _print_alert(alert, ts: float) -> None:
    from rich.markup import escape
    style = SEVERITY_STYLE.get(alert.severity, "")
    when = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
    console.print(f"[dim]{when}[/] [{style}]{alert.severity.upper():<8}[/] "
                  f"[bold]{alert.type:<22}[/] {escape(alert.message)}")


def _print_report(report, allowlist_size: int):
    t = Table(title=f"Scan #{report.scan_id} - {report.subnet}", header_style="bold cyan")
    t.add_column("Status")
    t.add_column("IP")
    t.add_column("MAC")
    t.add_column("Vendor")
    t.add_column("Hostname")
    t.add_column("Name")
    t.add_column("Notes", style="yellow")
    for d in report.devices:
        t.add_row(
            _status_cell(d.authorized), d.ip, d.mac, d.vendor or "-",
            d.hostname or "-", d.name or "-", ", ".join(d.notes),
        )
    console.print(t)

    if report.unknown_count:
        style, verdict = "red", f"{report.unknown_count} UNKNOWN device(s) - possible rogue"
    elif report.devices:
        style, verdict = "green", "All devices authorized"
    else:
        style, verdict = "yellow", "No devices answered (check subnet/interface/permissions)"

    summary = (
        f"[bold]{verdict}[/]\n"
        f"Total: {len(report.devices)}   Authorized: {report.authorized_count}   "
        f"Unknown: {report.unknown_count}   New: {report.new_count}\n"
        f"Duration: {report.duration_sec}s   Allowlist size: {allowlist_size}"
    )
    console.print(Panel(summary, border_style=style, title="Summary"))
    if report.unknown_count:
        console.print("[dim]Approve a known device with:  rdd approve <MAC> --name \"label\"[/]")


@cli.command()
@click.option("--unknown", "unknown_only", is_flag=True, help="Only show unauthorized devices.")
@click.option("--json", "as_json", is_flag=True)
@click.pass_obj
def devices(obj: Ctx, unknown_only, as_json):
    """Show the stored device inventory."""
    conn = obj.conn()
    rows = list_devices(conn, unknown_only=unknown_only)
    conn.close()
    if as_json:
        click.echo(json.dumps([dict(r) for r in rows], indent=2))
        return
    t = Table(title="Device inventory" + (" (unknown only)" if unknown_only else ""),
              header_style="bold cyan")
    for col in ("Status", "IP", "MAC", "Vendor", "Hostname", "Name", "First seen", "Last seen", "Seen"):
        t.add_column(col)
    for r in rows:
        t.add_row(
            _status_cell(bool(r["authorized"])), r["ip"], r["mac"], r["vendor"] or "-",
            r["hostname"] or "-", r["name"] or "-", _fmt_time(r["first_seen"]),
            _fmt_time(r["last_seen"]), str(r["seen_count"]),
        )
    console.print(t)
    console.print(f"[dim]{len(rows)} device(s)[/]")


@cli.command()
@click.option("--limit", "-n", default=20, show_default=True)
@click.pass_obj
def scans(obj: Ctx, limit):
    """Show recent scan history."""
    conn = obj.conn()
    rows = list_scans(conn, limit=limit)
    conn.close()
    t = Table(title="Scan history", header_style="bold cyan")
    for col in ("#", "Started (UTC)", "Subnet", "Duration", "Devices", "Unknown", "New"):
        t.add_column(col)
    for r in rows:
        unknown = f"[red]{r['unknown_found']}[/]" if r["unknown_found"] else "0"
        t.add_row(str(r["id"]), _fmt_time(r["started_at"]), r["subnet"],
                  f"{r['duration_sec']}s", str(r["devices_found"]), unknown, str(r["new_found"]))
    console.print(t)


def _mac_arg(ctx, param, value):
    try:
        return normalize_mac(value)
    except ValueError as e:
        raise click.BadParameter(str(e))


@cli.command()
@click.argument("mac", callback=_mac_arg)
@click.option("--name", "-n", help="Friendly label (defaults to hostname or MAC).")
@click.option("--ip", help="Expected IP; scans will note if the device appears elsewhere.")
@click.pass_obj
def approve(obj: Ctx, mac, name, ip):
    """Mark a device as authorized (adds it to the allowlist)."""
    conn = obj.conn()
    row = get_device(conn, mac)
    label = name or (row["hostname"] if row and row["hostname"] else None) or mac
    try:
        change_trust(conn, obj.cfg.allowlist, mac, label, ip)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc
    in_db = row is not None
    conn.close()
    console.print(f"[green]Approved[/] {mac} as [bold]{label}[/]"
                  + ("" if in_db else " [dim](not seen in a scan yet)[/]"))


@cli.command()
@click.argument("mac", callback=_mac_arg)
@click.pass_obj
def revoke(obj: Ctx, mac):
    """Remove a device from the allowlist (it will be flagged UNKNOWN again)."""
    conn = obj.conn()
    removed = change_trust(conn, obj.cfg.allowlist, mac, revoke=True)
    conn.close()
    if removed:
        console.print(f"[yellow]Revoked[/] {mac}")
    else:
        console.print(f"[dim]{mac} was not on the allowlist[/]")


@cli.command()
@click.option("--iface", "-i", help="Interface to sniff (default: config, else the adapter in the subnet).")
@click.option("--pcap", type=click.Path(exists=True, dir_okay=False),
              help="Replay a capture file instead of sniffing live.")
@click.option("--duration", "-d", type=float, help="Stop after N seconds (live mode).")
@click.option("--min-severity", type=click.Choice(SEVERITY_ORDER), default="low", show_default=True,
              help="Only print alerts at or above this severity (all are still stored).")
@click.pass_obj
def monitor(obj: Ctx, iface, pcap, duration, min_severity):
    """Passively sniff ARP/DHCP/DNS and raise real-time rogue-device and spoofing alerts."""
    cfg = obj.cfg
    allowlist = obj.allowlist()
    conn = obj.conn()
    floor = SEVERITY_ORDER.index(min_severity)

    def show(alert, ts):
        if SEVERITY_ORDER.index(alert.severity) >= floor:
            _print_alert(alert, ts)

    engine = DetectionEngine(conn, allowlist, cfg.detection, on_alert=show,
                             persistent_dedupe=pcap is None)

    if pcap:
        source = f"pcap [bold]{pcap}[/]"
        target_iface = None
    else:
        target_iface = iface or cfg.interface or pick_interface(cfg.subnet)
        name = getattr(target_iface, "name", target_iface) or "default interface"
        source = f"[bold]{name}[/] ({cfg.subnet})"

    console.print(Panel(
        f"Monitoring {source}\n"
        f"Detectors: unknown devices, new-device bursts, ARP/IP spoofing, rogue DHCP, DNS spoofing\n"
        f"Allowlist: {len(allowlist)} device(s)   Gateway: {cfg.detection.gateway_ip or 'not set'}"
        + ("" if pcap else "\n[dim]Ctrl+C to stop[/]"),
        title="rdd monitor", border_style="cyan",
    ))

    started = time.monotonic()
    try:
        from rdd.monitor import run_monitor
        with session(conn, cfg.database, "Replay" if pcap else "Live", engine) as update:
            run_monitor(engine, iface=target_iface, pcap=pcap, duration=duration,
                        on_started=lambda: update("running"),
                        on_error=lambda e: err.print("Malformed packet ignored", markup=False))
    except ScannerError as e:
        raise click.ClickException(str(e))
    except KeyboardInterrupt:
        pass
    finally:
        conn.close()

    s = engine.stats
    alerts_total = sum(v for k, v in s.items() if k.startswith("alert:"))
    by_sev = "  ".join(f"{sev}: {s[f'alert:{sev}']}" for sev in reversed(SEVERITY_ORDER) if s[f"alert:{sev}"])
    console.print(Panel(
        f"Events: {s['events']} (ARP {s['ArpEvent']}, DHCP {s['DhcpEvent']}, DNS {s['DnsResponseEvent']})   "
        f"New devices: {s['new_devices']}   Errors: {s['errors']}\n"
        f"Alerts: {alerts_total}   {by_sev}   (suppressed duplicates: {s['suppressed']})\n"
        f"Ran {time.monotonic() - started:.1f}s",
        title="Monitor summary", border_style="red" if alerts_total else "green",
    ))


@cli.command()
@click.option("--limit", "-n", default=50, show_default=True)
@click.option("--min-severity", type=click.Choice(SEVERITY_ORDER), help="Minimum severity.")
@click.option("--type", "alert_type", help="Only this alert type, e.g. ip_conflict.")
@click.option("--json", "as_json", is_flag=True)
@click.pass_obj
def alerts(obj: Ctx, limit, min_severity, alert_type, as_json):
    """Show stored alerts, newest first."""
    conn = obj.conn()
    rows = list_alerts(conn, limit=limit, min_severity=min_severity, type=alert_type)
    counts = alert_counts(conn)
    conn.close()

    if as_json:
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d["details"] or "{}")
            out.append(d)
        click.echo(json.dumps(out, indent=2))
        return

    t = Table(title="Alerts (newest first)", header_style="bold cyan")
    for col in ("#", "Time (UTC)", "Severity", "Type", "Source MAC", "Source IP", "Message"):
        t.add_column(col)
    for r in rows:
        style = SEVERITY_STYLE.get(r["severity"], "")
        message = json.loads(r["details"] or "{}").get("message", "")
        t.add_row(str(r["id"]), _fmt_time(r["created_at"]), f"[{style}]{r['severity'].upper()}[/]",
                  r["type"], r["src_mac"] or "-", r["src_ip"] or "-", message)
    console.print(t)
    totals = "  ".join(f"{sev}: {counts[sev]}" for sev in reversed(SEVERITY_ORDER) if counts.get(sev))
    console.print(f"[dim]Showing {len(rows)}. All-time totals: {totals or 'none'}[/]")


@cli.command("prune-events")
@click.option("--days", type=click.IntRange(1, 36500), required=True)
@click.confirmation_option(prompt="Delete older event metadata?")
@click.pass_obj
def prune_events(obj, days):
    """Remove event metadata older than DAYS, preserving alerts and scans."""
    from contextlib import closing
    with closing(obj.conn()) as conn, conn:
        from rdd.db.investigation import prune
        click.echo(f"Removed {prune(conn, days, True)} events")


@cli.command()
@click.option("--apply", is_flag=True, help="Delete eligible events. Default is a preview.")
@click.pass_obj
def retention(obj, apply):
    """Preview or enforce configured event retention, respecting open cases."""
    from contextlib import closing
    from rdd.db.investigation import prune
    days = obj.cfg.retention_days
    if not days:
        click.echo("Retention disabled")
        return
    with closing(obj.conn()) as conn, conn:
        count = prune(conn, days, apply)
    click.echo(f"{count} events {'removed' if apply else 'eligible'} under {days}-day policy")


@cli.command()
@click.option("--host", default="127.0.0.1")
@click.option("--start-paused", is_flag=True, help="Start the simulator paused.")
@click.option("--simulate", is_flag=True, help="Stream synthetic observations into a seeded demo.")
@click.option("--port", default=8080, type=click.IntRange(1, 65535))
@click.pass_obj
def dashboard(obj, host, port, simulate, start_paused):
    """Serve the operator dashboard using RDD_TOKEN."""
    from waitress import serve
    from rdd.web import create_app
    try:
        from rdd.monitor.simulation import Simulation
        if start_paused and not simulate:
            raise click.UsageError('--start-paused requires --simulate')
        simulation = Simulation(obj.cfg) if simulate else None
        app = create_app(obj.cfg, os.getenv("RDD_TOKEN"), simulation)
        if simulation:
            simulation.start(paused=start_paused)
    except (ScannerError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    try:
        serve(app, host=host, port=port)
    finally:
        if simulation:
            simulation.close()


@cli.command()
@click.pass_obj
def demo(obj):
    """Seed an empty demo database with synthetic ARP events."""
    from contextlib import closing
    from rdd.demo import seed
    with closing(obj.conn()) as conn:
        try:
            seed(conn, obj.cfg)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc


def main():
    cli()


if __name__ == "__main__":
    main()
