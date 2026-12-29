"""Everything behind the Windows app that doesn't need a window.

Form validation, remembered settings, the background scan, table contents and
the map layout live here, so they can be tested without a display.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import queue
import re
import sys
import threading
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .classify import AP, HOST, INFRA, PHONE, classify
from .compare import compare_with, compare_with_previous, known_devices, load_topology, summary_lines  # noqa: F401 (used by gui)
from .model import Node, Topology
from .names import clean, config_dir, load_names, save_names, set_names  # noqa: F401 (used by gui)
from .report import HEALTH_TABLES, change_sentences, log_rows, port_error_rows, port_summary, run_folder, write_reports, write_switch_folders
from .scanner import UNLIMITED, ScanOptions, scan
from .snmp import SnmpCredentials
from .sweep import AUTO, parse_subnets

DEMO_HOST = "10.0.99.1"
MIN_PASSPHRASE = 8


class FormError(ValueError):
    """Something in the form needs fixing; the message is shown to the user."""


def documents_dir() -> Path:
    """The user's Documents folder, following OneDrive/group-policy redirection on Windows."""
    if sys.platform == "win32":
        import ctypes

        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value:
            return Path(buf.value)
    return Path.home() / "Documents"


@dataclass
class FormSettings:
    """The form fields that are remembered between runs. Never put a secret in here:
    community strings, passwords and passphrases are deliberately not saved."""

    hosts: str = ""
    method: str = "snmpv2c"
    snmp_user: str = ""
    auth_proto: str = "sha"
    priv_proto: str = "aes"
    ssh_device_type: str = "cisco_ios"
    ssh_user: str = ""
    crawl: bool = True
    include_hosts: bool = False
    collect_macs: bool = True
    collect_logs: bool = True
    collect_health: bool = True
    find_ips: bool = False
    subnets: str = ""
    watch_ports: str = ""
    max_devices: str = "50"
    snmp_port: str = "161"
    ssh_port: str = "22"
    timeout: str = "2"
    retries: str = "1"
    out_dir: str = ""


@dataclass
class Secrets:
    community: str = ""
    auth_key: str = ""
    priv_key: str = ""
    ssh_password: str = ""
    enable_secret: str = ""


def settings_path() -> Path:
    return config_dir() / "settings.json"


def load_settings(path: Path | None = None) -> FormSettings:
    """Remembered settings; anything missing or damaged falls back to its default."""
    settings = FormSettings()
    try:
        data = json.loads((path or settings_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if isinstance(data, dict):
        for f in fields(FormSettings):
            if isinstance(data.get(f.name), type(getattr(settings, f.name))):
                setattr(settings, f.name, data[f.name])
    settings.out_dir = settings.out_dir or str(documents_dir() / "switchscan")
    return settings


def save_settings(settings: FormSettings, path: Path | None = None) -> None:
    path = path or settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")


# --- form -> ScanOptions -----------------------------------------------------

def parse_hosts(text: str) -> list[str]:
    hosts = list(dict.fromkeys(h for h in re.split(r"[\s,;]+", text) if h))
    if not hosts:
        raise FormError("Enter the IP address or hostname of a switch.")
    for h in hosts:
        try:
            ipaddress.ip_address(h)
            continue
        except ValueError:
            pass
        if "/" in h:
            raise FormError(f"'{h}' isn't a switch address. Enter one switch (not a subnet or URL); "
                            "the others are found through CDP/LLDP.")
        if re.fullmatch(r"[\d.]+", h) or not re.fullmatch(r"[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?", h):
            raise FormError(f"'{h}' isn't a valid IP address or hostname.")
    return hosts


def _number(text: str, label: str, kind, low, high):
    try:
        value = kind(text.strip())
    except ValueError:
        value = None
    if value is None or not low <= value <= high:
        raise FormError(f"{label} must be a number from {low} to {high}.")
    return value


def _subnets(s: FormSettings) -> str:
    if not s.find_ips or not s.subnets.strip():
        return AUTO if s.find_ips else ""
    try:
        parse_subnets(s.subnets)
    except ValueError as exc:
        raise FormError(str(exc)) from exc
    return s.subnets


def build_options(s: FormSettings, secrets: Secrets) -> ScanOptions:
    """Turn the form into scan options, or raise FormError saying what to fix."""
    opts = ScanOptions(
        depth=UNLIMITED if s.crawl else 0,
        max_devices=_number(s.max_devices, "Maximum switches", int, 1, 5000),
        collect_macs=s.collect_macs, collect_logs=s.collect_logs,
        collect_health=s.collect_health, sweep=_subnets(s), watch_ports=s.watch_ports, include_hosts=s.include_hosts,
    )
    if s.method == "ssh":
        if not s.ssh_user.strip():
            raise FormError("Enter the SSH username.")
        if not secrets.ssh_password:
            raise FormError("Enter the SSH password.")
        opts.ssh_device_type, opts.ssh_user = s.ssh_device_type, s.ssh_user.strip()
        opts.ssh_password, opts.enable_secret = secrets.ssh_password, secrets.enable_secret
        opts.ssh_port = _number(s.ssh_port, "SSH port", int, 1, 65535)
        return opts

    opts.snmp_port = _number(s.snmp_port, "SNMP port", int, 1, 65535)
    opts.timeout = _number(s.timeout, "Timeout", float, 0.1, 120)
    opts.retries = _number(s.retries, "Retries", int, 0, 20)
    if s.method == "snmpv3":
        if not s.snmp_user.strip():
            raise FormError("Enter the SNMPv3 username.")
        auth = s.auth_proto
        priv = "none" if auth == "none" else s.priv_proto  # SNMPv3 has no privacy without auth
        for proto, key, label in ((auth, secrets.auth_key, "authentication"), (priv, secrets.priv_key, "privacy")):
            if proto != "none" and len(key) < MIN_PASSPHRASE:
                raise FormError(f"The SNMPv3 {label} passphrase must be at least {MIN_PASSPHRASE} characters.")
        opts.snmp = SnmpCredentials(
            version="3", user=s.snmp_user.strip(),
            auth_protocol=auth, auth_key=secrets.auth_key if auth != "none" else "",
            priv_protocol=priv, priv_key=secrets.priv_key if priv != "none" else "")
    else:
        opts.snmp = SnmpCredentials(version="1" if s.method == "snmpv1" else "2c",
                                    community=secrets.community or "public")
    return opts


def demo_options(include_hosts: bool = False) -> ScanOptions:
    from .demo import demo_walker_factory

    return ScanOptions(depth=UNLIMITED, include_hosts=include_hosts, walker_factory=demo_walker_factory())


# --- background scan ---------------------------------------------------------

@dataclass
class ScanResult:
    topo: Topology
    out_dir: Path | None = None  # None: nothing was saved
    save_error: str = ""


class ScanJob:
    """Runs one scan on its own thread and reports through ``events``.

    Events are ``("log", text)`` and then exactly one of ``("done", ScanResult)``,
    ``("cancelled", None)`` or ``("error", text)``.
    """

    def __init__(self, hosts: list[str], opts: ScanOptions, out_base: Path, name: str = ""):
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.hosts, self.opts, self.out_base, self.name = hosts, opts, out_base, name.strip()
        opts.progress = lambda msg: self.events.put(("log", msg))
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None
        self._cancelled = False
        self.thread = threading.Thread(target=self._run, name="switchscan", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def cancel(self) -> None:
        """Stop the scan. An SSH session that is already open finishes by itself in the background."""
        with self._lock:
            self._cancelled = True
            if self._loop and self._task and not self._loop.is_closed():
                self._loop.call_soon_threadsafe(self._task.cancel)

    async def _scan(self) -> Topology | None:
        with self._lock:
            self._loop, self._task = asyncio.get_running_loop(), asyncio.current_task()
            if self._cancelled:
                self._task.cancel()
        try:
            return await scan(self.hosts, self.opts)
        except asyncio.CancelledError:
            # Reported from here because asyncio.run() then waits for open SSH sessions to end.
            self.events.put(("cancelled", None))
            return None

    def _run(self) -> None:
        try:
            topo = asyncio.run(self._scan())
            if topo is None:
                return
            result = ScanResult(topo)
            if topo.devices:
                self.events.put(("log", "\nsaving ..."))
                try:
                    result.out_dir = save_run(topo, self.out_base, self.name)
                except OSError as exc:
                    result.save_error = str(exc)
                for line in summary_lines(topo):
                    self.events.put(("log", line))
            self.events.put(("done", result))
        except asyncio.CancelledError:  # Stop was pressed just as the scan finished
            self.events.put(("cancelled", None))
        except Exception as exc:
            self.events.put(("error", str(exc) or exc.__class__.__name__))


def save_run(topo: Topology, out_base: Path, name: str = "") -> Path:
    """Save a scan the way the command line does: ``out_base/<name>/<date_time>/``."""
    out_dir = run_folder(out_base, name or topo.devices[0].id)
    set_names(topo, load_names())
    compare_with_previous(topo, out_dir)
    write_reports(topo, out_dir)
    write_switch_folders(topo, out_dir)
    return out_dir


# --- tables ------------------------------------------------------------------

TABLES: dict[str, list[str]] = {
    "Changes": ["Switch", "Level", "Kind", "What changed"],
    "Switches": ["Switch", "Address", "Ports up", "Ports", "Neighbors", "MACs", "VLANs", "Uptime",
                 "Serial number", "Location", "Description"],
    "Ports": ["Switch", "Port", "Description", "Admin", "Status", "Mbps", "Duplex", "VLAN", "Neighbor", "Devices", "MACs", "IPs"],
    "Port errors": ["Switch", "Port", "Description", "Status", "Err-disabled", "Input errors", "CRC",
                    "Output errors", "Input discards", "Output discards"],
    "Switch logs": ["Switch", "Time", "Severity", "Code", "Port", "Message", "Switch's own time", "Notes"],
    **{title: ["Switch", *columns] for title, (_, columns, _) in HEALTH_TABLES.items()},
    "Links": ["Device A", "Port A", "Device B", "Port B", "Seen by"],
    "Neighbors": ["Switch", "Port", "Protocol", "Neighbor", "Neighbor port", "Address", "Platform", "Capabilities"],
    "MAC table": ["Switch", "Port", "VLAN", "Name", "MAC", "IP", "Status"],
    "ARP": ["Switch", "IP", "MAC", "Interface"],
    "VLANs": ["Switch", "VLAN", "Name"],
    "End devices": ["Name", "MAC", "IP", "VLAN", "Switch", "Port", "Location", "Behind"],
    "Problems": ["Switch", "Type", "Message"],
}


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0] if text.strip() else ""


def format_uptime(seconds: int | None) -> str:
    if seconds is None:
        return ""
    return f"{seconds // 86400}d {seconds // 3600 % 24:02}h {seconds // 60 % 60:02}m"


def table_rows(topo: Topology, table: str) -> list[tuple[str, ...]]:
    devs = topo.devices
    if table == "Changes":
        rows = change_sentences(topo)
    elif table == "Switches":
        rows = [(d.id, d.host, sum(i.oper_status == "up" for i in d.interfaces), len(d.interfaces),
                 len(d.neighbors), len(d.mac_table), len(d.vlans), format_uptime(d.uptime_seconds),
                 d.serial, d.location, _first_line(d.sys_descr))
                for d in devs]
    elif table == "Ports":
        rows = [(d.id, p["port"], p["description"], p["admin"], p["oper"], p["speed_mbps"],
                 p["duplex"], p["vlan"], p["neighbors"], p["devices"], p["mac_count"], p["ips"])
                for d in devs for p in port_summary(d, topo.names)]
    elif table == "Port errors":
        rows = [(d.id, *r) for d in devs for r in port_error_rows(d)]
    elif table == "Switch logs":
        rows = [(d.id, *r) for d in devs for r in log_rows(d)]
    elif table in HEALTH_TABLES:
        rows = [(d.id, *r) for d in devs for r in HEALTH_TABLES[table][2](d)]
    elif table == "Links":
        rows = [(l.a, l.a_port, l.b, l.b_port, " + ".join(l.protocols)) for l in topo.links]
    elif table == "Neighbors":
        rows = [(d.id, n.local_port, n.protocol, n.remote_name or n.remote_chassis_id, n.remote_port,
                 n.remote_mgmt_ip, _first_line(n.remote_platform or n.remote_description),
                 ", ".join(n.capabilities)) for d in devs for n in d.neighbors]
    elif table == "MAC table":
        rows = [(d.id, m.port, m.vlan, topo.names.get(m.mac), m.mac, m.ip, m.status) for d in devs for m in d.mac_table]
    elif table == "ARP":
        rows = [(d.id, a.ip, a.mac, a.interface) for d in devs for a in d.arp]
    elif table == "VLANs":
        rows = [(d.id, v.id, v.name) for d in devs for v in d.vlans]
    elif table == "End devices":
        rows = [(topo.names.get(e.mac), e.mac, e.ip, e.vlan, e.switch, e.port, "on this port" if e.edge else "beyond scan", e.neighbor)
                for e in topo.endpoints]
    elif table == "Problems":
        rows = []
        for f in topo.failures:
            skipped = f["error"].startswith("not scanned: ")
            rows.append((f["host"], "Skipped" if skipped else "Failed", f["error"].removeprefix("not scanned: ")))
        rows += [(d.id, "Warning", e) for d in devs for e in d.errors]
        rows += [(d.id, "Notice", n) for d in devs for n in d.notices]
    else:
        raise KeyError(table)
    return [tuple("" if v is None else str(v) for v in row) for row in rows]


def sort_key(text: str) -> list:
    """Natural order: 'Gi1/0/9' before 'Gi1/0/10'. Blank cells sort first."""
    return [int(p) if i % 2 else p.lower() for i, p in enumerate(re.split(r"(\d+)", text))]


def node_category(node: Node) -> str:
    """scanned, switch (seen but not scanned), ap, phone or host: decides the map colour."""
    if node.kind in ("scanned", "host"):
        return node.kind
    return {INFRA: "switch", AP: "ap", PHONE: "phone", HOST: "host"}[
        classify(node.capabilities, node.platform, "", node.label)]


# --- map layout --------------------------------------------------------------

CELL_W, ROW_H, LEAF_H, GAP = 166, 170, 72, 30


def layout(topo: Topology) -> dict[str, tuple[float, float]]:
    """Place nodes as a top-down tree with the best-connected switch at the top.

    Devices with a single link are packed in a block under their switch, so a
    switch with 48 PCs doesn't stretch the map. Redundant links don't move
    anything; they are drawn between the positions found here.
    """
    adjacent: dict[str, dict[str, None]] = {n.id: {} for n in topo.nodes}
    for l in topo.links:
        if l.a != l.b and l.a in adjacent and l.b in adjacent:
            adjacent[l.a][l.b] = adjacent[l.b][l.a] = None
    scanned = {n.id for n in topo.nodes if n.kind == "scanned"}

    def importance(node_id: str) -> tuple:
        peers = adjacent[node_id]
        return (node_id in scanned, sum(p in scanned for p in peers), len(peers))

    positions: dict[str, tuple[float, float]] = {}
    seen: set[str] = set()
    x_offset = 0.0
    for root in sorted(adjacent, key=importance, reverse=True):
        if root in seen:
            continue
        seen.add(root)
        order, branches, leaves = [root], {}, {}
        for node in order:  # breadth first; ``order`` grows while we go
            new = [p for p in adjacent[node] if p not in seen]
            seen.update(new)
            leaves[node] = [p for p in new if len(adjacent[p]) == 1 and p not in scanned]
            branches[node] = [p for p in new if p not in leaves[node]]
            order += branches[node]

        columns = {n: max(1, min(len(leaves[n]), max(3, math.ceil(math.sqrt(len(leaves[n]) * 0.6)))))
                   for n in order}
        width: dict[str, float] = {}
        for node in reversed(order):
            parts = [width[b] for b in branches[node]]
            if leaves[node]:
                parts.append(columns[node] * CELL_W)
            width[node] = max(CELL_W, sum(parts) + GAP * max(0, len(parts) - 1))

        left = {root: (x_offset, 0.0)}
        for node in order:
            x, y = left[node]
            positions[node] = (x + width[node] / 2, y)
            content = sum(width[b] for b in branches[node]) + GAP * max(0, len(branches[node]) - 1)
            if leaves[node]:
                content += columns[node] * CELL_W + (GAP if branches[node] else 0)
            x += (width[node] - content) / 2
            for b in branches[node]:
                left[b] = (x, y + ROW_H)
                x += width[b] + GAP
            for i, leaf in enumerate(leaves[node]):
                row, col = divmod(i, columns[node])
                in_row = min(columns[node], len(leaves[node]) - row * columns[node])
                indent = (columns[node] - in_row) * CELL_W / 2
                positions[leaf] = (x + indent + (col + 0.5) * CELL_W, y + ROW_H + row * LEAF_H)
        x_offset += width[root] + GAP * 2

    # A wide network would be a thin strip on screen: spread its levels out vertically
    if positions:
        height = max(y for _, y in positions.values()) or 1
        stretch = max(1.0, min(3.0, x_offset / 2 / height))
        positions = {n: (x, y * stretch) for n, (x, y) in positions.items()}
    return positions
