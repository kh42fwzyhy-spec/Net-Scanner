"""What changed between two scans of the same network.

Only things both scans actually read are compared, so a scan without MAC tables or
hardware health, or one from an older version, doesn't look like everything vanished.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from .health import COUNTERS
from .model import Change, Device, Topology
from .topology import locate_endpoints
from .util import natural_key, norm_hostname, norm_ifname

REBOOT_SLACK = timedelta(minutes=10)
PORT_FIELDS = {"oper_status": "status", "admin_status": "admin status", "speed_mbps": "speed (Mbps)",
               "duplex": "duplex", "vlan": "VLAN", "alias": "description"}


def load_topology(path: Path) -> Topology:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"not a switchscan topology file ({exc})") from exc
    return Topology.from_dict(data)


def previous_scan(out_dir: Path) -> Topology | None:
    """The newest readable scan saved before ``out_dir`` under the same name."""
    try:
        earlier = [p for p in out_dir.parent.iterdir() if natural_key(p.name) < natural_key(out_dir.name)]
    except OSError:
        return None
    for folder in sorted(earlier, key=lambda p: natural_key(p.name), reverse=True):
        try:
            topo = load_topology(folder / "topology.json")
        except (OSError, ValueError):
            continue
        if topo.devices:
            return topo
    return None


def local_time(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def compare_with(topo: Topology, old: Topology | None) -> None:
    """Record the changes since ``old`` in ``topo``, and list them in its scan log."""
    if old is None or not topo.devices:
        return
    topo.compared_with, topo.changes = old.scanned_at, compare(old, topo)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    topo.scan_log += [f"{stamp}  {line}" for line in summary_lines(topo)]


def summary_lines(topo: Topology) -> list[str]:
    if not topo.compared_with:
        return []
    since = local_time(topo.compared_with)
    if not topo.changes:
        return [f"no changes since the scan of {since}"]
    return [f"{len(topo.changes)} change(s) since the scan of {since}:", *(f"  {describe(c)}" for c in topo.changes)]


def describe(c: Change) -> str:
    text = f"{c.switch}: {c.item} {c.change}"
    if c.before and c.after:
        return f"{text}: {c.before} -> {c.after}"
    return text + (f": {c.after or c.before}" if c.after or c.before else "")


def compare(old: Topology, new: Topology) -> list[Change]:
    before, after = ({norm_hostname(d.id): d for d in t.devices} for t in (old, new))
    failed = {f["host"]: f["error"] for f in new.failures}
    changes: list[Change] = []
    for key, d in before.items():
        if key not in after:
            why = failed.get(d.host, "")
            changes.append(Change(d.id, "Switch", d.host, "could not be scanned this time" if why else "not found this time",
                                  after=why))
    changes += [Change(d.id, "Switch", d.host, "is new") for key, d in after.items() if key not in before]
    for key, d in after.items():
        if key in before:
            changes += _device(before[key], d, _elapsed(old, new))
    changes += _macs(old, new, before.keys() & after.keys())
    return changes


def _elapsed(old: Topology, new: Topology) -> timedelta | None:
    try:
        return datetime.fromisoformat(new.scanned_at) - datetime.fromisoformat(old.scanned_at)
    except (ValueError, TypeError):
        return None


def _set_changes(d: Device, kind: str, old: Iterable[str], new: Iterable[str], added: str, removed: str) -> list[Change]:
    old, new = set(old), set(new)
    return [Change(d.id, kind, x, added) for x in sorted(new - old, key=natural_key)] + \
           [Change(d.id, kind, x, removed) for x in sorted(old - new, key=natural_key)]


def _device(old: Device, new: Device, elapsed: timedelta | None) -> list[Change]:
    out: list[Change] = []

    def changed(kind: str, item: str, what: str, a, b) -> None:
        if a not in (None, "") and b not in (None, "") and a != b:
            out.append(Change(new.id, kind, item, what, str(a), str(b)))

    rebooted = False
    if old.uptime_seconds is not None and new.uptime_seconds is not None and elapsed is not None:
        expected = timedelta(seconds=old.uptime_seconds) + elapsed
        rebooted = timedelta(seconds=new.uptime_seconds) < expected - REBOOT_SLACK
        if rebooted:
            hours, minutes = divmod(new.uptime_seconds // 60, 60)
            out.append(Change(new.id, "Switch", new.host, "restarted", after=f"up for {hours}h {minutes:02}m"))
    same_method = old.collected_via == new.collected_via  # SNMP and SSH word and list some things differently
    if same_method:
        changed("Switch", "software", "changed", old.sys_descr, new.sys_descr)
    changed("Switch", "management address", "changed", old.host, new.host)

    ports = {norm_ifname(i.name): i for i in old.interfaces}
    for port in new.interfaces:
        was = ports.get(norm_ifname(port.name))
        if was is None:
            continue
        for name, label in PORT_FIELDS.items():
            a, b = getattr(was, name), getattr(port, name)
            if name != "duplex" or a.split(" ")[0] != b.split(" ")[0]:  # "full" is "full (auto)"
                changed("Port", port.name, f"{label} changed", a, b)
        # A description that was added or removed; blank only counts if the port was described before
        if bool(was.alias) != bool(port.alias):
            out.append(Change(new.id, "Port", port.name, "description " + ("added" if port.alias else "removed"),
                              was.alias, port.alias))
        if was.err_disabled != port.err_disabled:
            out.append(Change(new.id, "Port", port.name, "is now err-disabled" if port.err_disabled
                              else "is no longer err-disabled"))
        for name in ("in_errors", "crc_errors", "out_errors"):
            a, b = getattr(was, name), getattr(port, name)
            if a is not None and b is not None and b > a:
                out.append(Change(new.id, "Port errors", port.name, f"{COUNTERS[name]} went up", str(a), str(b)))
    if same_method and ports and new.interfaces:
        out += _set_changes(new, "Port", [i.name for i in old.interfaces], [i.name for i in new.interfaces],
                            "is new", "is gone")

    def neighbors(d: Device) -> set[str]:
        ports = {norm_ifname(i.name): i.name for i in d.interfaces}
        return {f"{n.remote_name.split('.')[0] or n.remote_chassis_id}"
                f" on {ports.get(norm_ifname(n.local_port), n.local_port)}" for n in d.neighbors}

    out += _set_changes(new, "Neighbor", neighbors(old), neighbors(new), "appeared", "is gone")
    if old.vlans and new.vlans:
        out += _set_changes(new, "VLAN", (f"{v.id} {v.name}".strip() for v in old.vlans),
                            (f"{v.id} {v.name}".strip() for v in new.vlans), "was added", "was removed")

    if old.environment and new.environment:
        status = {r.item: r.status for r in old.environment}
        for r in new.environment:
            was_status = status.get(r.item, "")
            if not set(was_status.split(", ")) <= set(r.status.split(", ")):  # older scans split "OK, GREEN" in two
                changed("Environment", r.item, "status changed", was_status, r.status)
    poe = {p.port: p for p in old.poe}
    for p in new.poe:
        if p.port in poe:
            changed("PoE", p.port, "power changed", poe[p.port].oper, p.oper)
    trees = {s.instance: s for s in old.spanning_tree}
    for s in new.spanning_tree:
        was = trees.get(s.instance)
        if was is None:
            continue
        changed("Spanning tree", s.instance, "root changed", was.root, s.root)
        if not rebooted and None not in (was.topology_changes, s.topology_changes) \
                and s.topology_changes > was.topology_changes:
            out.append(Change(new.id, "Spanning tree", s.instance, "topology changes went up",
                              str(was.topology_changes), str(s.topology_changes)))
        out += _set_changes(new, "Spanning tree", (f"{p} in {s.instance}" for p in was.blocked_ports),
                            (f"{p} in {s.instance}" for p in s.blocked_ports), "is now blocked", "is no longer blocked")
    if old.inventory and new.inventory:
        out += _set_changes(new, "Inventory", (f"{i.model} {i.serial}".strip() for i in old.inventory),
                            (f"{i.model} {i.serial}".strip() for i in new.inventory), "was added", "was removed")
    return out


def _macs(old: Topology, new: Topology, common) -> list[Change]:
    """Devices that appeared, left or moved, each reported once however many switches saw it."""
    def located(topo: Topology):
        with_macs = {norm_hostname(d.id) for d in topo.devices if d.mac_table}
        alias = {k.lower(): d.id for d in topo.devices for k in (d.chassis_id, norm_hostname(d.sys_name)) if k}
        return {e.mac: e for e in locate_endpoints(topo.devices, alias)}, with_macs

    before, had = located(old)
    after, have = located(new)
    comparable = common & had & have  # switches whose MAC table was read both times

    def where(e) -> str:
        return f"{e.switch} {e.port}" + (f" ({e.ip})" if e.ip else "")

    def label(mac: str) -> str:
        # Phones and tablets make up addresses like these, and change them from time to time
        return mac + (" (randomised address)" if int(mac[:2], 16) & 2 else "")

    out = []
    for mac, e in after.items():
        was = before.get(mac)
        if norm_hostname(e.switch) not in comparable:
            continue
        if was is None:
            out.append(Change(e.switch, "Device", label(mac), "appeared", after=where(e)))
        elif norm_hostname(was.switch) in comparable:
            if (was.switch, norm_ifname(was.port)) != (e.switch, norm_ifname(e.port)):
                out.append(Change(e.switch, "Device", label(mac), "moved", where(was), where(e)))
            elif was.ip and e.ip and was.ip != e.ip:
                out.append(Change(e.switch, "Device", label(mac), "IP address changed", was.ip, e.ip))
    out += [Change(e.switch, "Device", label(mac), "left", before=where(e)) for mac, e in before.items()
            if mac not in after and norm_hostname(e.switch) in comparable]
    return out
