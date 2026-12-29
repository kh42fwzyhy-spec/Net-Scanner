"""What changed between two scans of the same network.

Only things both scans actually read are compared, so a scan without MAC tables or
hardware health, or one from an older version, doesn't look like everything vanished.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Iterator

from .hardware import is_fault, is_healthy, is_poe_fault
from .health import COUNTERS
from .model import Change, Device, Endpoint, Interface, Topology
from .names import put_names
from .topology import locate_endpoints
from .util import natural_key, norm_hostname, norm_ifname
from .watch import UPLINK, label

WARNING = "warning"
REBOOT_SLACK = timedelta(minutes=10)


@dataclass
class _LinkChange(Change):
    """A port that went up or down, collecting the changes that are only a result of that."""

    port: str = ""  # normalised name
    notes: list[str] = field(default_factory=list)

    def plain(self) -> Change:
        details = " ".join(f"{n}." for n in self.notes)
        return Change(self.switch, self.kind, self.item, self.change, details=details, level=self.level)


def load_topology(path: Path) -> Topology:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"not a switchscan topology file ({exc})") from exc
    return Topology.from_dict(data)


def earlier_scans(out_dir: Path) -> Iterator[Topology]:
    """The readable scans saved before ``out_dir`` under the same name, newest first."""
    try:
        earlier = [p for p in out_dir.parent.iterdir() if natural_key(p.name) < natural_key(out_dir.name)]
    except OSError:
        return
    for folder in sorted(earlier, key=lambda p: natural_key(p.name), reverse=True):
        try:
            topo = load_topology(folder / "topology.json")
        except (OSError, ValueError):
            continue
        if topo.devices:
            yield topo


def local_time(iso: str, timespec: str = "seconds") -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().replace(tzinfo=None).isoformat(" ", timespec)
    except ValueError:
        return iso


def local_range(start: str, end: str) -> str:
    """"2026-12-24 21:08 to 22:09", or one time if there is no ``start``."""
    a, b = local_time(start, "minutes"), local_time(end, "minutes")
    if not a:
        return b
    return f"{a} to {b.removeprefix(a[:11])}"


def compare_with_previous(topo: Topology, out_dir: Path) -> None:
    """Compare with the last scan of the same name, and look up which MACs and IPs older ones saw."""
    previous = None
    seen: dict[str, str] = {}
    ips: dict[str, str] = {}
    for old in earlier_scans(out_dir):
        previous = previous or old
        for d in old.devices:
            for m in d.mac_table:
                seen.setdefault(m.mac, old.scanned_at)
                if m.ip:
                    ips.setdefault(m.mac, m.ip)
        for e in old.quiet:
            seen.setdefault(e.mac, old.scanned_at)
            if e.ip:
                ips.setdefault(e.mac, e.ip)
        seen = (old.seen_before or {}) | seen
        if old.last_ips is not None:  # it already sums up the ones before it
            ips = old.last_ips | ips
            break
    topo.seen_before, topo.last_ips = seen, ips
    compare_with(topo, previous, _last_places(topo, out_dir))


def _last_places(topo: Topology, out_dir: Path) -> dict[str, Endpoint]:
    """Where the saved scans last saw the devices that answered but are on no switch's list now."""
    wanted = {e.mac: topo.seen_before[e.mac] for e in _find_quiet(topo, {}) if e.mac in topo.seen_before}
    places: dict[str, Endpoint] = {}
    if wanted:
        for old in earlier_scans(out_dir):
            if old.scanned_at in wanted.values():
                places = _locate(old) | places
            if old.scanned_at <= min(wanted.values()):
                break
    return places


def _locate(topo: Topology) -> dict[str, Endpoint]:
    """MAC -> where it is, or for one that only answered, where it was."""
    return {e.mac: e for e in [*topo.quiet, *locate_endpoints(topo.devices, _aliases(topo))]}


def _aliases(topo: Topology) -> dict[str, str]:
    return {k.lower(): d.id for d in topo.devices for k in (d.chassis_id, norm_hostname(d.sys_name)) if k}


def known_devices(topo: Topology | None, names: dict[str, str]) -> list[tuple[str, str, str, str]]:
    """Name, MAC, IP and place of every device in a scan, by place, then named ones it doesn't have."""
    rows = []
    if topo:
        labels = {(d.id, norm_ifname(i.name)): label(i) for d in topo.devices for i in d.interfaces}
        for e in _locate(topo).values():
            place = f"{e.switch} {labels.get((e.switch, norm_ifname(e.port)), e.port)}" if e.switch else ""
            rows.append((names.get(e.mac, ""), e.mac, e.ip or (topo.last_ips or {}).get(e.mac, ""), place))
    found = {row[1] for row in rows}
    return sorted(rows, key=lambda r: (not r[3], natural_key(r[3]), r[1])) + \
        [(name, mac, "", "") for mac, name in names.items() if mac not in found]


def _find_quiet(topo: Topology, places: dict[str, Endpoint]) -> list[Endpoint]:
    """Devices that answered but are on no switch's list: silent for 5 minutes, or on Wi-Fi and never heard."""
    listed = {m.mac for d in topo.devices for m in d.mac_table}
    if not listed:
        return []  # the lists weren't read
    switch_ips = {d.host for d in topo.devices} | {a.split("/")[0] for d in topo.devices for a in d.addresses}
    switch_macs = {d.chassis_id for d in topo.devices} | {i.mac for d in topo.devices for i in d.interfaces}
    return [replace(places.get(mac) or Endpoint(mac, "", None, "", "", False), ip=ip)
            for mac, ip in (topo.answered or {}).items()
            if mac not in listed and mac not in switch_macs and ip not in switch_ips]


def compare_with(topo: Topology, old: Topology | None, places: dict[str, Endpoint] | None = None) -> None:
    """Record the changes since ``old`` in ``topo``, and list them in its scan log."""
    if not topo.devices:
        return
    if old is None:
        topo.quiet = _find_quiet(topo, places or {})
    else:
        _keep_uplinks(old, topo)
        topo.compared_with, topo.changes = old.scanned_at, compare(old, topo, places)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    topo.scan_log += [f"{stamp}  {line}" for line in summary_lines(topo)]


def _keep_uplinks(old: Topology, new: Topology) -> None:
    """An uplink that is down has no neighbor to recognise it by, so remember that it was one."""
    uplinks = {(norm_hostname(d.id), norm_ifname(i.name)) for d in old.devices for i in d.interfaces if i.watch == UPLINK}
    for d in new.devices:
        for i in d.interfaces:
            if not i.watch and i.oper_status != "up" and (norm_hostname(d.id), norm_ifname(i.name)) in uplinks:
                i.watch = UPLINK


def summary_lines(topo: Topology) -> list[str]:
    return [put_names(line, topo.names) for line in _summary(topo)]


def _summary(topo: Topology) -> list[str]:
    quiet = [f"{len(topo.quiet)} device(s) answered, but aren't on a switch's list right now:",
             *(f"  {q}" for q in quiet_sentences(topo))] if topo.quiet else []
    if not topo.compared_with:
        return quiet
    since = local_time(topo.compared_with)
    if not topo.changes:
        return [f"no changes since the scan of {since}", *quiet]
    warnings = sum(c.level == WARNING for c in topo.changes)
    return [f"{len(topo.changes)} change(s) since the scan of {since}" + (f", {warnings} to look at:" if warnings else ":"),
            *(("  WARNING: " if c.level == WARNING else "  ") + describe(c) for c in topo.changes), *quiet]


def quiet_rows(topo: Topology) -> list[list]:
    """MAC, IP, last switch, last port and a note, for each device that only answered."""
    names = {(d.id, norm_ifname(i.name)): label(i) for d in topo.devices for i in d.interfaces}
    rows = []
    for e in topo.quiet:
        notes = ["randomised address"] if _is_random(e.mac) else []
        if not e.switch:
            notes.append("port not known" if e.mac in topo.seen_before else "not seen on a switch yet")
        elif not e.edge:
            notes.append("that port leads to other network equipment")
        rows.append([e.mac, e.ip, e.switch, names.get((e.switch, norm_ifname(e.port)), e.port), ", ".join(notes)])
    return rows


def quiet_sentences(topo: Topology) -> list[str]:
    return [mac + (f" ({ip})" if ip else "") + (f", last on {switch} {port}" if switch else "")
            + (f", {notes}" if notes else "") for mac, ip, switch, port, notes in quiet_rows(topo)]


def _is_random(mac: str) -> bool:
    """Phones and tablets make up addresses like these, and change them from time to time."""
    return bool(int(mac[:2], 16) & 2)


def describe(c: Change) -> str:
    return f"{c.switch}: {sentence(c)}" if c.switch else sentence(c)


def sentence(c: Change) -> str:
    text = f"{c.item} {c.change}"
    if c.before and c.after:
        text += f": {c.before} -> {c.after}"
    elif c.before or c.after:
        text += f": {c.before or c.after}"
    return f"{text}. {c.details}" if c.details else text


def compare(old: Topology, new: Topology, places: dict[str, Endpoint] | None = None) -> list[Change]:
    """The changes. Also fills in ``new.quiet``, using ``places`` for devices that ``old`` doesn't know."""
    before, after = ({norm_hostname(d.id): d for d in t.devices} for t in (old, new))
    failed = {f["host"]: f["error"] for f in new.failures}
    changes: list[Change] = []
    for key, d in before.items():
        if key not in after:
            why = failed.get(d.host, "")
            changes.append(Change(d.id, "Switch", d.host, "could not be scanned this time" if why else "not found this time",
                                  details=why, level=WARNING))
    changes += [Change(d.id, "Switch", d.host, "is new") for key, d in after.items() if key not in before]
    for key, d in after.items():
        if key in before:
            changes += _device(before[key], d, _elapsed(old, new))
    links = {(c.switch, c.port): c for c in changes if isinstance(c, _LinkChange)}
    changes += _macs(old, new, before.keys() & after.keys(), links, places or {})
    changes = [c.plain() if isinstance(c, _LinkChange) else c for c in changes]
    return sorted(changes, key=lambda c: c.level != WARNING)  # warnings first, otherwise as found


def _elapsed(old: Topology, new: Topology) -> timedelta | None:
    try:
        return datetime.fromisoformat(new.scanned_at) - datetime.fromisoformat(old.scanned_at)
    except (ValueError, TypeError):
        return None


def _set_changes(d: Device, kind: str, old: Iterable[str], new: Iterable[str], added: str, removed: str) -> list[Change]:
    old, new = set(old), set(new)
    return [Change(d.id, kind, x, added) for x in sorted(new - old, key=natural_key)] + \
           [Change(d.id, kind, x, removed) for x in sorted(old - new, key=natural_key)]


def _port(switch: str, was: Interface, port: Interface) -> list[Change]:
    """Changes on one port. Speed and duplex only count while the link stays up: they
    always change when a cable is unplugged."""
    out: list[Change] = []
    item = label(port)

    def add(change: str, a="", b="", details: str = "", warn: bool = False) -> None:
        out.append(Change(switch, "Port", item, change, str(a), str(b), details, WARNING if warn else "info"))

    went = was.oper_status and port.oper_status and (was.oper_status == "up") != (port.oper_status == "up")
    if went:
        up = port.oper_status == "up"
        link = _LinkChange(switch, "Port", item, "came up" if up else "went down", port=norm_ifname(port.name),
                           level=WARNING if port.watch and not up else "info")
        if port.err_disabled:
            link.level = WARNING
            link.notes.append("The switch shut it down after a fault (err-disabled)")
        elif was.admin_status != port.admin_status and "down" in (was.admin_status, port.admin_status):
            link.notes.append(f"It was {'enabled' if up else 'disabled'} in the switch's settings")
        out.append(link)
    elif was.err_disabled != port.err_disabled:
        add("is now err-disabled" if port.err_disabled else "is no longer err-disabled", warn=port.err_disabled)
    elif was.admin_status and port.admin_status and was.admin_status != port.admin_status:
        add("was disabled in the switch's settings" if port.admin_status == "down" else "was enabled in the switch's settings")

    if was.oper_status == port.oper_status == "up":
        if was.speed_mbps and port.speed_mbps and was.speed_mbps != port.speed_mbps:
            dropped = port.speed_mbps < was.speed_mbps
            add("speed dropped" if dropped else "speed went up", f"{was.speed_mbps} Mbps", f"{port.speed_mbps} Mbps",
                "Normal for a device going to sleep; otherwise it can mean a bad cable" if dropped else "",
                warn=dropped and bool(port.watch))
        a, b = was.duplex.split(" ")[0], port.duplex.split(" ")[0]  # "full" is "full (auto)"
        if a and b and a != b:
            add("duplex changed", a, b, warn=b == "half")
    if was.vlan is not None and port.vlan is not None and was.vlan != port.vlan:
        add("VLAN changed", was.vlan, port.vlan)
    if was.alias != port.alias:
        out.append(Change(switch, "Port", port.name, "description " + (
            "added" if not was.alias else "removed" if not port.alias else "changed"), was.alias, port.alias))
    for name in ("in_errors", "crc_errors", "out_errors"):
        a, b = getattr(was, name), getattr(port, name)
        if a is not None and b is not None and b > a:
            out.append(Change(switch, "Port errors", item, f"{COUNTERS[name]} went up", str(a), str(b), level=WARNING))
    return out


def _device(old: Device, new: Device, elapsed: timedelta | None) -> list[Change]:
    out: list[Change] = []

    def changed(kind: str, item: str, what: str, a: str, b: str, warn: bool = False) -> None:
        if a and b and a != b:
            out.append(Change(new.id, kind, item, what, a, b, level=WARNING if warn else "info"))

    rebooted = False
    if old.uptime_seconds is not None and new.uptime_seconds is not None and elapsed is not None:
        expected = timedelta(seconds=old.uptime_seconds) + elapsed
        rebooted = timedelta(seconds=new.uptime_seconds) < expected - REBOOT_SLACK
        if rebooted:
            hours, minutes = divmod(new.uptime_seconds // 60, 60)
            out.append(Change(new.id, "Switch", new.host, "restarted", details=f"Up for {hours}h {minutes:02}m",
                              level=WARNING))
    same_method = old.collected_via == new.collected_via  # SNMP and SSH word and list some things differently
    if same_method:
        changed("Switch", "software", "changed", old.sys_descr, new.sys_descr)
    changed("Switch", "management address", "changed", old.host, new.host)

    ports = {norm_ifname(i.name): i for i in old.interfaces}
    labels = {norm_ifname(i.name): label(i) for i in [*old.interfaces, *new.interfaces]}
    for port in new.interfaces:
        was = ports.get(norm_ifname(port.name))
        if was is None:
            continue
        out += _port(new.id, was, port)
    if same_method and ports and new.interfaces:
        out += _set_changes(new, "Port", [i.name for i in old.interfaces], [i.name for i in new.interfaces],
                            "is new", "is gone")

    def neighbors(d: Device) -> dict[tuple[str, str], None]:
        return {(n.remote_name.split(".")[0] or n.remote_chassis_id, norm_ifname(n.local_port)): None for n in d.neighbors}

    links = {c.port: c for c in out if isinstance(c, _LinkChange)}
    seen, was_seen = neighbors(new), neighbors(old)
    for (name, port), what in [*((k, "appeared") for k in seen if k not in was_seen),
                               *((k, "is gone") for k in was_seen if k not in seen)]:
        if port in links:
            links[port].notes.append(f"Neighbor {name} {what}")
        else:
            out.append(Change(new.id, "Neighbor", name, what, details=f"On {labels.get(port, port)}"))
    if old.vlans and new.vlans:
        out += _set_changes(new, "VLAN", (f"{v.id} {v.name}".strip() for v in old.vlans),
                            (f"{v.id} {v.name}".strip() for v in new.vlans), "was added", "was removed")

    if old.environment and new.environment:
        status = {r.item: r.status for r in old.environment}
        for r in new.environment:
            was_status = status.get(r.item, "")
            # "OK", "GREEN" and "OK, GREEN" are the same thing, written by different versions of this program
            a, b = ({p for p in s.split(", ") if not is_healthy(p)} for s in (was_status, r.status))
            if a != b:
                changed("Environment", r.item, "status changed", was_status, r.status, warn=is_fault(r.status))
    poe = {p.port: p for p in old.poe}
    for p in new.poe:
        if p.port in poe:
            changed("PoE", labels.get(norm_ifname(p.port), p.port), "power changed", poe[p.port].oper, p.oper,
                    warn=is_poe_fault(p.oper))
    trees = {s.instance: s for s in old.spanning_tree}
    for s in new.spanning_tree:
        was = trees.get(s.instance)
        if was is None:
            continue
        changed("Spanning tree", s.instance, "root changed", was.root, s.root, warn=True)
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


def _macs(old: Topology, new: Topology, common, links: dict[tuple[str, str], _LinkChange],
          places: dict[str, Endpoint]) -> list[Change]:
    """Devices that appeared, left or moved, each reported once however many switches saw it.

    Those that came or went with their port are added to that port's line instead."""
    names = {(d.id, norm_ifname(i.name)): label(i) for d in [*old.devices, *new.devices] for i in d.interfaces}

    def located(topo: Topology):
        with_macs = {norm_hostname(d.id) for d in topo.devices if d.mac_table}
        alias = _aliases(topo)
        # Ports between two scanned switches. A device seen only there is plugged in somewhere else: it
        # joined between the scans of the two switches, or one of them had already forgotten it.
        between = {(d.id, norm_ifname(n.local_port)) for d in topo.devices for n in d.neighbors
                   if any(k and k.lower() in alias for k in (n.remote_chassis_id, norm_hostname(n.remote_name)))}
        found = _locate(topo)
        return found, {mac for mac, e in found.items() if (e.switch, norm_ifname(e.port)) in between}, with_macs

    new.quiet = []  # filled in below
    before, unplaced_before, had = located(old)
    after, unplaced_after, have = located(new)
    comparable = common & had & have  # switches whose MAC table was read both times

    def where(e) -> str:
        return f"{e.switch} {names.get((e.switch, norm_ifname(e.port)), e.port)}"

    def device(mac: str, e) -> str:
        last_ip = (new.last_ips or {}).get(mac)
        notes = [e.ip] if e.ip else [f"last known IP {last_ip}"] if last_ip else []
        if _is_random(mac):
            notes.append("randomised address")
        return mac + (f" ({', '.join(notes)})" if notes else "")

    out = []

    def report(mac: str, e, what: str, link_state: str, last_seen: str = "", unplaced: bool = False) -> None:
        seen = f"last seen {local_time(last_seen)}" if last_seen else ""
        if not e.switch:
            out.append(Change("", "Device", device(mac, e), what, details="It wasn't on a switch's list"))
            return
        if unplaced:
            out.append(Change(e.switch, "Device", device(mac, e), what,
                              details="Port not known: only seen on the link between switches" + (f", {seen}" if seen else "")))
            return
        link = links.get((e.switch, norm_ifname(e.port)))
        if link and link.change == link_state:
            link.notes.append(f"Device {device(mac, e)} {what}" + (f" ({seen})" if seen else ""))
        else:
            out.append(Change(e.switch, "Device", device(mac, e), what,
                              details=f"On {where(e)}" + (f", {seen}" if seen else "")))

    answered_before, answered = old.answered or {}, new.answered or {}
    # When its port went down, a switch further along that still lists it just hasn't forgotten it yet. That
    # is remembered in ``already_left``, so that it isn't reported again, and can come back.
    gone_before = set(old.already_left)
    new.already_left = []
    for mac in sorted(unplaced_after):
        was = before.get(mac)
        link = links.get((was.switch, norm_ifname(was.port))) if was else None
        unplugged = link is not None and link.change == "went down"
        if unplugged or (mac in gone_before and mac not in answered):
            del after[mac]
            if mac not in answered:
                new.already_left.append(mac)
    for mac in gone_before:
        before.pop(mac, None)
    for mac, e in after.items():
        was = before.get(mac)
        if norm_hostname(e.switch) not in comparable:
            continue
        if was is None and mac in answered_before:
            continue  # it was there; an older version didn't keep it in ``quiet``
        if was is None:
            last_seen = new.seen_before.get(mac, "")
            if last_seen and last_seen <= old.scanned_at:
                report(mac, e, "came back", "came up", last_seen, unplaced=mac in unplaced_after)
            else:
                report(mac, e, "appeared for the first time" if new.seen_before and not last_seen else "appeared",
                       "came up", unplaced=mac in unplaced_after)
        elif norm_hostname(was.switch) in comparable:
            placed = mac not in unplaced_before and mac not in unplaced_after
            if placed and (was.switch, norm_ifname(was.port)) != (e.switch, norm_ifname(e.port)):
                out.append(Change(e.switch, "Device", device(mac, e), "moved", where(was), where(e)))
            elif was.ip and e.ip and was.ip != e.ip:
                out.append(Change(e.switch, "Device", device(mac, e), "IP address changed", was.ip, e.ip))
    down = {(d.id, norm_ifname(i.name)) for d in new.devices for i in d.interfaces if i.oper_status == "down"}
    for mac, e in before.items():
        if mac in after or (e.switch and norm_hostname(e.switch) not in comparable):
            continue
        port = (e.switch, norm_ifname(e.port))
        unplugged = port in links and links[port].change == "went down"
        if mac not in answered:
            # A switch forgets a device after 5 silent minutes, so that alone doesn't mean it left
            certain = port in down or new.answered is not None
            report(mac, e, "left" if certain else "left or went quiet", "went down", unplaced=mac in unplaced_before)
        elif unplugged:
            report(mac, e, "left this port, but still answers", "went down", unplaced=mac in unplaced_before)

    new.quiet = _find_quiet(new, places | before)
    for e in new.quiet if old.answered is not None else ():  # else there is no telling which are new
        if e.mac in before or e.mac in answered_before:
            continue
        last_seen = new.seen_before.get(e.mac, "")
        back = last_seen and last_seen <= old.scanned_at
        details = "It answered, but isn't on a switch's list yet" if not e.switch else \
            f"It answered, but isn't on a switch's list right now. Last on {where(e)}"
        out.append(Change(e.switch, "Device", device(e.mac, e), "came back" if back else "appeared for the first time",
                          details=details + (f", last seen {local_time(last_seen)}" if back else "")))
    return out
