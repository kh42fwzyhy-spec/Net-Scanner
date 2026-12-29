"""Ports that should always be up, where a dropped link deserves a warning.

Most ports go down whenever someone unplugs or switches off a device, which is only worth
a line of information. The exceptions are the ports the user lists, and links to other
network equipment, which are recognised by themselves.
"""

from __future__ import annotations

import re

from .classify import INFRA, classify_neighbor
from .model import Device, Interface
from .util import norm_hostname, norm_ifname

LISTED, UPLINK = "listed", "uplink"  # values of Interface.watch
_NOT_PHYSICAL = ("vl", "po", "lo", "tu", "nu", "ma", "mgmt")


def parse(text: str) -> list[str]:
    """Entries such as "4", "Gi0/12", "NAS" or "core-sw1:Gi1/0/48", separated by commas."""
    return [e.strip() for e in re.split(r"[,;\n]", text) if e.strip()]


def matches(entry: str, device: Device, port: Interface) -> bool:
    switch, colon, rest = entry.rpartition(":")
    if colon and switch.strip():
        if norm_hostname(switch) not in (norm_hostname(device.id), device.host):
            return False
        entry = rest.strip()
    name = norm_ifname(port.name)
    if entry.isdigit():  # "4" is Gi0/4 or Gi1/0/4, but not Vlan4
        last = re.search(r"\d+$", name)
        return bool(last) and int(last.group()) == int(entry) and not name.startswith(_NOT_PHYSICAL)
    if name == norm_ifname(entry):
        return True
    return bool(re.search(rf"(?<!\w){re.escape(entry)}(?!\w)", port.alias, re.I))


def mark(devices: list[Device], wanted: str) -> list[str]:
    """Set ``watch`` on every port that should stay up. Returns the entries that match no port."""
    entries = parse(wanted)
    used = set()
    for d in devices:
        uplinks = {norm_ifname(n.local_port) for n in d.neighbors if classify_neighbor(n) == INFRA}
        for port in d.interfaces:
            hits = [e for e in entries if matches(e, d, port)]
            used.update(hits)
            if hits:
                port.watch = LISTED
            elif norm_ifname(port.name) in uplinks or re.search(r"\buplink\b", port.alias, re.I):
                port.watch = UPLINK
    return [e for e in entries if e not in used]


def down_ports(device: Device) -> list[str]:
    """Warnings for listed ports that are down now, whether or not that is new."""
    return [f"{label(i)} should always be up, but it is down" for i in device.interfaces
            if i.watch == LISTED and i.oper_status and i.oper_status != "up"]


def label(port: Interface) -> str:
    return f"{port.name} ({port.alias})" if port.alias else port.name
