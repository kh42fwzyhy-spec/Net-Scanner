"""Temperature, fans, power, PoE, spanning tree and inventory, from Cisco CLI output.

Like :mod:`.health`, these parsers pick out the lines they know and ignore the rest,
because the layout differs between Catalyst models.
"""

from __future__ import annotations

import re
from datetime import timedelta

from .model import Device, InventoryItem, PoePort, Reading, StpInstance

_BAD = re.compile(r"\b(fault\w*|fail\w*|bad|red|yellow|critical|warning|shutdown|no input power|not ok)\b", re.I)
_BAD_POE = re.compile(r"fault|deny|err", re.I)


def parse_uptime(text: str) -> int | None:
    """Seconds, from "3 days, 23 hours, 57 minutes" (IOS, EOS) or "3 day(s), 23 hour(s)" (NX-OS)."""
    units = {"year": 365 * 86400, "week": 7 * 86400, "day": 86400, "hour": 3600, "minute": 60, "second": 1}
    parts = re.findall(r"(\d+) (year|week|day|hour|minute|second)", text)
    return sum(int(n) * units[unit] for n, unit in parts) if parts else None


def parse_age(text: str) -> tuple[timedelta, timedelta] | None:
    """The shortest and longest time that "3d23h", "1w2d", "1y5w" or "00:12:34" can stand for.

    Cisco leaves out the smaller units, so "3d23h" is anything up to an hour more than that."""
    if m := re.fullmatch(r"(\d+):(\d\d):(\d\d)", text):
        exact = timedelta(hours=int(m[1]), minutes=int(m[2]), seconds=int(m[3]))
        return exact, exact
    units = {"y": timedelta(days=365), "w": timedelta(weeks=1), "d": timedelta(days=1), "h": timedelta(hours=1)}
    parts = re.findall(r"(\d+)([ywdh])", text)
    if not parts:
        return None
    shortest = sum((int(n) * units[u] for n, u in parts), timedelta())
    return shortest, shortest + units[parts[-1][1]]


def parse_environment(text: str) -> list[Reading]:
    """``show env all`` on Catalyst switches."""
    out: list[Reading] = []
    switch = ""  # stack member, when the output names one

    def add(item: str, reading: str, status: str) -> Reading:
        out.append(Reading(item=f"Switch {switch}: {item}" if switch else item, reading=reading, status=status))
        return out[-1]

    temperature: Reading | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if m := re.match(r"SWITCH:? +(\d+)$", line, re.I):
            switch = m[1]
        elif m := re.match(r"(.*?)\s*Temperature Value *: *(-?\d+) Degree", line, re.I):
            # "TEMPERATURE is OK" or "SYSTEM TEMPERATURE is OK" is about the same sensor, unless this one
            # is named after another place, such as "Inlet"
            prefix = f"Switch {switch}: " if switch else ""
            status = next((r for r in out if not r.reading and r.item.startswith(prefix) and
                           r.item.removeprefix(prefix).lower() in ("temperature", "system temperature")), None)
            if status and m[1].lower() in ("", "system"):
                temperature = status
                temperature.reading = f"{m[2]} °C"
            else:
                temperature = add(f"{m[1]} temperature".strip().capitalize(), f"{m[2]} °C", "")
        elif temperature and (m := re.match(r"(?:.*\s)?Temperature State *: *(\S+)", line, re.I)):
            if not temperature.status:
                temperature.status = m[1]
            elif not (is_healthy(temperature.status) and is_healthy(m[1])):  # "OK, GREEN" would say it twice
                temperature.status += f", {m[1]}"
        elif temperature and (m := re.match(r"(Yellow|Red) Threshold *: *(-?\d+)", line, re.I)):
            temperature.reading += f", {m[1].lower()} at {m[2]} °C"
        elif m := re.match(r"(\d+)\s+(\d+)\s+(\d+)\s+(\S+)(?:\s+\S.*)?$", line):  # fan table
            out.append(Reading(f"Switch {m[1]}: Fan {m[2]}", f"{m[3]} rpm", m[4]))
        elif m := re.match(r"(\d+[A-Z]?)\s+(\S+)\s+(\S+)\s+(\S.*?)\s+(Good|Bad)\s+(\S+)\s+(\S+)$", line):
            status = m[4] if m[5] == "Good" else f"{m[4]}, system power {m[5]}"
            out.append(Reading(f"Power supply {m[1]}", f"{m[2]}, {m[7]} W", status))
        elif m := re.match(r"(\d+[A-Z]?)\s+(Built-in)\s+(Good|Bad)$", line):
            out.append(Reading(f"Power supply {m[1]}", m[2], m[3]))
        elif m := re.match(r"(\d+[A-Z])\s+(Not Present)$", line, re.I):
            out.append(Reading(f"Power supply {m[1]}", "", m[2]))
        elif m := re.match(r"(\S.*?)\s{2,}(\S+)\s+(\S+)\s+(-?\d+) (Celsius|mV|mA|Watts|RPM)\b", line):  # sensor list
            out.append(Reading(f"{m[1]} ({m[2]})", f"{m[4]} {m[5].replace('Celsius', '°C')}", m[3]))
        elif m := re.match(r"(?:Switch (\d+): +)?([A-Z][\w /-]*?) is ([\w ]+)$", line):
            switch = m[1] or switch
            add(m[2].capitalize(), "", m[3])
    return out


def parse_poe(text: str) -> tuple[list[PoePort], list[Reading]]:
    """``show power inline``: the ports, and the power budget of each switch or module."""
    ports: list[PoePort] = []
    budget: list[Reading] = []
    for raw in text.splitlines():
        line = raw.strip()
        if m := re.match(r"Available: *([\d.]+)\(w\) +Used: *([\d.]+)\(w\)", line, re.I):
            budget.append(Reading("PoE budget", f"{m[2]} W of {m[1]} W used", ""))
        elif m := re.match(r"(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)$", line):
            budget.append(Reading(f"PoE budget, module {m[1]}", f"{m[3]} W of {m[2]} W used", ""))
        elif m := re.match(r"([A-Za-z]+\d+(?:/\d+)+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+)\s*(.*)$", line):
            tail = re.match(r"(.*?)\s+(\d|n/a)\s+(\d+\.\d+)$", m[5])
            device, poe_class, most = tail.groups() if tail else (m[5], "", "")
            ports.append(PoePort(
                port=m[1], admin=m[2], oper=m[3], watts=float(m[4]), max_watts=float(most) if most else None,
                device="" if device.strip().lower() == "n/a" else device.strip(),
                poe_class="" if poe_class == "n/a" else poe_class))
    return ports, budget


def parse_spanning_tree(text: str) -> list[StpInstance]:
    """``show spanning-tree detail`` on IOS and NX-OS."""
    out: list[StpInstance] = []
    current: StpInstance | None = None
    after_change = False
    for raw in text.splitlines():
        line = raw.strip()
        if m := re.match(r"(\S+) is executing the (.*?)(?: compatible)? Spanning Tree protocol", line, re.I):
            current = StpInstance(instance=m[1], protocol=m[2])
            out.append(current)
        elif current is None:
            continue
        elif re.match(r"We are the root of the spanning tree", line, re.I):
            current.root = "this switch"
        elif m := re.match(r"Current root has priority (\d+), address (\S+)", line, re.I):
            current.root = f"{m[2]} (priority {m[1]})"
        elif m := re.match(r"Root port is \d+ \(([^,)]+)", line, re.I):
            current.root_port = m[1]
        elif m := re.match(r"Number of topology changes (\d+)(?: last change occurred (\S+) ago)?", line, re.I):
            current.topology_changes, current.last_change = int(m[1]), m[2] or ""
            after_change = True
            continue
        elif after_change and (m := re.match(r"from (\S+)", line)):
            current.last_change_port = m[1]
        elif m := re.match(r"Port \d+ \(([^,)]+).*?\) of \S+ is (.+)$", line):
            state = m[2].lower()
            if "broken" in state or "inconsistent" in state:
                current.inconsistent_ports.append(m[1])
            elif "blocking" in state or "discarding" in state:
                current.blocked_ports.append(m[1])
        after_change = False
    return out


def parse_inventory(text: str) -> list[InventoryItem]:
    """``show inventory`` on IOS and NX-OS."""
    out: list[InventoryItem] = []
    name = description = ""
    for line in text.splitlines():
        if m := re.match(r'\s*NAME: *"?(.*?)"? *, *DESCR: *"?(.*?)"?\s*$', line):
            name, description = m[1].strip(), m[2].strip()
        elif m := re.match(r"\s*PID: *(.*?) *, *VID: *(.*?) *, *SN: *(\S*)", line):
            out.append(InventoryItem(name, description, model=m[1], version=m[2], serial=m[3]))
            name = description = ""
    return out


def is_healthy(status: str) -> bool:
    return status.upper() in ("OK", "GREEN")


def is_fault(status: str) -> bool:
    return bool(_BAD.search(status))


def is_poe_fault(oper: str) -> bool:
    return bool(_BAD_POE.search(oper))


def hardware_warnings(device: Device) -> list[str]:
    out = [f"{r.item}: {r.status}" + (f" ({r.reading})" if r.reading else "")
           for r in device.environment if is_fault(r.status)]
    out += [f"PoE problem on {p.port}: {p.oper}" for p in device.poe if is_poe_fault(p.oper)]
    out += [f"spanning tree has shut {', '.join(s.inconsistent_ports)} in {s.instance} (inconsistent)"
            for s in device.spanning_tree if s.inconsistent_ports]
    return out
