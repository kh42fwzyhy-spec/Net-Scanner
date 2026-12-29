"""Port error counters and switch log messages.

The CLI text is parsed here rather than with ntc-templates: those have no
counters for Arista and no log templates for NX-OS or EOS, and one unexpected
log line makes them reject the whole buffer.
"""

from __future__ import annotations

import re

from .model import Device, Interface, LogEntry
from .util import fmt_mac, norm_ifname

MAX_LOG_ENTRIES = 1000  # newest messages kept per switch
SEVERITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
COUNTERS = {  # Interface field -> how it is described
    "in_errors": "input errors", "crc_errors": "CRC", "out_errors": "output errors",
    "in_discards": "input discards", "out_discards": "output discards",
}
_COUNTER_PATTERNS = {
    "in_errors": r"(\d+) input errors?\b",
    "crc_errors": r"(\d+) CRC\b",
    "out_errors": r"(\d+) output errors?\b",
    "in_discards": r"(\d+) input discards?\b",
    # NX-OS and EOS say "output discard(s)", IOS "Total output drops: N"
    "out_discards": r"(\d+) output discards?\b|Total output drops: (\d+)",
}
_DESCRIPTION = re.compile(r"\s*(?:Port )?Description(?::| is)\s*(.*?)\s*$", re.I)
_MAC = re.compile(r"\baddress(?: is|:) ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b", re.I)
_MESSAGE = re.compile(r"%([A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*-([0-7])-[A-Z0-9_]+):\s*(.*)")
_TIMESTAMP = re.compile(
    r"\*?(?:\d{4} )?[A-Z][a-z]{2} +\d{1,2} (?:\d{4} )?\d{1,2}:\d\d:\d\d(?:\.\d+)?(?: [A-Z]{2,5}(?=:))?"
    r"|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-][\d:]+)?"
    r"|\d+[ywdh]\d+[wdhm]|\d{1,3}:\d\d(?::\d\d)?")  # IOS without a clock: uptime
_INTERFACE = re.compile(r"[A-Za-z][A-Za-z-]*\d+(?:/\d+)*")


def parse_interfaces(text: str) -> dict[str, dict]:
    """Normalised port name -> Interface fields (counters, MAC, full description) and "address", from ``show interface(s)`` on IOS, NX-OS or EOS."""
    ports: dict[str, dict] = {}
    current: dict | None = None
    for line in text.splitlines():
        header = re.match(r"(\S+) is \S", line)
        if header:
            current = ports.setdefault(norm_ifname(header.group(1)), {})
        elif current is not None and (description := _DESCRIPTION.match(line)):
            current["alias"] = description.group(1).strip('"')
        elif current is not None and line[:1].isspace():
            mac = _MAC.search(line)
            if mac:
                current.setdefault("mac", fmt_mac(mac.group(1)))
            squeezed = " ".join(line.split())
            if m := re.match(r"Internet address is (\d+(?:\.\d+){3}/\d+)", squeezed, re.I):
                current["address"] = m.group(1)
            for name, pattern in _COUNTER_PATTERNS.items():
                m = re.search(pattern, squeezed)
                if m:
                    current[name] = int(next(g for g in m.groups() if g is not None))
    return ports


def parse_log(text: str) -> list[LogEntry]:
    """``%FACILITY-SEVERITY-MNEMONIC`` messages from ``show logging``, oldest first."""
    entries = []
    for line in text.splitlines():
        m = _MESSAGE.search(line)
        if m:
            when = _TIMESTAMP.search(line[: m.start()])
            entries.append(LogEntry(time=when.group() if when else "", severity=int(m.group(2)),
                                    code=m.group(1), message=m.group(3).strip()))
    return entries[-MAX_LOG_ENTRIES:]


def link_log_to_ports(device: Device) -> None:
    """Fill in ``port`` for messages that name one of the switch's interfaces."""
    ports = {norm_ifname(i.name): i.name for i in device.interfaces}
    for entry in device.log:
        for name in _INTERFACE.findall(entry.message):
            if norm_ifname(name) in ports:
                entry.port = ports[norm_ifname(name)]
                break


def shown_severity(entry: LogEntry, watched: set[str]) -> str:
    """Cisco logs every link change as an "error". It's only information, unless a port that should
    always be up went down."""
    came_up = entry.message.rstrip(". ").endswith("to up")
    if entry.code.endswith("-UPDOWN") and entry.severity < 6 and (came_up or entry.port not in watched):
        return "info"
    return severity_name(entry.severity)


def severity_name(severity: int) -> str:
    return SEVERITIES[severity] if 0 <= severity < len(SEVERITIES) else str(severity)


def has_errors(i: Interface) -> bool:
    """Errors proper. Discards alone are usually congestion, not a faulty link."""
    return bool(i.err_disabled or i.in_errors or i.out_errors or i.crc_errors)


def port_errors(device: Device) -> list[Interface]:
    """Ports that are err-disabled or have a non-zero error or discard counter, worst first."""
    bad = [i for i in device.interfaces if has_errors(i) or i.in_discards or i.out_discards]
    return sorted(bad, key=lambda i: (i.err_disabled, (i.in_errors or 0) + (i.out_errors or 0),
                                      (i.in_discards or 0) + (i.out_discards or 0)), reverse=True)


def check_summary(device: Device) -> str:
    """Says whether "no port errors" means a clean switch or one that didn't report."""
    checked = [i for i in device.interfaces if i.in_errors is not None]
    if not checked:
        return "error counters could not be read"
    return f"{len(checked)} ports checked, {sum(has_errors(i) for i in device.interfaces)} with errors"


def describe(i: Interface) -> str:
    parts = ["err-disabled"] if i.err_disabled else []
    parts += [f"{getattr(i, name)} {label}" for name, label in COUNTERS.items() if getattr(i, name)]
    return ", ".join(parts)
