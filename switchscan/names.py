"""Names the user gives to devices, such as "28:40:dd:17:24:9c = PS5".

They are kept in a text file next to the app's settings, so that every scan uses them, and
copied into each saved scan. Reports put them in when they are written or shown: the scan
data itself always has the MAC address.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .model import Topology
from .util import fmt_mac

HEADING = "# Device names for switchscan, one per line: MAC address = name\n"
MAX_LENGTH = 60
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_MAC_IN_TEXT = re.compile(rf"(?<![0-9a-f:])({_MAC.pattern})(?![0-9a-f:])( \()?", re.I)


def config_dir() -> Path:
    base = os.environ.get("APPDATA") or os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "switchscan"


def names_path() -> Path:
    return config_dir() / "device_names.txt"


def _read(path: Path) -> str:
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")  # saved by an old Notepad


def _parse_line(line: str) -> tuple[str, str] | None:
    mac, equals, name = line.partition("=")
    mac, name = fmt_mac(mac), clean(name)
    return (mac, name) if equals and name and _MAC.fullmatch(mac) and not line.lstrip().startswith("#") else None


def clean(name: str) -> str:
    return " ".join(name.split())[:MAX_LENGTH]


def load_names(path: Path | None = None) -> dict[str, str]:
    """MAC -> name. Without a ``path``, a missing or unreadable file means no names."""
    try:
        text = _read(path or names_path())
    except OSError:
        if path:
            raise
        return {}
    return dict(filter(None, map(_parse_line, text.splitlines())))


def save_names(names: dict[str, str], path: Path | None = None) -> None:
    """Write the names, keeping comments and anything else the user wrote in the file."""
    path = path or names_path()
    lines = _read(path).splitlines() if path.exists() else HEADING.splitlines()
    left = {mac: clean(name) for mac, name in names.items() if clean(name)}
    out = []
    for line in lines:
        entry = _parse_line(line)
        if entry is None:
            out.append(line)
        elif entry[0] in left:
            name = left.pop(entry[0])
            out.append(line if name == entry[1] else f"{entry[0]} = {name}")
    out += [f"{mac} = {name}" for mac, name in left.items()]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text("\n".join(out) + "\n", encoding="utf-8")
    temporary.replace(path)


def put_names(text: str, names: dict[str, str]) -> str:
    """"Device 28:40:dd:17:24:9c (10.0.0.5) left" -> "Device PS5 (28:40:dd:17:24:9c, 10.0.0.5) left"."""
    def swap(m: re.Match) -> str:
        name = names.get(m[1].lower())
        if not name:
            return m[0]
        return f"{name} ({m[1]}, " if m[2] else f"{name} ({m[1]})"

    return _MAC_IN_TEXT.sub(swap, text) if names else text


def set_names(topo: Topology, names: dict[str, str]) -> None:
    """Use ``names`` for a scan, on its map too."""
    topo.names = dict(names)
    for node in topo.nodes:
        if node.kind == "host" and (m := _MAC.search(node.platform)):
            node.label = names.get(m[0]) or node.mgmt_ip or m[0]
