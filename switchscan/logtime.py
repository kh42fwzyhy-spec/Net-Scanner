"""Put switch log times, which can be in several zones within one log, on one clock.

Cisco IOS writes UTC with no label unless told otherwise, and the switch's own zone
(usually labelled) once ``service timestamps log datetime localtime`` is set, so a
log that spans a configuration change mixes the two. NX-OS and EOS write local time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .model import LogEntry

# Hours from UTC. Ambiguous names (CST, IST) are first checked against the switch's own clock.
ZONES = {
    "UTC": 0, "GMT": 0, "AST": -4, "ADT": -3, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6,
    "PST": -8, "PDT": -7, "AKST": -9, "AKDT": -8, "HST": -10, "WET": 0, "WEST": 1, "BST": 1, "CET": 1, "CEST": 2,
    "EET": 2, "EEST": 3, "MSK": 3, "SGT": 8, "HKT": 8, "AWST": 8, "JST": 9, "KST": 9, "ACST": 9.5, "ACDT": 10.5,
    "AEST": 10, "AEDT": 11, "NZST": 12, "NZDT": 13,
}
MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
CLOCK_SLACK = timedelta(minutes=5)
UNSET_CLOCK_YEAR = 2015  # a switch showing an earlier year has never had its clock set

_CLOCKS = (
    re.compile(r"(?P<t>\d{1,2}:\d\d:\d\d)(?:\.\d+)? (?P<zone>\S+) \w{3} (?P<mon>\w{3}) +(?P<day>\d+) (?P<year>\d{4})"),
    re.compile(r"\w{3} (?P<mon>\w{3}) +(?P<day>\d+) (?P<t>\d{1,2}:\d\d:\d\d)(?:\.\d+)? (?P<year>\d{4})"),  # EOS
)
_STAMP = re.compile(
    r"(?P<star>\*)?(?:(?P<y1>\d{4}) )?(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?:(?P<y2>\d{4}) )?"
    r"(?P<t>\d{1,2}:\d\d:\d\d)(?:\.\d+)?(?: (?P<zone>[A-Z]{2,5}))?$")


@dataclass
class SwitchClock:
    zone: str = ""
    offset: timedelta | None = None  # from UTC; None when it can't be worked out
    is_set: bool = True
    error: timedelta = timedelta(0)  # how far the clock is off, when the zone's offset is known


def _local(year: int, m: re.Match) -> datetime:
    h, mi, s = map(int, m["t"].split(":"))
    return datetime(year, MONTHS.index(m["mon"].lower()) + 1, int(m["day"]), h, mi, s, tzinfo=timezone.utc)


def parse_clock(text: str, now: datetime) -> SwitchClock:
    """Work out the switch's zone from ``show clock`` and the real time (``now``, UTC)."""
    for pattern in _CLOCKS:
        m = pattern.search(text)
        if not m:
            continue
        zone = m.groupdict().get("zone") or ""
        try:
            local = _local(int(m["year"]), m)
        except ValueError:
            break
        if local.year < UNSET_CLOCK_YEAR:
            return SwitchClock(zone, is_set=False)
        ahead = local - now
        offset = timedelta(minutes=15 * round(ahead / timedelta(minutes=15)))
        in_sync = abs(ahead - offset) <= CLOCK_SLACK and abs(offset) <= timedelta(hours=14)
        known = timedelta(hours=ZONES[zone]) if zone in ZONES else None
        if known is not None and zone not in ("CST", "IST"):
            return SwitchClock(zone, known, error=ahead - known)
        return SwitchClock(zone, offset if in_sync else known)
    return SwitchClock()


def unlabelled_is_local(platform: str, timestamps_config: str) -> bool:
    """Whether times without a zone are in the switch's zone rather than UTC."""
    if platform != "cisco_ios":
        return True
    line = next((l for l in timestamps_config.splitlines() if "service timestamps log" in l
                 and "include" not in l), "")
    return "localtime" in line and "show-timezone" not in line


def resolve(log: list[LogEntry], clock: SwitchClock, local_default: bool, now: datetime) -> None:
    """Fill in ``utc`` wherever the real time is certain enough; the rest keep only ``time``."""
    if not clock.is_set:
        return
    for entry in log:
        if re.match(r"\d{4}-\d\d-\d\dT", entry.time):
            try:
                when = datetime.fromisoformat(entry.time.replace("Z", "+00:00"))
            except ValueError:
                continue
            if when.tzinfo:
                entry.utc = _iso(when)
            continue
        m = _STAMP.match(entry.time)
        if not m or m["mon"].lower() not in MONTHS:
            continue  # uptime such as "3w2d"
        if m["star"] and (m["mon"], m["day"]) == ("Mar", "1"):
            continue  # IOS counts from 1 March until its clock is set after a boot
        zone = m["zone"]
        if zone and zone == clock.zone:
            offset = clock.offset
        elif zone:
            offset = timedelta(hours=ZONES[zone]) if zone in ZONES else None
        else:
            offset = clock.offset if local_default else timedelta(0)
        if offset is None:
            continue
        year = m["y1"] or m["y2"]
        # No year in the message: the latest one that isn't in the future (4 back covers 29 February)
        for candidate in [int(year)] if year else range(now.year + 1, now.year - 5, -1):
            try:
                when = _local(candidate, m) - offset
            except ValueError:
                continue
            if year or when <= now + timedelta(days=1):
                if when.year >= UNSET_CLOCK_YEAR:
                    entry.utc = _iso(when)
                break


def mark_startup(log: list[LogEntry], booted: datetime, clock: SwitchClock) -> None:
    """Date the messages a switch logged before it learned the time, by when it booted.

    Until then its clock runs from some fixed date (1 March 1993, 2 January, ...). IOS keeps its log
    in memory, so a message from before the switch booted has such a date. So has one marked "*"
    (clock not confirmed) that claims to be later than the messages after it."""
    error = clock.error if abs(clock.error) < timedelta(days=1) else timedelta(0)
    earliest = booted + min(error, timedelta(0)) - CLOCK_SLACK
    following: datetime | None = None
    for entry in reversed(log):  # oldest first, so this goes back in time
        if entry.utc:
            when = datetime.fromisoformat(entry.utc)
            unset = when < earliest or (entry.time.startswith("*") and following is not None
                                        and when > following + timedelta(days=1))
            if not unset:
                following = when
        else:
            m = _STAMP.match(entry.time)
            unset = clock.is_set and bool(m) and (
                bool(m["star"]) and (m["mon"], m["day"]) == ("Mar", "1")
                or int(m["y1"] or m["y2"] or UNSET_CLOCK_YEAR) < UNSET_CLOCK_YEAR)
        if unset:
            entry.utc, entry.at_startup = _iso(booted), True


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat(timespec="seconds")


def display(entry: LogEntry) -> str:
    """The time in this computer's zone, or "" when it can't be worked out; see ``note``."""
    return datetime.fromisoformat(entry.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S") if entry.utc else ""


def note(entry: LogEntry) -> str:
    if entry.at_startup:
        return "startup, clock not set"  # the time is when the switch started; this was logged a little later
    return "" if entry.utc else "time not known"
