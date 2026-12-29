"""Find the IP address behind each MAC by asking every address on the subnet.

A layer 2 switch knows MAC addresses but few IPs. Sending any packet to an address makes
this computer look up its MAC (ARP), and devices answer that even when a firewall drops
pings. So one tiny UDP packet goes to each address and the answers are read from this
computer's ARP table. That only covers subnets this computer is directly on; for others the
packets make the router look the addresses up, which helps if the router is being scanned.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .model import Device
from .util import fmt_mac

AUTO = "auto"
MAX_ADDRESSES = 1024
CHUNK = 128  # read the ARP table between chunks, because small caches forget old entries
ANSWER_SECONDS = 1.5
RECHECK_SECONDS = 9  # an old ARP entry is used for 5 seconds, then asked for 3 times, 1 second apart
DISCARD_PORT = 9
MAX_IPS_PER_MAC = 4  # more than this is a router answering for other devices (proxy ARP)

_ARP_LINE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b.*?\b((?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})\b", re.I)


def parse_subnets(text: str) -> list[ipaddress.IPv4Network]:
    """Subnets to look up, from "192.168.1.0/24, 10.0.5.0/24". Raises ValueError with a usable message."""
    subnets = []
    for part in re.split(r"[\s,;]+", text.strip()):
        try:
            net = ipaddress.IPv4Network(part, strict=False)
        except ValueError:
            raise ValueError(f"'{part}' isn't a subnet. Use a form like 192.168.1.0/24.") from None
        if not net.is_private:
            raise ValueError(f"{net} is a public address range; only private networks can be looked up.")
        subnets.append(net)
    subnets = list(ipaddress.collapse_addresses(subnets))
    if sum(n.num_addresses for n in subnets) > MAX_ADDRESSES:
        raise ValueError(f"That's too many addresses to look up; the limit is {MAX_ADDRESSES} (one /22 or four /24s).")
    return subnets


def own_address(toward: str) -> ipaddress.IPv4Address | None:
    """The private address this computer uses to reach ``toward`` (nothing is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((toward, DISCARD_PORT))
            ip = ipaddress.IPv4Address(s.getsockname()[0])
    except (OSError, ValueError):
        return None
    return ip if ip.is_private and not ip.is_loopback else None


def own_subnet(ip: ipaddress.IPv4Address, devices: list[Device]) -> tuple[ipaddress.IPv4Network, str]:
    """The subnet ``ip`` is on, and a remark if that isn't certain or not all of it can be looked up.

    Its size comes from a scanned switch with an address on the same subnet."""
    sizes = []
    for text in (a for d in devices for a in d.addresses):
        try:
            net = ipaddress.IPv4Interface(text).network
        except ValueError:
            continue
        if ip in net and net.prefixlen < 31:
            sizes.append(net)
    if not sizes:
        return (ipaddress.IPv4Network(f"{ip}/24", strict=False),
                "no scanned switch has an address on this computer's subnet, so its size is a guess")
    net = min(sizes, key=lambda n: n.prefixlen)
    if net.num_addresses > MAX_ADDRESSES:
        part = ipaddress.IPv4Network(f"{ip}/22", strict=False)
        return part, f"{net} is too large to look up in full, so only the part around this computer is"
    return net, ""


def parse_arp_table(text: str) -> dict[str, set[str]]:
    """MAC -> IPs, from ``arp -a`` on Windows or macOS, or Linux's /proc/net/arp."""
    table: dict[str, set[str]] = {}
    for line in text.splitlines():
        m = _ARP_LINE.search(line)
        if not m:
            continue
        octets = [int(x, 16) for x in re.split("[:-]", m[2])]
        if any(octets) and not octets[0] & 1:  # skip unanswered, broadcast and multicast entries
            table.setdefault(fmt_mac(bytes(octets)), set()).add(m[1])
    return table


def read_arp_table() -> dict[str, set[str]]:
    linux = Path("/proc/net/arp")
    if linux.exists():
        return parse_arp_table(linux.read_text(encoding="ascii", errors="replace"))
    args = ["arp", "-a"] if sys.platform == "win32" else ["arp", "-an"]
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    out = subprocess.run(args, capture_output=True, timeout=30, creationflags=flags, stdin=subprocess.DEVNULL)
    return parse_arp_table(out.stdout.decode(errors="replace"))


def _send(addresses: list[ipaddress.IPv4Address]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for ip in addresses:
            try:
                s.sendto(b"\0", (str(ip), DISCARD_PORT))
            except OSError:
                pass  # "port unreachable" from an earlier address, or no route


async def sweep(subnets: list[ipaddress.IPv4Network],
                progress: Callable[[str], None]) -> tuple[dict[str, str], dict[str, str] | None]:
    """MAC -> IP for the devices found, and those that certainly answered just now (None = can't tell)."""
    addresses = [ip for net in subnets for ip in net.hosts()]
    progress(f"looking up IP addresses in {', '.join(map(str, subnets))} ({len(addresses)} addresses) ...")
    found: dict[str, set[str]] = {}
    answered: dict[str, set[str]] | None = None
    try:
        # A computer lists addresses it looked up earlier for some time after a device has gone
        earlier = await asyncio.to_thread(read_arp_table)
        table: dict[str, set[str]] = {}
        for i in range(0, len(addresses), CHUNK):
            _send(addresses[i : i + CHUNK])
            await asyncio.sleep(ANSWER_SECONDS)
            table = await asyncio.to_thread(read_arp_table)
            for mac, ips in table.items():
                found.setdefault(mac, set()).update(ips)
        if any(ipaddress.IPv4Address(ip) in net for ips in earlier.values() for ip in ips for net in subnets):
            await asyncio.sleep(RECHECK_SECONDS)  # it checks those again when used, and drops the ones that are gone
            table = await asyncio.to_thread(read_arp_table)
        answered = {mac: (ips - earlier.get(mac, set())) | table.get(mac, set()) for mac, ips in found.items()}
    except (OSError, subprocess.SubprocessError) as exc:
        progress(f"  could not read this computer's ARP table: {exc}")

    def one_ip(macs: dict[str, set[str]]) -> dict[str, str]:
        result = {}
        for mac, ips in macs.items():
            inside = [ip for ip in map(ipaddress.IPv4Address, ips) if any(ip in net for net in subnets)]
            if 0 < len(inside) <= MAX_IPS_PER_MAC:
                result[mac] = str(min(inside))
        return result

    if answered is None:
        return one_ip(found), None
    confirmed = dict(sorted(one_ip(answered).items()))
    progress(f"  {len(confirmed)} device(s) answered")
    return one_ip(found), confirmed


def fill_ips(devices: list[Device], looked_up: dict[str, str]) -> None:
    """Give MAC table entries an IP from any scanned switch's ARP table, else from the sweep."""
    known = looked_up | {a.mac: a.ip for d in devices for a in d.arp}
    for d in devices:
        for m in d.mac_table:
            m.ip = m.ip or known.get(m.mac, "")
