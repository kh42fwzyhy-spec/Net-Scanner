"""Data model shared by the SNMP and SSH collectors and the report writers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class Interface:
    index: int | None
    name: str
    description: str = ""
    alias: str = ""
    type: str = ""
    speed_mbps: int | None = None
    admin_status: str = ""
    oper_status: str = ""
    mac: str = ""
    vlan: int | None = None
    duplex: str = ""  # "full", "half", with " (auto)" when negotiated, or "auto" while down
    # Counters since they were last cleared (usually the last reboot); None = not reported
    in_errors: int | None = None
    crc_errors: int | None = None
    out_errors: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None
    err_disabled: bool = False  # shut down by the switch itself after a fault (SSH scans only)
    watch: str = ""  # why it should always be up: "listed" by the user, or an "uplink"; see watch.py


@dataclass
class LogEntry:
    """One message from the switch's own log."""

    time: str  # as the switch shows it
    severity: int  # syslog: 0 emergency ... 7 debug
    code: str  # e.g. "LINK-3-UPDOWN"
    message: str
    port: str = ""
    utc: str = ""  # ISO 8601, when the real time could be worked out
    at_startup: bool = False  # logged before the switch knew the time; ``utc`` is when it booted


@dataclass
class Reading:
    """One temperature, fan, power supply or power budget."""

    item: str
    reading: str = ""
    status: str = ""


@dataclass
class PoePort:
    port: str
    admin: str
    oper: str
    watts: float
    max_watts: float | None = None
    device: str = ""
    poe_class: str = ""


@dataclass
class StpInstance:
    """Spanning tree for one VLAN (or MST instance)."""

    instance: str
    protocol: str = ""
    root: str = ""  # "this switch" or the root bridge's address
    root_port: str = ""
    topology_changes: int | None = None
    last_change: str = ""  # how long ago, as the switch shows it
    last_change_port: str = ""
    # ISO 8601. The switch rounds the age down, so the change was somewhere between these two times
    last_change_from_utc: str = ""  # "" = the time below is exact
    last_change_utc: str = ""
    blocked_ports: list[str] = field(default_factory=list)
    inconsistent_ports: list[str] = field(default_factory=list)


@dataclass
class InventoryItem:
    name: str
    description: str = ""
    model: str = ""
    version: str = ""
    serial: str = ""


@dataclass
class Neighbor:
    protocol: str  # "LLDP" or "CDP"
    local_port: str
    remote_name: str = ""
    remote_port: str = ""
    remote_port_description: str = ""
    remote_chassis_id: str = ""
    remote_mgmt_ip: str = ""
    remote_platform: str = ""
    remote_description: str = ""
    capabilities: list[str] = field(default_factory=list)


@dataclass
class MacEntry:
    mac: str
    port: str
    vlan: int | None = None
    status: str = "learned"
    ip: str = ""  # filled from the ARP table when the switch knows it


@dataclass
class ArpEntry:
    ip: str
    mac: str
    interface: str = ""


@dataclass
class Vlan:
    id: int
    name: str = ""


@dataclass
class Device:
    host: str
    collected_via: str
    sys_name: str = ""
    sys_descr: str = ""
    sys_object_id: str = ""
    uptime_seconds: int | None = None
    contact: str = ""
    location: str = ""
    chassis_id: str = ""
    addresses: list[str] = field(default_factory=list)  # its own, with the subnet size: "192.168.68.51/22"
    interfaces: list[Interface] = field(default_factory=list)
    neighbors: list[Neighbor] = field(default_factory=list)
    mac_table: list[MacEntry] = field(default_factory=list)
    arp: list[ArpEntry] = field(default_factory=list)
    vlans: list[Vlan] = field(default_factory=list)
    log: list[LogEntry] = field(default_factory=list)
    environment: list[Reading] = field(default_factory=list)
    poe: list[PoePort] = field(default_factory=list)
    spanning_tree: list[StpInstance] = field(default_factory=list)
    inventory: list[InventoryItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)  # worth knowing, but nothing went wrong
    # SSH only: CLI command -> raw output, saved to the switch's folder (not the topology JSON)
    raw_output: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def id(self) -> str:
        return self.sys_name or self.host

    @property
    def serial(self) -> str:
        return next((i.serial for i in self.inventory if i.serial), "")


@dataclass
class Node:
    id: str
    label: str
    kind: str  # "scanned", "neighbor" (seen via LLDP/CDP) or "host" (found in the MAC/ARP tables)
    mgmt_ip: str = ""
    platform: str = ""
    capabilities: list[str] = field(default_factory=list)


@dataclass
class Link:
    a: str
    a_port: str
    b: str
    b_port: str
    protocols: list[str] = field(default_factory=list)


@dataclass
class Endpoint:
    """Where a MAC address is physically attached, resolved across all switches."""

    mac: str
    ip: str
    vlan: int | None
    switch: str
    port: str
    edge: bool  # False = only ever seen on uplinks, so the real port is beyond the scan
    neighbor: str = ""  # LLDP/CDP name on that port, e.g. a phone the PC sits behind


@dataclass
class Change:
    """One difference from an earlier scan. ``before`` and ``after`` are blank where they don't apply."""

    switch: str
    kind: str  # "Port", "Device", "Neighbor", ...
    item: str
    change: str
    before: str = ""
    after: str = ""
    details: str = ""
    level: str = "info"  # or "warning"


@dataclass
class Topology:
    devices: list[Device]
    nodes: list[Node]
    links: list[Link]
    endpoints: list[Endpoint] = field(default_factory=list)
    failures: list[dict] = field(default_factory=list)  # {"host": ..., "error": ...}
    include_hosts: bool = False  # host computers (servers/PCs) were added as nodes and endpoints
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    compared_with: str = ""  # scanned_at of the earlier scan in ``changes``; "" = nothing to compare with
    changes: list[Change] = field(default_factory=list)
    # MAC -> scanned_at of the last scan before this one that saw it, in any scan with the same name
    seen_before: dict[str, str] = field(default_factory=dict)
    answered: dict[str, str] | None = None  # MAC -> IP of what answered when IPs were looked up; None = not looked up
    # Devices that answered but are on no switch's list now, with the last port a saved scan has for them ("" = none)
    quiet: list[Endpoint] = field(default_factory=list)
    names: dict[str, str] = field(default_factory=dict)  # MAC -> the user's name for the device; see names.py
    already_left: list[str] = field(default_factory=list)  # MACs reported as gone that a switch still lists
    last_ips: dict[str, str] | None = None  # MAC -> its last known IP in those scans; None = not looked up
    # What the scan did, line by line; saved as scan.log (not in the topology JSON)
    scan_log: list[str] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("scan_log")
        for d in data["devices"]:
            d.pop("raw_output", None)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> Topology:
        """Rebuild a topology from ``to_dict()`` output (a saved ``topology.json``)."""
        try:
            devices = []
            for d in data["devices"]:
                d = dict(d)
                for key, row_type in (("interfaces", Interface), ("neighbors", Neighbor),
                                      ("mac_table", MacEntry), ("arp", ArpEntry), ("vlans", Vlan), ("log", LogEntry), ("environment", Reading),
                                      ("poe", PoePort), ("spanning_tree", StpInstance),
                                      ("inventory", InventoryItem)):
                    d[key] = [row_type(**row) for row in d.get(key, [])]
                devices.append(Device(**d))
            answered = data.get("answered")
            if isinstance(answered, list):  # an older version saved only the MACs
                answered = dict.fromkeys(answered, "")
            return cls(
                devices=devices,
                nodes=[Node(**n) for n in data["nodes"]],
                links=[Link(**l) for l in data["links"]],
                endpoints=[Endpoint(**e) for e in data.get("endpoints", [])],
                failures=[{"host": f["host"], "error": f["error"]} for f in data.get("failures", [])],
                include_hosts=bool(data.get("include_hosts", False)),
                compared_with=str(data.get("compared_with", "")),
                changes=[Change(**c) for c in data.get("changes", [])],
                seen_before=dict(data.get("seen_before", {})),
                answered=answered,
                quiet=[Endpoint(**e) for e in data.get("quiet", [])],
                names=dict(data.get("names", {})),
                already_left=list(data.get("already_left", [])),
                last_ips=None if data.get("last_ips") is None else dict(data["last_ips"]),
                scanned_at=str(data.get("scanned_at", "")),
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"not a switchscan topology file ({exc})") from exc
