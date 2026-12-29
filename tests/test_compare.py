"""Comparing scans, and looking up IP addresses.

    python -m unittest tests.test_compare -v
"""

from __future__ import annotations

import asyncio
import copy
import ipaddress
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from switchscan import sweep, watch
from switchscan.compare import (
    compare, compare_with, compare_with_previous, describe, earlier_scans, local_range, local_time)
from switchscan.demo import demo_walker_factory
from switchscan.hardware import parse_age, parse_environment
from switchscan.model import Device, Interface, InventoryItem, LogEntry, MacEntry, Neighbor, PoePort, Reading, StpInstance, Topology
from switchscan.report import change_rows, change_sentences, log_rows, port_summary, to_dot, write_reports, write_switch_folders
from switchscan.scanner import UNLIMITED, ScanOptions, scan


def network() -> Topology:
    ports = [Interface(None, f"Gi0/{i}", alias=f"desk {i}", oper_status="up", duplex="full (auto)", in_errors=5)
             for i in range(1, 5)]
    d = Device("10.0.0.2", "ssh", sys_name="sw1", sys_descr="IOS 15.2", uptime_seconds=100_000, interfaces=ports,
               neighbors=[Neighbor("CDP", "GigabitEthernet0/1", "core.corp.local", "Te1/1", remote_description="Cisco IOS Software",
                                  capabilities=["switch"])],
               mac_table=[MacEntry("00:11:22:00:00:01", "Gi0/2", ip="10.0.0.21"), MacEntry("00:11:22:00:00:02", "Gi0/3"),
                          MacEntry("00:11:22:00:00:99", "Gi0/1")],
               environment=[Reading("Fan", "", "OK")], poe=[PoePort("Gi0/2", "auto", "on", 4.0)],
               spanning_tree=[StpInstance("VLAN0001", root="this switch", topology_changes=3)],
               inventory=[InventoryItem("1", model="C2960", serial="ABC")])
    return Topology([d], [], [], scanned_at="2026-12-28T10:00:00+00:00")


def later(topo: Topology, hours: int = 1) -> Topology:
    new = copy.deepcopy(topo)
    new.scanned_at = (datetime.fromisoformat(topo.scanned_at) + timedelta(hours=hours)).isoformat()
    for d in new.devices:
        d.uptime_seconds += hours * 3600
    return new


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.old = network()
        self.new = later(self.old)
        self.sw = self.new.devices[0]

    def changes(self) -> list[str]:
        return [describe(c).removeprefix("sw1: ") for c in compare(self.old, self.new)]

    def test_nothing_changed(self):
        self.assertEqual(self.changes(), [])

    def test_ports_and_errors(self):
        a, b, c, d = self.sw.interfaces
        b.duplex, c.in_errors, d.alias = "half (auto)", 40, ""
        a.speed_mbps, self.old.devices[0].interfaces[0].speed_mbps = 100, 1000
        self.assertEqual(self.changes(), [
            "Gi0/2 (desk 2) duplex changed: full -> half", "Gi0/3 (desk 3) input errors went up: 5 -> 40",
            "Gi0/1 (desk 1) speed dropped: 1000 Mbps -> 100 Mbps. Normal for a device going to sleep; "
            "otherwise it can mean a bad cable", "Gi0/4 description removed: desk 4"])

    def unplug(self, port: Interface) -> None:
        port.oper_status, port.duplex, port.speed_mbps = "down", "auto", None
        self.sw.mac_table = [m for m in self.sw.mac_table if m.port != port.name]

    def test_unplugging_a_cable_is_one_line_of_information(self):
        self.unplug(self.sw.interfaces[1])
        self.sw.poe = []
        self.assertEqual(self.changes(), ["Gi0/2 (desk 2) went down. Device 00:11:22:00:00:01 (10.0.0.21) left."])
        self.assertEqual(compare(self.old, self.new)[0].level, "info")
        self.old, self.new = self.new, later(self.old, 2)
        self.assertEqual(self.changes(), ["Gi0/2 (desk 2) came up. Device 00:11:22:00:00:01 (10.0.0.21) appeared."])

    def test_ports_that_must_stay_up_come_first_as_warnings(self):
        for i in (1, 3):
            self.unplug(self.sw.interfaces[i])
        self.sw.poe = []
        self.assertEqual(watch.mark(self.new.devices, "4, nothing"), ["nothing"])
        self.assertEqual([(c.item, c.level) for c in compare(self.old, self.new)],
                         [("Gi0/4 (desk 4)", "warning"), ("Gi0/2 (desk 2)", "info")])
        self.assertEqual(watch.down_ports(self.sw), ["Gi0/4 (desk 4) should always be up, but it is down"])

    def test_uplink_and_err_disabled_are_warnings(self):
        up, port = self.sw.interfaces[:2]
        self.unplug(up)
        self.unplug(port)
        port.err_disabled = True
        self.sw.neighbors, self.sw.poe = [], []
        watch.mark(self.old.devices, "")
        watch.mark(self.new.devices, "")  # its neighbor is gone, so only the earlier scan knows it is an uplink
        compare_with(self.new, self.old)
        changes = self.new.changes
        self.assertEqual(up.watch, watch.UPLINK)
        self.assertEqual([c.level for c in changes], ["warning", "warning"])
        self.assertIn("Neighbor core is gone. Device 00:11:22:00:00:99 left.", changes[0].details)
        self.assertIn("err-disabled", changes[1].details)

    def test_which_ports_an_entry_means(self):
        d = Device("10.0.0.2", "ssh", sys_name="sw1.corp.local")
        nas, vlan = Interface(None, "Gi1/0/4", alias="NAS (Synology)"), Interface(None, "Vlan4")
        for entry in ("4", "04", "gigabitethernet1/0/4", "nas", "sw1:4", "10.0.0.2:NAS"):
            self.assertTrue(watch.matches(entry, d, nas), entry)
        for entry in ("14", "Gi1/0/40", "na", "sw2:4", "syno"):
            self.assertFalse(watch.matches(entry, d, nas), entry)
        self.assertFalse(watch.matches("4", d, vlan))

    def test_uplinks_are_recognised_and_soften_only_other_link_messages(self):
        self.sw.interfaces[2].alias = "Uplink to TP-Link port 7"
        watch.mark(self.new.devices, "")
        self.assertEqual([i.watch for i in self.sw.interfaces], ["uplink", "", "uplink", ""])
        self.sw.log = [LogEntry("", 3, "LINK-3-UPDOWN", "", "Gi0/2"), LogEntry("", 3, "LINK-3-UPDOWN", "Interface GigabitEthernet0/3, changed state to down", "Gi0/3"),
                       LogEntry("", 3, "LINK-3-UPDOWN", "Interface GigabitEthernet0/3, changed state to up", "Gi0/3"),
                       LogEntry("", 4, "PM-4-ERR_DISABLE", "", "Gi0/2")]
        self.assertEqual([r[1] for r in log_rows(self.sw)], ["info", "error", "info", "warning"])

    def test_devices_appear_leave_and_move(self):
        self.sw.mac_table = [MacEntry("00:11:22:00:00:01", "GigabitEthernet0/4", ip="10.0.0.21"),
                             MacEntry("da:a1:19:00:00:05", "Gi0/2"), MacEntry("00:11:22:00:00:99", "Gi0/1")]
        self.assertEqual(self.changes(), [
            "da:a1:19:00:00:05 (randomised address) appeared. On sw1 Gi0/2 (desk 2)",
            "00:11:22:00:00:01 (10.0.0.21) moved: sw1 Gi0/2 (desk 2) -> sw1 Gi0/4 (desk 4)",
            "00:11:22:00:00:02 left or went quiet. On sw1 Gi0/3 (desk 3)"])

    def test_health_neighbors_and_restart(self):
        self.sw.uptime_seconds = 600
        self.sw.neighbors = []
        self.sw.environment[0].status = "FAULTY"
        self.sw.poe[0].oper = "faulty"
        self.sw.spanning_tree[0].root = "00aa.bbcc.0001 (priority 1)"
        self.sw.spanning_tree[0].topology_changes = 9  # counts from zero after a restart
        self.sw.inventory[0].serial = "XYZ"
        text = "\n".join(self.changes())
        for expected in ("restarted. Up for 0h 10m", "core is gone. On Gi0/1 (desk 1)", "Fan status changed: OK -> FAULTY",
                         "Gi0/2 (desk 2) power changed: on -> faulty", "root changed: this switch ->", "C2960 XYZ was added"):
            self.assertIn(expected, text)
        self.assertNotIn("topology changes", text)

    def test_switches_and_failures(self):
        self.new.devices.append(Device("10.0.0.3", "ssh", sys_name="sw2", mac_table=[MacEntry("00:11:22:00:00:07", "Gi0/1")]))
        self.assertEqual([describe(c) for c in compare(self.old, self.new)], ["sw2: 10.0.0.3 is new"])
        self.old, self.new = self.new, self.old
        self.assertEqual([describe(c) for c in compare(self.old, self.new)], ["sw2: 10.0.0.3 not found this time"])
        self.new.failures = [{"host": "10.0.0.3", "error": "timed out"}]
        self.assertEqual([describe(c) for c in compare(self.old, self.new)],
                         ["sw2: 10.0.0.3 could not be scanned this time. timed out"])

    def test_things_only_one_scan_read_are_not_changes(self):
        self.sw.mac_table, self.sw.environment, self.sw.poe, self.sw.spanning_tree, self.sw.inventory = [], [], [], [], []
        self.sw.uptime_seconds = None
        for i in self.sw.interfaces:
            i.duplex, i.in_errors = "", None
        self.assertEqual(self.changes(), [])

    def test_older_split_temperature_rows_and_other_protocol(self):
        self.old.devices[0].environment = [Reading("Temperature", "", "OK"), Reading("Temperature", "58 °C", "GREEN")]
        self.sw.environment = [Reading("Temperature", "58 °C", "OK")]
        self.sw.collected_via, self.sw.sys_descr = "snmp", "Cisco IOS Software ..."
        self.sw.interfaces.append(Interface(99, "Vlan1"))
        self.sw.interfaces[0].duplex = "full"
        self.assertEqual(self.changes(), [])

    def test_one_report_per_device_across_switches(self):
        def demo():
            return asyncio.run(scan(["10.0.99.1"], ScanOptions(depth=UNLIMITED, walker_factory=demo_walker_factory())))
        old, new = demo(), demo()
        self.assertEqual(compare(old, new), [])
        for d in old.devices:
            d.mac_table = [m for m in d.mac_table if m.mac != "3c:22:fb:10:00:01"]
        self.assertEqual([(c.switch, c.change) for c in compare(old, new)], [("access-sw1", "appeared")])


    def test_device_seen_only_on_the_link_between_switches(self):
        """Its port isn't known then, so finding it later isn't a move."""
        mac = "00:11:22:00:00:01"
        self.old.devices.append(Device(
            "10.0.0.3", "ssh", sys_name="sw2", interfaces=[Interface(None, "Gi0/14", alias="to sw1", oper_status="up")],
            neighbors=[Neighbor("CDP", "GigabitEthernet0/14", "sw1.home.arpa", "GigabitEthernet0/4", capabilities=["switch"])],
            mac_table=[MacEntry(mac, "Gi0/14", ip="10.0.0.21"), MacEntry("00:11:22:00:00:02", "Gi0/14")]))
        self.old.devices[1].uptime_seconds = 100_000
        self.old.devices[0].neighbors.append(
            Neighbor("CDP", "GigabitEthernet0/4", "sw2.home.arpa", "GigabitEthernet0/14", capabilities=["switch"]))
        placed, unplaced = later(self.old), later(self.old)
        unplaced.devices[0].mac_table = [m for m in unplaced.devices[0].mac_table if m.mac != mac]
        absent = later(unplaced)
        absent.devices[1].mac_table = [m for m in absent.devices[1].mac_table if m.mac != mac]

        def found(a: Topology, b: Topology) -> list[str]:
            return [describe(c) for c in compare(a, b)]

        self.assertEqual(found(unplaced, placed), [])
        self.assertEqual(found(placed, unplaced), [])
        self.assertEqual(found(absent, unplaced), [
            f"sw2: {mac} (10.0.0.21) appeared. Port not known: only seen on the link between switches"])
        self.assertEqual(found(unplaced, absent), [
            f"sw2: {mac} (10.0.0.21) left or went quiet. Port not known: only seen on the link between switches"])
        moved = later(self.old)
        next(m for m in moved.devices[0].mac_table if m.mac == mac).port = "Gi0/3"
        self.assertEqual(found(self.old, moved), [
            f"sw1: {mac} (10.0.0.21) moved: sw1 Gi0/2 (desk 2) -> sw1 Gi0/3 (desk 3)"])

    def test_unplugged_device_still_listed_by_the_next_switch(self):
        """sw2 remembers it for up to 5 minutes after its port on sw1 went down."""
        mac = "00:11:22:00:00:01"  # on Gi0/2
        self.old.devices.append(Device(
            "10.0.0.3", "ssh", sys_name="sw2", interfaces=[Interface(None, "Gi0/14", alias="to sw1", oper_status="up")],
            neighbors=[Neighbor("CDP", "GigabitEthernet0/14", "sw1.home.arpa", "GigabitEthernet0/4", capabilities=["switch"])],
            mac_table=[MacEntry(mac, "Gi0/14"), MacEntry("00:11:22:00:00:02", "Gi0/14")], uptime_seconds=100_000))
        self.old.devices[0].neighbors.append(
            Neighbor("CDP", "GigabitEthernet0/4", "sw2.home.arpa", "GigabitEthernet0/14", capabilities=["switch"]))
        self.old.devices[0].poe = []
        self.old.answered = {}
        for answered, expected in (({}, "left"), ({mac: "10.0.0.21"}, "left this port, but still answers")):
            self.new = later(self.old)
            self.sw = self.new.devices[0]
            self.unplug(self.sw.interfaces[1])
            self.new.answered = answered
            with self.subTest(answered=answered):
                self.assertEqual(self.changes(), [f"Gi0/2 (desk 2) went down. Device {mac} (10.0.0.21) {expected}."])

        self.new.answered = {}
        compare(self.old, self.new)
        forgotten = later(self.new)
        forgotten.devices[1].mac_table = [m for m in forgotten.devices[1].mac_table if m.mac != mac]
        self.assertEqual([describe(c) for c in compare(self.new, forgotten)], [])  # not reported a second time

    def test_unplugged_device_is_reported_once_and_comes_back(self):
        """Whether or not IPs were looked up, and though sw2 listed it all along."""
        mac = "00:11:22:00:00:01"  # on Gi0/2
        self.old.devices.append(Device(
            "10.0.0.3", "ssh", sys_name="sw2", interfaces=[Interface(None, "Gi0/14", alias="to sw1", oper_status="up")],
            neighbors=[Neighbor("CDP", "GigabitEthernet0/14", "sw1.home.arpa", "GigabitEthernet0/4", capabilities=["switch"])],
            mac_table=[MacEntry(mac, "Gi0/14"), MacEntry("00:11:22:00:00:02", "Gi0/14")], uptime_seconds=100_000))
        self.old.devices[0].neighbors.append(
            Neighbor("CDP", "GigabitEthernet0/4", "sw2.home.arpa", "GigabitEthernet0/14", capabilities=["switch"]))
        self.old.devices[0].poe = []

        def next_scan(a: Topology, b: Topology) -> tuple[list[str], Topology]:
            changes = [describe(c) for c in compare(a, b)]
            return changes, Topology.from_dict(json.loads(json.dumps(b.to_dict())))

        for answered in (None, {}):
            with self.subTest(answered=answered):
                first = later(self.old)
                first.answered = answered
                unplugged = later(first)
                self.sw = unplugged.devices[0]
                self.unplug(self.sw.interfaces[1])
                changes, unplugged = next_scan(first, unplugged)
                self.assertEqual(changes, [f"sw1: Gi0/2 (desk 2) went down. Device {mac} (10.0.0.21) left."])

                changes, still_listed = next_scan(unplugged, later(unplugged))
                self.assertEqual(changes, [])
                forgotten = later(still_listed)
                forgotten.devices[1].mac_table = [m for m in forgotten.devices[1].mac_table if m.mac != mac]
                self.assertEqual(next_scan(still_listed, forgotten)[0], [])

                back = later(first, 3)
                self.assertEqual(next_scan(still_listed, back)[0],
                                 [f"sw1: Gi0/2 (desk 2) came up. Device {mac} (10.0.0.21) appeared."])

    def test_quiet_devices_have_not_left(self):
        mac = "00:11:22:00:00:02"  # on Gi0/3
        present = list(self.sw.mac_table)
        self.sw.mac_table = [m for m in present if m.mac != mac]
        self.new.answered = {mac: "10.0.0.22"}
        self.assertEqual(self.changes(), [])
        self.assertEqual([e.port for e in self.new.quiet], ["Gi0/3"])

        saved = Topology.from_dict(json.loads(json.dumps(self.new.to_dict())))
        for macs, answered, expected in (
                (self.sw.mac_table, {mac: "10.0.0.22"}, []),  # still quiet
                (present, {}, []),  # heard again: it never left, so it isn't back either
                (self.sw.mac_table, {}, [f"{mac} (10.0.0.22) left. On sw1 Gi0/3 (desk 3)"]),
                (self.sw.mac_table, None, [f"{mac} (10.0.0.22) left or went quiet. On sw1 Gi0/3 (desk 3)"])):
            self.old, self.new = saved, later(saved)
            self.new.devices[0].mac_table, self.new.answered = macs, answered
            with self.subTest(expected=expected, answered=answered):
                self.assertEqual(self.changes(), expected)

        # Unplugged there, so it is somewhere else, whatever it answers
        self.new.devices[0].interfaces[2].oper_status, self.new.answered = "down", {mac: "10.0.0.22"}
        self.assertEqual(self.changes(), [f"Gi0/3 (desk 3) went down. Device {mac} (10.0.0.22) left this port, but still answers."])

    def test_devices_that_answer_but_were_never_on_a_switch(self):
        mac = "3c:a9:ab:f5:af:18"
        self.new.answered = {mac: "10.0.0.77", "00:11:22:00:00:01": "10.0.0.21", "00:aa:00:00:00:01": "10.0.0.2"}
        self.assertEqual(self.changes(), [])  # the earlier scan didn't look, so it may not be new
        self.assertEqual([(e.mac, e.ip, e.switch) for e in self.new.quiet], [(mac, "10.0.0.77", "")])  # not the switch
        self.old.answered = {}
        self.assertEqual(self.changes(), [
            f"{mac} (10.0.0.77) appeared for the first time. It answered, but isn't on a switch's list yet"])

        saved = Topology.from_dict(json.loads(json.dumps(self.new.to_dict())))
        self.old, self.new = saved, later(saved)
        self.assertEqual(self.changes(), [])
        self.new.devices[0].mac_table.append(MacEntry(mac, "Gi0/2"))  # now a switch hears it: nothing new
        self.assertEqual((self.changes(), self.new.quiet), ([], []))
        self.new.devices[0].mac_table.pop()
        self.new.answered = {}
        self.assertEqual(self.changes(), [f"{mac} (10.0.0.77) left. It wasn't on a switch's list"])

    def test_moving_towards_a_switch_that_was_not_scanned_is_a_move(self):
        next(m for m in self.sw.mac_table if m.mac == "00:11:22:00:00:02").port = "Gi0/1"  # leads to "core"
        self.assertEqual(self.changes(), ["00:11:22:00:00:02 moved: sw1 Gi0/3 (desk 3) -> sw1 Gi0/1 (desk 1)"])


class SavedTest(unittest.TestCase):
    def setUp(self):
        self.old = network()
        self.new = later(self.old)

    def test_previous_scan_and_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old, new = network(), later(network())
            write_reports(old, base / "2026-12-28_10-00-00")
            (base / "2026-12-28_10-30-00").mkdir()  # an unreadable one in between is passed over
            (base / "2026-12-28_10-30-00" / "topology.json").write_text("broken")
            write_reports(network(), base / "2026-12-28_12-00-00")  # later, so not "previous"
            out = base / "2026-12-28_11-00-00"
            self.assertEqual(list(earlier_scans(base / "2026-12-28_09-00-00")), [])

            compare_with_previous(new, out)
            self.assertIn("no changes since", change_rows(new)[0][4])
            new.devices[0].interfaces[0].oper_status = "down"
            compare_with_previous(new, out)
            write_reports(new, out)
            self.assertIn("info,Port,Gi0/1 (desk 1),went down", (out / "changes.csv").read_text(encoding="utf-8"))
            self.assertIn("Gi0/1 (desk 1) went down", (out / "scan.log").read_text(encoding="utf-8"))
            self.assertEqual(Topology.from_dict(new.to_dict()).changes, new.changes)

    def test_returning_devices(self):
        def run(hours: int, *macs: str) -> list[str]:
            topo = later(network(), hours)
            topo.devices[0].mac_table = [MacEntry(f"00:11:22:00:00:0{m}", "Gi0/2") for m in macs]
            out = base / f"2026-12-28_{10 + hours}-00-00"
            compare_with_previous(topo, out)
            write_reports(topo, out)
            return [f"{c.item[-2:]} {c.change}, {c.details}" for c in topo.changes]

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            run(0, "1", "2")
            # A scan from an older version, without the summary of what earlier ones saw
            path = base / "2026-12-28_10-00-00" / "topology.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            del data["seen_before"], data["last_ips"], data["devices"][0]["addresses"]
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual([c[:7] for c in run(1, "1")], ["02 left"])
            run(2, "1")
            shutil.rmtree(base / "2026-12-28_10-00-00")  # still remembered without the scan itself
            changes = run(3, "1", "2", "3")
            self.assertEqual(changes, [
                f"02 came back, On sw1 Gi0/2 (desk 2), last seen {local_time('2026-12-28T10:00:00+00:00')}",
                "03 appeared for the first time, On sw1 Gi0/2 (desk 2)"])
            self.assertRegex(changes[0], r"last seen \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")

    def test_quiet_devices_are_named_with_their_last_port(self):
        """Including one that an older version had already reported as gone."""
        known, new = "36:b1:3f:33:99:1e", "3c:a9:ab:f5:af:18"
        with tempfile.TemporaryDirectory() as tmp:
            for hours, answered in enumerate((None, None, {}, {known: "10.0.0.8", new: "10.0.0.9"})):
                topo = later(network(), hours)
                topo.answered = answered
                if hours == 0:
                    topo.devices[0].mac_table.append(MacEntry(known, "Gi0/4"))
                out = Path(tmp) / str(hours)
                compare_with_previous(topo, out)
                write_reports(topo, out)
            back, first = [describe(c) for c in topo.changes]
            self.assertRegex(back, rf"^sw1: {known} \(10.0.0.8, randomised address\) came back\. It answered, but isn't on a "
                                   r"switch's list right now\. Last on sw1 Gi0/4 \(desk 4\), last seen 2026-")
            self.assertIn(f"{new} (10.0.0.9) appeared for the first time", first)
            log = (out / "scan.log").read_text(encoding="utf-8")
            self.assertIn("2 device(s) answered, but aren't on a switch's list right now:", log)
            self.assertIn(f"  {known} (10.0.0.8), last on sw1 Gi0/4 (desk 4), randomised address\n", log)
            self.assertIn(f"  {new} (10.0.0.9), not seen on a switch yet\n", log)
            self.assertIn(f"{known},10.0.0.8,sw1,Gi0/4 (desk 4),randomised address",
                          (out / "quiet_devices.csv").read_text(encoding="utf-8"))
            self.assertEqual([r[2] for r in change_sentences(topo)], ["Device", "Device", "Quiet", "Quiet"])

    def test_scans_saved_with_only_the_macs_that_answered(self):
        data = network().to_dict() | {"answered": ["36:b1:3f:33:99:1e"]}
        old = Topology.from_dict(data)
        new = later(old)
        new.answered = {"36:b1:3f:33:99:1e": "10.0.0.8"}
        self.assertEqual(compare(old, new), [])
        self.assertEqual(len(new.quiet), 1)

    def test_last_known_ip_of_a_device_that_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            for hours, macs in enumerate(([MacEntry("00:11:22:00:00:01", "Gi0/2", ip="192.168.68.63")],
                                          [MacEntry("00:11:22:00:00:01", "Gi0/2")],
                                          [MacEntry("00:11:22:00:00:02", "Gi0/3")])):
                topo = later(network(), hours)
                topo.devices[0].mac_table = macs
                out = Path(tmp) / str(hours)
                compare_with_previous(topo, out)
                write_reports(topo, out)
                if hours == 1:  # as saved by the version that remembered MACs but not IPs
                    data = json.loads((out / "topology.json").read_text(encoding="utf-8"))
                    del data["last_ips"]
                    (out / "topology.json").write_text(json.dumps(data), encoding="utf-8")
            self.assertIn("00:11:22:00:00:01 (last known IP 192.168.68.63) left or went quiet", [f"{c.item} {c.change}" for c in topo.changes])

    def test_worse_temperature_is_a_change(self):
        rows = parse_environment("TEMPERATURE is OK\nTemperature Value: 85 Degree Celsius\nTemperature State: YELLOW\n")
        self.assertEqual(rows[0].status, "OK, YELLOW")
        self.old.devices[0].environment, self.new.devices[0].environment = [Reading("Temperature", "58 °C", "OK")], rows
        (change,) = compare(self.old, self.new)
        self.assertEqual((change.before, change.after, change.level), ("OK", "OK, YELLOW", "warning"))

    def test_time_ranges(self):
        self.assertRegex(local_range("2026-06-24T12:08+00:00", "2026-06-24T12:39+00:00"),
                         r"^2026-06-24 \d\d:08 to \d\d:39$")
        self.assertRegex(local_range("2026-06-20T12:08+00:00", "2026-06-24T12:39+00:00"),
                         r"^2026-06-20 \d\d:08 to 2026-06-24 \d\d:39$")
        self.assertRegex(local_range("", "2026-06-24T12:39+00:00"), r"^2026-06-24 \d\d:39$")
        self.assertEqual(local_range("", ""), "")

    def test_every_ip_on_a_port_is_listed_once(self):
        d = network().devices[0]
        d.mac_table = [MacEntry(f"00:11:22:00:01:{i:02}", "Gi0/4", vlan=v, ip=f"10.0.0.{i}")
                       for i in range(12, 0, -1) for v in (1, 2)]
        self.assertEqual(port_summary(d)[3]["ips"], ", ".join(f"10.0.0.{i}" for i in range(1, 13)))

    def test_port_names_in_long_and_short_form(self):
        d = Device("h", "ssh", interfaces=[Interface(None, "Gi0/11")],
                   neighbors=[Neighbor("CDP", "GigabitEthernet0/11", "hm-sw-02", "GigabitEthernet0/1")],
                   mac_table=[MacEntry("00:11:22:00:00:01", "GigabitEthernet0/11", ip="10.0.0.5")])
        port = port_summary(d)[0]
        self.assertEqual((port["neighbors"], port["mac_count"], port["ips"]),
                         ("hm-sw-02 (GigabitEthernet0/1)", 1, "10.0.0.5"))

    def test_no_repeated_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(network(), Path(tmp))
            write_switch_folders(network(), Path(tmp))
            files = list(Path(tmp).rglob("*.csv"))
            self.assertIn("poe.csv", {f.name for f in files})
            for f in files:
                header = f.read_text(encoding="utf-8").splitlines()[0].split(",")
                self.assertEqual(len(header), len(set(header)), f.name)

    def test_dot_line_break(self):
        topo = asyncio.run(scan(["10.0.99.1"], ScanOptions(walker_factory=demo_walker_factory())))
        topo.nodes[0].label = 'a"b\\c'
        self.assertIn('label="a\\"b\\\\c\\n10.0.99.1"', to_dot(topo))

    def test_ages_and_one_temperature_row(self):
        self.assertEqual(parse_age("3d23h"), (timedelta(days=3, hours=23), timedelta(days=4)))
        self.assertEqual(parse_age("1y2w"), (timedelta(days=379), timedelta(days=386)))
        self.assertEqual(parse_age("00:12:34"), (timedelta(minutes=12, seconds=34),) * 2)
        self.assertIsNone(parse_age("never"))
        rows = parse_environment("TEMPERATURE is OK\nTemperature Value: 58 Degree Celsius\nTemperature State: GREEN\n")
        self.assertEqual([(r.item, r.reading, r.status) for r in rows], [("Temperature", "58 °C", "OK")])
        rows = parse_environment("SYSTEM TEMPERATURE is OK\nFAN is OK\nSystem Temperature Value: 41 Degree Celsius\n"
                                 "System Temperature State: GREEN\nYellow Threshold : 66 Degree Celsius\n")
        self.assertEqual([(r.item, r.reading, r.status) for r in rows],
                         [("System temperature", "41 °C, yellow at 66 °C", "OK"), ("Fan", "", "OK")])


class SweepTest(unittest.TestCase):
    def test_subnets(self):
        self.assertEqual([str(n) for n in sweep.parse_subnets("192.168.1.7/24, 10.0.0.0/25 10.0.0.128/25")],
                         ["10.0.0.0/24", "192.168.1.0/24"])
        for bad in ("10.0.0.0/16", "8.8.8.0/24", "nope", "10.0.0.0/33", ""):
            with self.subTest(bad), self.assertRaises(ValueError):
                sweep.parse_subnets(bad)

    def test_arp_tables(self):
        self.assertEqual(sweep.parse_arp_table(
            "Interface: 192.168.1.5 --- 0x9\n  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"), {"aa:bb:cc:dd:ee:01": {"192.168.1.1"}})
        self.assertEqual(sweep.parse_arp_table("? (10.0.0.2) at 0:11:22:3:4:5 on en0 ifscope [ethernet]\n"
                                               "? (10.0.0.3) at (incomplete) on en0\n"), {"00:11:22:03:04:05": {"10.0.0.2"}})
        self.assertEqual(sweep.parse_arp_table("10.0.0.9  0x1  0x0  00:00:00:00:00:00  *  eth0"), {})
        sweep.read_arp_table()  # whatever this machine has, it must be readable

    def test_scan_fills_in_missing_ips(self):
        table = {"00:11:22:33:44:99": {"10.0.5.9", "192.0.2.1"}, "00:aa:00:00:00:01": {f"10.0.5.{i}" for i in range(20, 30)}}
        device = Device("10.0.5.1", "ssh", sys_name="sw", mac_table=[
            MacEntry("00:11:22:33:44:99", "Gi0/1"), MacEntry("00:aa:00:00:00:01", "Gi0/2")])
        opts = ScanOptions(ssh_device_type="cisco_ios", ssh_collector=lambda *_: device, sweep="10.0.5.0/24")
        with mock.patch.object(sweep, "_send") as send, mock.patch.object(sweep, "ANSWER_SECONDS", 0), \
                mock.patch.object(sweep, "RECHECK_SECONDS", 0), \
                mock.patch.object(sweep, "read_arp_table", return_value=table):
            topo = asyncio.run(scan(["10.0.5.1"], opts))
        self.assertEqual(sum(len(c.args[0]) for c in send.call_args_list), 254)
        self.assertEqual([m.ip for m in topo.devices[0].mac_table], ["10.0.5.9", ""])  # the second is proxy ARP
        self.assertIn("1 of 2 MAC addresses have an IP", topo.scan_log[-2])

    def test_subnet_size_comes_from_the_switch(self):
        def size(ip: str, *addresses: str) -> tuple[str, bool]:
            net, remark = sweep.own_subnet(ipaddress.IPv4Address(ip), [Device("h", "ssh", addresses=list(addresses))])
            return str(net), bool(remark)

        self.assertEqual(size("192.168.70.9", "10.0.0.1/24", "192.168.68.51/22"), ("192.168.68.0/22", False))
        self.assertEqual(size("192.168.70.9", "10.0.0.1/24", "192.168.70.1/32", "nonsense"), ("192.168.70.0/24", True))
        self.assertEqual(size("10.1.70.9", "10.1.0.1/16"), ("10.1.68.0/22", True))

        device = Device("192.168.68.51", "ssh", sys_name="sw", addresses=["192.168.68.51/22"],
                        mac_table=[MacEntry("00:11:22:33:44:99", "Gi0/1")])
        opts = ScanOptions(ssh_device_type="cisco_ios", ssh_collector=lambda *_: device, sweep=sweep.AUTO)
        with mock.patch.object(sweep, "_send") as send, mock.patch.object(sweep, "ANSWER_SECONDS", 0), \
                mock.patch.object(sweep, "RECHECK_SECONDS", 0), \
                mock.patch("switchscan.scanner.own_address", return_value=ipaddress.IPv4Address("192.168.68.60")), \
                mock.patch.object(sweep, "read_arp_table", return_value={"00:11:22:33:44:99": {"192.168.71.254"}}):
            topo = asyncio.run(scan(["192.168.68.51"], opts))
        self.assertEqual(sum(len(c.args[0]) for c in send.call_args_list), 1022)
        self.assertEqual(topo.devices[0].mac_table[0].ip, "192.168.71.254")

    def test_old_arp_entries_are_not_answers(self):
        gone, stays, fresh = {"00:11:22:00:00:01": {"10.0.5.1"}}, {"00:11:22:00:00:02": {"10.0.5.2"}}, {"00:11:22:00:00:03": {"10.0.5.3"}}
        tables = [gone | stays, gone | stays | fresh, stays]  # before, while asking, after the old entries were rechecked
        with mock.patch.object(sweep, "_send"), mock.patch.object(sweep, "ANSWER_SECONDS", 0), \
                mock.patch.object(sweep, "RECHECK_SECONDS", 0), \
                mock.patch.object(sweep, "read_arp_table", side_effect=tables):
            looked_up, answered = asyncio.run(sweep.sweep(sweep.parse_subnets("10.0.5.0/25"), lambda _: None))
        self.assertEqual(sorted(looked_up.values()), ["10.0.5.1", "10.0.5.2", "10.0.5.3"])
        self.assertEqual(answered, {"00:11:22:00:00:02": "10.0.5.2", "00:11:22:00:00:03": "10.0.5.3"})
        with mock.patch.object(sweep, "read_arp_table", side_effect=OSError("no arp")):
            self.assertEqual(asyncio.run(sweep.sweep(sweep.parse_subnets("10.0.5.0/25"), lambda _: None)), ({}, None))

    def test_nothing_is_sent_unless_asked(self):
        with mock.patch.object(sweep, "_send") as send:
            asyncio.run(scan(["10.0.99.1"], ScanOptions(walker_factory=demo_walker_factory())))
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
