"""Port error counters, switch log messages and the scan log.

    python -m unittest tests.test_health -v
"""

from __future__ import annotations

import asyncio
import csv
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from switchscan.demo import demo_walker_factory
from switchscan.health import MAX_LOG_ENTRIES, check_summary, describe, parse_interfaces, parse_log, port_errors
from switchscan.hardware import hardware_warnings, parse_environment, parse_inventory, parse_poe, parse_uptime
from switchscan.logtime import SwitchClock, display, mark_startup, note, parse_clock, resolve, unlabelled_is_local
from switchscan.model import Device, Interface, Link, LogEntry, Node, Topology
from switchscan.report import port_error_rows, write_reports
from switchscan.scanner import UNLIMITED, ScanOptions, check_duplex, scan
from switchscan.ssh_collect import build_device

NXOS = """\
mgmt0 is up
admin state is up,
Ethernet1/1 is up
admin state is up, Dedicated Interface
  Port description is 5 CRC
  RX
    10 unicast packets  20 multicast packets  0 broadcast packets
    1 runts  0 giants  8 CRC  0 no buffer
    9 input error  0 short frame  0 overrun   0 underrun  0 ignored
    0 input with dribble  4 input discard
  TX
    2 output error  0 collision  0 deferred  0 late collision
    0 lost carrier  0 no carrier  0 babble  6 output discard
"""
EOS = """\
Ethernet1 is up, line protocol is up (connected)
  Hardware is Ethernet, address is 001c.7300.0001 (bia 001c.7300.0001)
     0 runts, 0 giants
     3 input errors, 2 CRC, 0 alignment, 0 symbol, 1 input discards
     0 PAUSE input
     4 output errors, 0 collisions
     0 late collision, 0 deferred, 5 output discards
"""


def demo():
    return asyncio.run(scan(["10.0.99.1"], ScanOptions(depth=UNLIMITED, walker_factory=demo_walker_factory())))


class ParseTest(unittest.TestCase):
    def test_nxos_and_eos_counters(self):
        self.assertEqual(parse_interfaces(NXOS), {"mgmt0": {}, "et1/1": {
            "in_errors": 9, "crc_errors": 8, "out_errors": 2, "in_discards": 4, "out_discards": 6, "alias": "5 CRC"}})
        self.assertEqual(parse_interfaces(EOS), {"et1": {
            "in_errors": 3, "crc_errors": 2, "out_errors": 4, "in_discards": 1, "out_discards": 5,
            "mac": "00:1c:73:00:00:01"}})
        self.assertEqual(parse_interfaces(""), {})

    def test_counters_reach_the_port_under_its_short_name(self):
        d = build_device("h", {"interfaces": [{"port": "Eth1/1", "status": "errDisable"}, {"port": "Eth1/2"}],
                               "details": parse_interfaces(NXOS)})
        self.assertEqual((d.interfaces[0].in_errors, d.interfaces[0].err_disabled), (9, True))
        self.assertEqual((d.interfaces[1].in_errors, d.interfaces[1].err_disabled), (None, False))
        self.assertEqual([i.name for i in port_errors(d)], ["Eth1/1"])
        self.assertIn("err-disabled, 9 input errors, 8 CRC", describe(d.interfaces[0]))

    def test_nxos_and_eos_log(self):
        log = parse_log(
            "2026 Dec 28 10:00:01 nx1 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/1 is down (Link failure)\n"
            "2026 Dec 28 10:00:02.123 nx1 %DAEMON-SLOT1-3-SYSTEM_MSG: something\n"
            "Dec 28 10:00:03 leaf1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state\n"
            "not a message\n")
        self.assertEqual([(e.time, e.severity, e.code) for e in log], [
            ("2026 Dec 28 10:00:01", 5, "ETHPORT-5-IF_DOWN_LINK_FAILURE"),
            ("2026 Dec 28 10:00:02.123", 3, "DAEMON-SLOT1-3-SYSTEM_MSG"),
            ("Dec 28 10:00:03", 5, "LINEPROTO-5-UPDOWN")])

    def test_only_the_newest_messages_are_kept(self):
        log = parse_log("\n".join(f"%SYS-6-N: {i}" for i in range(MAX_LOG_ENTRIES + 5)))
        self.assertEqual((len(log), log[-1].message), (MAX_LOG_ENTRIES, str(MAX_LOG_ENTRIES + 4)))


NOW = datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc)


class LogTimeTest(unittest.TestCase):
    def utc(self, times, clock=None, local=False):
        log = [LogEntry(t, 5, "X-5-Y", "") for t in times]
        resolve(log, clock or SwitchClock("EST", timedelta(hours=-5)), local, NOW)
        return [e.utc.replace("+00:00", "") for e in log]

    def test_mixed_zones_and_missing_years(self):
        self.assertEqual(self.utc(["Jan  2 10:00:00", "Jan  2 05:30:00.123 EST", "*Dec 31 23:00:00 EST",
                                   "Jul  1 08:00:00 EDT", "2026 Jan  1 01:00:00", "Feb 29 01:00:00"]),
                         ["2026-01-02T10:00:00", "2026-01-02T10:30:00", "2026-01-01T04:00:00",
                          "2025-07-01T12:00:00", "2026-01-01T01:00:00", "2024-02-29T01:00:00"])

    def test_uncertain_times_are_left_alone(self):
        self.assertEqual(self.utc(["3w2d", "00:00:31", "", "*Mar  1 00:01:02", "Jan  1 01:00:00 XYZ"]), [""] * 5)
        self.assertEqual(self.utc(["Jan  1 01:00:00"], SwitchClock(is_set=False)), [""])
        self.assertEqual(self.utc(["Jan  1 01:00:00"], SwitchClock(), local=True), [""])

    def test_startup_messages_are_dated_by_the_boot(self):
        def shown(now: datetime, booted: datetime, *times: str) -> list[str]:
            log = [LogEntry(t, 5, "SYS-5-RESTART", "") for t in times]
            clock = SwitchClock("UTC", timedelta(0))
            resolve(log, clock, False, now)
            mark_startup(log, booted, clock)
            return ["startup" if e.at_startup else e.utc[:16] for e in log]

        booted = datetime(2026, 12, 24, 21, 5, tzinfo=timezone.utc)
        times = ("*Mar  1 00:00:31", "Jan  2 2006 00:00:40", "*Jan  2 00:00:45.123", "Jan  2 00:01:10", "*Dec 24 21:06:00", "Dec 25 08:00:00")
        expected = ["startup"] * 4 + ["2026-12-24T21:06", "2026-12-25T08:00"]
        self.assertEqual(shown(datetime(2026, 12, 29, tzinfo=timezone.utc), booted, *times), expected)
        # Once it really is January, only the order of the messages gives it away
        self.assertEqual(shown(datetime(2027, 1, 3, tzinfo=timezone.utc), booted, times[2], times[5]),
                         ["startup", expected[5]])
        entry = LogEntry("*Jan  2 00:00:45", 5, "", "", utc="2026-12-24T21:05:00+00:00", at_startup=True)
        self.assertRegex(display(entry), r"^2026-12-2\d \d\d:\d\d:\d\d$")
        self.assertEqual(note(entry), "startup, clock not set")
        unknown = LogEntry("3w2d", 5, "", "")
        self.assertEqual((display(unknown), note(unknown)), ("", "time not known"))

    def test_clock(self):
        c = parse_clock("*07:01:10.5 EST Fri Jan 2 2026\n", NOW)
        self.assertEqual((c.zone, c.offset, c.error), ("EST", timedelta(hours=-5), timedelta(seconds=70)))
        self.assertEqual(parse_clock("20:00:00 CST Fri Jan 2 2026", NOW).offset, timedelta(hours=8))  # China
        self.assertEqual(parse_clock("06:00:00 CST Fri Jan 2 2026", NOW).offset, timedelta(hours=-6))
        self.assertEqual(parse_clock("Fri Jan  2 07:00:00 2026\nTimezone: US/Eastern", NOW).offset, timedelta(hours=-5))
        self.assertIsNone(parse_clock("07:22:00 HOME Fri Jan 2 2026", NOW).offset)
        self.assertFalse(parse_clock("*00:22:00 UTC Mon Mar 1 1993", NOW).is_set)
        self.assertIsNone(parse_clock("garbage", NOW).offset)

    def test_what_a_missing_label_means(self):
        self.assertFalse(unlabelled_is_local("cisco_ios", ""))
        self.assertFalse(unlabelled_is_local("cisco_ios", "service timestamps log datetime localtime show-timezone"))
        self.assertTrue(unlabelled_is_local("cisco_ios", "service timestamps log datetime msec localtime"))
        self.assertTrue(unlabelled_is_local("cisco_nxos", ""))


class HardwareTest(unittest.TestCase):
    def test_uptime(self):
        self.assertEqual(parse_uptime("3 days, 23 hours, 57 minutes"), 3 * 86400 + 23 * 3600 + 57 * 60)
        self.assertEqual(parse_uptime("1 day(s), 2 hour(s), 3 minute(s), 4 second(s)"), 93784)
        self.assertIsNone(parse_uptime(""))

    def test_stacked_environment_and_faults(self):
        readings = parse_environment(
            "Switch   FAN     Speed   State   Airflow direction\n"
            "---------------------------------------------------\n"
            "  1       1       5280     OK     Front to Back\n"
            "FAN PS-1 is OK\nFAN PS-2 is NOT PRESENT\n"
            "Switch 1: SYSTEM TEMPERATURE is OK\n"
            "Inlet Temperature Value: 91 Degree Celsius\nTemperature State: RED\n"
            "SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts\n"
            "1A  PWR-C1-715WAC       LIT1234     OK               Good     Good     715/0\n"
            "1B  PWR-C1-715WAC       LIT1235     No Input Power   Bad      Bad      715/0\n"
            "2B  Not Present\n")
        self.assertIn(("Switch 1: Fan 1", "5280 rpm", "OK"), [(r.item, r.reading, r.status) for r in readings])
        self.assertEqual(hardware_warnings(Device("h", "ssh", environment=readings)), [
            "Switch 1: Inlet temperature: RED (91 °C)",
            "Power supply 1B: No Input Power, system power Bad (PWR-C1-715WAC, 715/0 W)"])

    def test_poe_modules_and_empty_output(self):
        ports, budget = parse_poe("Module   Available     Used     Remaining\n          (Watts)     (Watts)    (Watts)\n"
                                  "------   ---------   --------   ---------\n1           370.0       22.8       347.2\n"
                                  "Gi1/0/1   auto   on         22.8    AIR-AP2802I-B-K9    4     30.0\n")
        self.assertEqual((ports[0].port, ports[0].watts, ports[0].device), ("Gi1/0/1", 22.8, "AIR-AP2802I-B-K9"))
        self.assertEqual(budget[0].reading, "22.8 W of 370.0 W used")
        self.assertEqual((parse_poe(""), parse_environment(""), parse_inventory("")), (([], []), [], []))

    def test_clean_switch_and_unread_switch_look_different(self):
        clean = Device("h", "ssh", interfaces=[Interface(None, f"Gi0/{i}", in_errors=0) for i in range(16)])
        self.assertEqual(check_summary(clean), "16 ports checked, 0 with errors")
        self.assertEqual(port_error_rows(clean)[0][1], "16 ports checked, 0 with errors")
        self.assertIn("could not be read", port_error_rows(Device("h", "ssh"))[0][1])

    def test_duplex_mismatch(self):
        def switch(name, duplex):
            return Device(name, "ssh", sys_name=name, interfaces=[Interface(None, "Gi0/1", duplex=duplex)])
        for other, expected in (("half (auto)", 1), ("full (auto)", 0), ("", 0), ("auto", 0)):
            a, b = switch("a", "full"), switch("b", other)
            topo = Topology([a, b], [Node("a", "a", "scanned"), Node("b", "b", "scanned")],
                            [Link("a", "GigabitEthernet0/1", "b", "Gi0/1")])
            self.assertEqual(len(check_duplex(topo)), expected, other)
            self.assertEqual(len(a.errors), expected)


class DemoTest(unittest.TestCase):
    def test_snmp_scan_finds_errors_and_log(self):
        devices = {d.sys_name: d for d in demo().devices}
        self.assertEqual([(i.name, i.in_errors, i.crc_errors) for i in port_errors(devices["access-sw1"])],
                         [("1/1/3", 1842, 1839)])
        log = devices["access-sw2"].log
        self.assertEqual([(e.code, e.port) for e in log], [
            ("PM-4-ERR_DISABLE", "Gi1/0/9"), ("LINK-3-UPDOWN", "Gi1/0/5"), ("LINK-3-UPDOWN", "Gi1/0/5")])
        self.assertEqual(log[0].time, "0d 01h 16m before scan")
        self.assertEqual(devices["core-sw1"].log, [])

    def test_saved_files(self):
        topo = demo()
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(topo, Path(tmp))
            text = (Path(tmp) / "scan.log").read_text(encoding="utf-8")
            self.assertRegex(text, r"\d\d:\d\d:\d\d      port error: 1/1/3: 1842 input errors, 1839 CRC")
            self.assertIn("2 port(s) with errors", text)  # core-sw1 only has discards
            with (Path(tmp) / "port_errors.csv").open(encoding="utf-8") as fh:
                self.assertEqual([r["port"] for r in csv.DictReader(fh)], ["Ethernet2", "1/1/3", "Gi1/0/5"])
            with (Path(tmp) / "switch_logs.csv").open(encoding="utf-8") as fh:
                self.assertEqual(len(list(csv.DictReader(fh))), 3)
            self.assertNotIn("scan_log", (Path(tmp) / "topology.json").read_text(encoding="utf-8"))

    def test_logs_can_be_skipped(self):
        opts = ScanOptions(depth=UNLIMITED, walker_factory=demo_walker_factory(), collect_logs=False)
        self.assertFalse(any(d.log for d in asyncio.run(scan(["10.0.99.1"], opts)).devices))


if __name__ == "__main__":
    unittest.main()
