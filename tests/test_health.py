"""Port error counters, switch log messages and the scan log.

    python -m unittest tests.test_health -v
"""

from __future__ import annotations

import asyncio
import csv
import tempfile
import unittest
from pathlib import Path

from switchscan.demo import demo_walker_factory
from switchscan.health import MAX_LOG_ENTRIES, describe, parse_counters, parse_log, port_errors
from switchscan.report import write_reports
from switchscan.scanner import UNLIMITED, ScanOptions, scan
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
        self.assertEqual(parse_counters(NXOS), {"mgmt0": {}, "et1/1": {
            "in_errors": 9, "crc_errors": 8, "out_errors": 2, "in_discards": 4, "out_discards": 6}})
        self.assertEqual(parse_counters(EOS), {"et1": {
            "in_errors": 3, "crc_errors": 2, "out_errors": 4, "in_discards": 1, "out_discards": 5}})
        self.assertEqual(parse_counters(""), {})

    def test_counters_reach_the_port_under_its_short_name(self):
        d = build_device("h", {"interfaces": [{"port": "Eth1/1", "status": "errDisable"}, {"port": "Eth1/2"}],
                               "counters": parse_counters(NXOS)})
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
