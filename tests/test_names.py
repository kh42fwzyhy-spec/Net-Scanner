"""The user's names for devices.

    python -m unittest tests.test_names -v
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from switchscan.compare import compare_with, known_devices, summary_lines
from switchscan.demo import demo_walker_factory
from switchscan.model import MacEntry, Topology
from switchscan.names import load_names, put_names, save_names, set_names
from switchscan.report import write_reports
from switchscan.scanner import ScanOptions, scan
from tests.test_compare import later, network

PS5 = "28:40:dd:17:24:9c"


class NamesTest(unittest.TestCase):
    def test_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "names.txt"
            save_names({PS5: " PS5 ", "00:11:22:00:00:01": ""}, path)
            self.assertEqual(load_names(path), {PS5: "PS5"})
            path.write_bytes("\ufeff# mine\r\n2840.DD17.249C = PS5 = living room\r\n\r\nnonsense\r\n"
                             "28-40-DD-17-24-9D=Caf\u00e9\r\n00:11:22:00:00:01 =\r\n".encode())
            names = load_names(path)
            self.assertEqual(names, {PS5: "PS5 = living room", "28:40:dd:17:24:9d": "Caf\u00e9"})
            del names["28:40:dd:17:24:9d"]
            save_names(names | {"00:11:22:00:00:02": "NAS"}, path)
            self.assertEqual(path.read_text(encoding="utf-8").splitlines(), [
                "# mine", "2840.DD17.249C = PS5 = living room", "", "nonsense", "00:11:22:00:00:01 =",
                "00:11:22:00:00:02 = NAS"])
            path.write_bytes("28:40:dd:17:24:9c = Caf\u00e9".encode("cp1252"))
            self.assertEqual(load_names(path), {PS5: "Caf\u00e9"})
            with self.assertRaises(OSError):
                load_names(Path(tmp) / "missing.txt")

    def test_names_in_text(self):
        names = {PS5: "PS5"}
        self.assertEqual(put_names(f"Device {PS5} (last known IP 10.0.0.5) left.", names),
                         f"Device PS5 ({PS5}, last known IP 10.0.0.5) left.")
        self.assertEqual(put_names(f"{PS5} appeared, aa:bb:cc:dd:ee:ff left", names),
                         f"PS5 ({PS5}) appeared, aa:bb:cc:dd:ee:ff left")
        self.assertEqual(put_names(f"{PS5}:01", names), f"{PS5}:01")

    def test_reports(self):
        old = network()
        old.devices[0].mac_table.append(MacEntry(PS5, "Gi0/3", ip="10.0.0.65"))
        new = later(old)
        new.devices[0].mac_table.pop()
        port = new.devices[0].interfaces[2]
        port.oper_status, port.speed_mbps = "down", None
        new.answered = {"3c:a9:ab:f5:af:18": "10.0.0.77"}
        set_names(new, {PS5: "PS5", "00:11:22:00:00:01": "Steam Deck", "3c:a9:ab:f5:af:18": "Phone"})
        compare_with(new, old)
        text = "\n".join(summary_lines(new))
        self.assertIn(f"Device PS5 ({PS5}, 10.0.0.65) left.", text)
        self.assertIn("Phone (3c:a9:ab:f5:af:18, 10.0.0.77)", text)
        self.assertNotIn("PS5", new.changes[0].details)  # the data keeps to MAC addresses
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(new, Path(tmp))
            files = {f.name: f.read_text(encoding="utf-8") for f in Path(tmp).iterdir()}
        for name, expected in (("changes.csv", f"Device PS5 ({PS5}, 10.0.0.65) left."), ("scan.log", "PS5"),
                               ("topology.html", "PS5"), ("quiet_devices.csv", ",Phone"),
                               ("mac_table.csv", "10.0.0.21,learned,Steam Deck"), ("ports.csv", "10.0.0.21,Steam Deck")):
            self.assertIn(expected, files[name], name)
        self.assertEqual(Topology.from_dict(new.to_dict()).names, new.names)

        rows = known_devices(new, new.names | {"00:aa:00:00:00:09": "Old laptop"})
        self.assertIn(("Steam Deck", "00:11:22:00:00:01", "10.0.0.21", "sw1 Gi0/2 (desk 2)"), rows)
        self.assertIn(("Phone", "3c:a9:ab:f5:af:18", "10.0.0.77", ""), rows)
        self.assertEqual(rows[-1], ("Old laptop", "00:aa:00:00:00:09", "", ""))

    def test_map(self):
        topo = asyncio.run(scan(["10.0.99.1"], ScanOptions(walker_factory=demo_walker_factory(), include_hosts=True)))
        node = next(n for n in topo.nodes if n.kind == "host" and n.platform.startswith("MAC "))
        before = node.label
        set_names(topo, {node.platform[4:21]: "Printer"})
        self.assertEqual(node.label, "Printer")
        set_names(topo, {})
        self.assertEqual(node.label, before)


if __name__ == "__main__":
    unittest.main()
