"""The desktop app: form validation, background scans, tables, map layout and the window.

    python -m unittest tests.test_gui -v

The window test is skipped where there is no display.
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from switchscan import gui_core as core
from switchscan.model import Device, Link, Node, Topology
from switchscan.scanner import UNLIMITED, ScanOptions


def run_job(job: core.ScanJob, timeout: float = 20) -> tuple[list[str], str, object]:
    """Start a job and wait for its final event: (log lines, kind, payload)."""
    job.start()
    log = []
    while True:
        kind, payload = job.events.get(timeout=timeout)
        if kind != "log":
            return log, kind, payload
        log.append(payload)


class FormTest(unittest.TestCase):
    def test_hosts(self):
        self.assertEqual(core.parse_hosts(" 10.0.0.1, sw2.corp.local;10.0.0.1\nfe80::1 "),
                         ["10.0.0.1", "sw2.corp.local", "fe80::1"])
        for bad in ("", "10.0.0.0/24", "http://10.0.0.1", "10.0.0.256", "10.0.0", "sw 1!", "-oops"):
            with self.subTest(bad), self.assertRaises(core.FormError):
                core.parse_hosts(bad)

    def test_snmp_v2c(self):
        opts = core.build_options(core.FormSettings(), core.Secrets(community="corp-ro"))
        self.assertEqual((opts.snmp.version, opts.snmp.community, opts.depth), ("2c", "corp-ro", UNLIMITED))
        opts = core.build_options(core.FormSettings(method="snmpv1", crawl=False), core.Secrets())
        self.assertEqual((opts.snmp.version, opts.snmp.community, opts.depth), ("1", "public", 0))

    def test_snmp_v3(self):
        form = core.FormSettings(method="snmpv3", snmp_user="netops", auth_proto="sha256")
        with self.assertRaisesRegex(core.FormError, "at least 8"):
            core.build_options(form, core.Secrets(auth_key="authpass123", priv_key="short"))
        snmp = core.build_options(form, core.Secrets(auth_key="authpass123", priv_key="privpass123")).snmp
        self.assertEqual((snmp.auth_protocol, snmp.auth_key, snmp.priv_protocol, snmp.priv_key),
                         ("sha256", "authpass123", "aes", "privpass123"))
        form.auth_proto = "none"  # no authentication means no privacy either
        snmp = core.build_options(form, core.Secrets(auth_key="left over", priv_key="left over")).snmp
        self.assertEqual((snmp.auth_key, snmp.priv_protocol, snmp.priv_key), ("", "none", ""))

    def test_ssh(self):
        form = core.FormSettings(method="ssh", ssh_user="admin", ssh_port="2222")
        with self.assertRaisesRegex(core.FormError, "SSH password"):
            core.build_options(form, core.Secrets())
        opts = core.build_options(form, core.Secrets(ssh_password="pw", enable_secret="en"))
        self.assertEqual((opts.ssh_device_type, opts.ssh_user, opts.ssh_password, opts.enable_secret, opts.ssh_port),
                         ("cisco_ios", "admin", "pw", "en", 2222))

    def test_numbers(self):
        for field, value in (("snmp_port", "70000"), ("max_devices", "0"), ("timeout", "nan"), ("retries", "x")):
            with self.subTest(field), self.assertRaises(core.FormError):
                core.build_options(core.FormSettings(**{field: value}), core.Secrets())

    def test_settings_round_trip_and_damage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "settings.json"
            saved = core.FormSettings(hosts="10.0.0.1", crawl=False, out_dir=tmp)
            core.save_settings(saved, path)
            self.assertEqual(core.load_settings(path), saved)
            path.write_text('{"hosts": 5, "crawl": false, "unknown": 1}', encoding="utf-8")
            loaded = core.load_settings(path)
            self.assertEqual((loaded.hosts, loaded.crawl), ("", False))
            for damaged in ("not json", "[]"):
                path.write_text(damaged, encoding="utf-8")
                self.assertEqual(core.load_settings(path).method, "snmpv2c")


class ScanJobTest(unittest.TestCase):
    def test_demo_scan_is_saved_and_reopens(self):
        with tempfile.TemporaryDirectory() as tmp:
            log, kind, result = run_job(
                core.ScanJob([core.DEMO_HOST], core.demo_options(True), Path(tmp), "Lab: 1"))
            self.assertEqual(kind, "done")
            self.assertEqual(len(result.topo.devices), 3)
            self.assertTrue(any("access-sw1" in line for line in log))
            self.assertEqual(result.out_dir.parent, Path(tmp) / "Lab_ 1")
            self.assertTrue((result.out_dir / "topology.html").exists())
            reopened = core.load_topology(result.out_dir / "topology.json")
            self.assertEqual(reopened.to_dict(), result.topo.to_dict())
            for table, columns in core.TABLES.items():
                rows = core.table_rows(reopened, table)
                self.assertEqual(rows, core.table_rows(result.topo, table))
                self.assertTrue(all(len(r) == len(columns) for r in rows), table)

    def test_nothing_saved_when_every_switch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, kind, result = run_job(core.ScanJob(["10.9.9.9"], core.demo_options(), Path(tmp)))
            self.assertEqual((kind, result.out_dir), ("done", None))
            self.assertIn("no SNMP response", result.topo.failures[0]["error"])
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_save_failure_keeps_the_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("")
            _, kind, result = run_job(core.ScanJob([core.DEMO_HOST], core.demo_options(), blocker))
            self.assertEqual((kind, result.out_dir, len(result.topo.devices)), ("done", None, 3))
            self.assertTrue(result.save_error)

    def test_stop_does_not_wait_for_an_open_ssh_session(self):
        started, release = threading.Event(), threading.Event()

        def stuck(host, device_type):
            started.set()
            release.wait(20)
            return Device(host=host, collected_via="ssh")

        with tempfile.TemporaryDirectory() as tmp:
            job = core.ScanJob(["10.0.0.1"], ScanOptions(ssh_device_type="cisco_ios", ssh_collector=stuck), Path(tmp))
            job.start()
            try:
                self.assertTrue(started.wait(10))
                began = time.monotonic()
                job.cancel()
                events = [job.events.get(timeout=5)]
                while events[-1][0] == "log":
                    events.append(job.events.get(timeout=5))
                self.assertEqual(events[-1][0], "cancelled")
                self.assertLess(time.monotonic() - began, 3)
            finally:
                release.set()
                job.thread.join(10)
            self.assertTrue(job.events.empty())
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_bad_files_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "topology.json"
            for text in ("nope", "[]", "{}", json.dumps({"devices": [{"x": 1}], "nodes": [], "links": []})):
                path.write_text(text, encoding="utf-8")
                with self.subTest(text), self.assertRaisesRegex(ValueError, "not a switchscan"):
                    core.load_topology(path)


class LayoutTest(unittest.TestCase):
    def test_no_overlaps_with_loops_islands_and_many_hosts(self):
        nodes = [Node(f"sw{i}", f"sw{i}", "scanned") for i in range(6)] + [Node("island", "island", "scanned")]
        links = [Link(f"sw{i}", "1", f"sw{j}", "2") for i, j in ((0, 1), (0, 2), (0, 3), (1, 2), (3, 4), (4, 5), (5, 0))]
        for i in range(6):
            for k in range(i * 9):
                nodes.append(Node(f"h{i}-{k}", "h", "host"))
                links.append(Link(f"sw{i}", str(k), f"h{i}-{k}", ""))
        links += [Link("sw0", "9", "sw0", "10"), Link("sw0", "1", "missing", "1")]
        pos = core.layout(Topology([], nodes, links))
        self.assertEqual(set(pos), {n.id for n in nodes})
        placed = list(pos.values())
        for i, (x1, y1) in enumerate(placed):
            for x2, y2 in placed[i + 1:]:
                self.assertTrue(abs(x1 - x2) >= 155 or abs(y1 - y2) >= 50, ((x1, y1), (x2, y2)))

    def test_long_chain_and_empty(self):
        nodes = [Node(str(i), str(i), "scanned") for i in range(3000)]
        links = [Link(str(i), "a", str(i + 1), "b") for i in range(2999)]
        self.assertEqual(len(core.layout(Topology([], nodes, links))), 3000)
        self.assertEqual(core.layout(Topology([], [], [])), {})

    def test_natural_sort(self):
        self.assertEqual(sorted(["Gi1/0/10", "", "Gi1/0/9", "5"], key=core.sort_key), ["", "5", "Gi1/0/9", "Gi1/0/10"])


class WindowTest(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk

            self.root = tk.Tk()
        except Exception as exc:  # no Tk, or no display
            self.skipTest(f"no display: {exc}")
        self.addCleanup(self.root.destroy)
        from switchscan import gui

        self.gui = gui
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        config = mock.patch("switchscan.names.config_dir", return_value=Path(self.tmp.name) / "config")
        config.start()
        self.addCleanup(config.stop)
        self.app = gui.App(self.root, core.FormSettings(out_dir=self.tmp.name))

    def wait(self):
        deadline = time.monotonic() + 20
        while self.app.job and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertIsNone(self.app.job)

    def test_demo_then_ports_of_one_switch(self):
        self.app.start_demo()
        self.assertEqual(str(self.app.scan_button["state"]), "disabled")
        self.wait()
        self.assertEqual(str(self.app.report_button["state"]), "normal")
        ports = self.app.tables["Ports"]
        self.app.show_ports_of("core-sw1")
        self.assertEqual({r[0] for r in ports.shown}, {"core-sw1"})
        ports.filter.set("uplink")
        ports.refresh()
        self.assertEqual(len(ports.shown), 2)
        ports.tree.selection_set("0")
        ports.copy()
        self.assertEqual(self.root.clipboard_get().splitlines()[1].split("\t")[0], "core-sw1")

    def test_device_names(self):
        self.app.edit_names().destroy()  # works before there is a scan
        self.app.start_demo()
        self.wait()
        window = self.app.edit_names()
        first, second, third = window.tree.get_children()[:3]
        window.name.insert(0, "  Steam   Deck ")
        window.apply(move=True)
        self.root.update()
        self.assertEqual(window.tree.selection(), (second,))
        window.name.insert(0, "NAS")  # without Enter, then on to another one
        window.tree.selection_set(third)
        self.root.update()
        window.save()
        self.assertFalse(window.winfo_exists())
        file = Path(self.tmp.name) / "config" / "device_names.txt"
        self.assertEqual(file.read_text(encoding="utf-8").splitlines()[1:], [f"{first} = Steam Deck", f"{second} = NAS"])
        rows = core.table_rows(self.app.topo, "MAC table")
        self.assertEqual({r[3] for r in rows if r[4] == first}, {"Steam Deck"})

        window = self.app.edit_names()
        window.name.delete(0, "end")  # the first one is selected
        window.save()
        self.assertNotIn(first, file.read_text(encoding="utf-8"))
        self.assertEqual(self.app.topo.names, {second: "NAS"})

        window = self.app.edit_names()
        window.name.insert(0, "x")
        with mock.patch.object(self.gui, "save_names", side_effect=OSError("read-only")), \
                mock.patch.object(self.gui.messagebox, "showerror") as error:
            window.save()
        error.assert_called_once()
        self.assertTrue(window.winfo_exists())  # nothing typed is lost
        window.destroy()

    def test_form_errors_and_secrets_are_not_saved(self):
        with mock.patch.object(self.gui.messagebox, "showwarning") as warn:
            self.app.start_scan()
            warn.assert_called_once()
        self.assertIsNone(self.app.job)

        path = Path(self.tmp.name) / "settings.json"
        self.app.hosts.insert(0, "10.0.0.1")
        for entry in (self.app.community, self.app.ssh_password, self.app.enable_secret,
                      self.app.auth_key, self.app.priv_key):
            entry.configure(state="normal")
            entry.insert(0, "S3CRET-value")
        with mock.patch.object(core, "settings_path", return_value=path):
            self.app._remember(self.app.read_form()[0])
        self.assertIn("10.0.0.1", path.read_text(encoding="utf-8"))
        self.assertNotIn("S3CRET", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
