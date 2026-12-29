"""Checks that a packaged build is complete: ``switchscan.exe --selftest RESULT.txt``.

PyInstaller can leave out files that are only loaded at run time (SNMP MIBs,
TextFSM templates, netmiko drivers). This exercises each of them without a
switch. The app has no console, so the outcome goes to a file and the exit code.
"""

from __future__ import annotations

import asyncio
import tempfile
import time
import tkinter as tk
import traceback
from pathlib import Path

ARP = """\
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.0.0.1                5   0011.2233.4455  ARPA   Vlan1
"""


def check_snmp() -> None:
    from .snmp import SnmpCredentials, SnmpError, SnmpWalker

    async def walk(creds):
        walker = SnmpWalker("127.0.0.1", creds, port=9, timeout=0.2, retries=0)
        await walker.open()
        try:
            await walker.walk("1.3.6.1.2.1.1")
        except SnmpError as exc:
            # Nothing answers there, so a timeout means the request was built and sent
            assert "no snmp response" in str(exc).lower() or "timeout" in str(exc).lower(), exc
        finally:
            walker.close()

    asyncio.run(walk(SnmpCredentials(version="2c", community="public")))
    asyncio.run(walk(SnmpCredentials(version="3", user="test", auth_protocol="sha256", auth_key="authpass123",
                                     priv_protocol="aes", priv_key="privpass123")))


def check_ssh() -> None:
    from ntc_templates.parse import parse_output

    from .cli import SSH_DEVICE_TYPES
    from .legacy_ssh import netmiko_class

    for device_type, _ in SSH_DEVICE_TYPES:
        netmiko_class(device_type)
    rows = parse_output(platform="cisco_ios", command="show ip arp", data=ARP)
    assert len(rows) == 1, rows


def check_arp() -> None:
    from .sweep import read_arp_table

    read_arp_table()


def check_window() -> None:
    """Run the demo scan through the real window and reopen what it saved."""
    from .gui import App, enable_high_dpi
    from .gui_core import FormSettings

    enable_high_dpi()
    with tempfile.TemporaryDirectory() as tmp:
        root = tk.Tk()
        try:
            app = App(root, FormSettings(out_dir=tmp, include_hosts=True))
            app.start_demo()
            deadline = time.monotonic() + 30
            while app.job and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
            assert app.topo and len(app.topo.devices) == 3, "the demo scan did not finish"
            assert app.out_dir and (app.out_dir / "topology.html").exists(), "nothing was saved"
            app.load_saved(app.out_dir / "topology.json")
            for tab in app.tabs.tabs():
                app.tabs.select(tab)
                root.update()
            assert app.map.canvas.find_withtag("node"), "the map is empty"
        finally:
            root.destroy()


def run(result_file: Path) -> int:
    lines, ok = [], True
    for check in (check_snmp, check_ssh, check_arp, check_window):
        try:
            check()
            lines.append(f"ok    {check.__name__}")
        except Exception:
            ok = False
            lines.append(f"FAIL  {check.__name__}\n{traceback.format_exc()}")
    result_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if ok else 1
