# switchscan

Scans network switches and pulls their topology: LLDP/CDP neighbors, interfaces, VLANs,
MAC address tables and ARP. It can follow neighbors from switch to switch, and it works out
which access port each device (MAC/IP) is plugged into.

It comes as a **Windows app** and as a [command-line tool](#command-line). Both do the same scans and
save the same files.

## Windows app

`switchscan.exe` is a single file that needs no installation and no Python. To get it, either:

- **Download it.** In the GitHub repository, open **Actions > Windows app**, pick the latest successful
  run and download `switchscan-windows` under **Artifacts**. Unzip it and run `switchscan.exe`.
- **Build it** on a Windows PC with Python 3.10+:
  `powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1`, which creates
  `dist\switchscan.exe`.

The app isn't code-signed, so Windows may object to it:

- **SmartScreen** ("Windows protected your PC"): choose **More info > Run anyway**.
- **Smart App Control** (Windows 11) blocks it with no way to allow a single app. Run it through Python
  instead, which leaves the protection on. Install Python 3.10+ from python.org, download this
  repository, and in the folder that contains `pyproject.toml` run:

  ```powershell
  py -m pip install .
  py -m switchscan.gui
  ```

  After that, only the second command is needed. To update, download the code again and repeat both.

1. Enter a switch address, choose how to log in, and press **Scan**. **Try the demo** scans a built-in
   simulated network instead.
2. **Map** shows the topology. Drag to pan, use the wheel to zoom, drag devices to rearrange them,
   click one for details, and double-click a scanned switch to see its ports.
3. **Changes** shows what is different from the last scan. **File > Compare with another scan** picks a
   different one to compare with. The other tabs list switches, ports, health (port errors, temperature, PoE, spanning tree, inventory), switch logs, links, neighbors, MAC and ARP tables, VLANs, and anything that
   went wrong. Click a heading to sort, type to filter, and press Ctrl+C to copy rows into Excel.
4. Every scan is saved automatically under `Documents\switchscan` (you can change the folder).
   **Open HTML report** and **Open folder** go to the saved files, and **File > Open saved scan**
   reopens an earlier `topology.json`.

The app remembers your settings in `%APPDATA%\switchscan\settings.json`, but never passwords,
passphrases or community strings; you enter those each time.

## Output

When a scan finishes, the command line asks for a name for the topology (press Enter to use the first
switch's name; the app has a field for it) and saves the run in its own dated folder:

```text
scan-output/
  HQ Campus/
    2026-11-24_14-30-05/
      topology.html  topology.json  topology.dot
      links.csv  neighbors.csv  ports.csv  mac_table.csv  arp.csv
      port_errors.csv  switch_logs.csv  scan.log  (endpoints.csv with --hosts)
      core-sw1/
        device.json  ports.csv  interfaces.csv  neighbors.csv  mac_table.csv  arp.csv  vlans.csv
        port_errors.csv  switch_log.csv
        environment.csv  poe.csv  spanning_tree.csv  inventory.csv  (Cisco over SSH)
        cli/          (SSH scans only: the raw output of each show command)
      access-sw1/
      access-sw2/
```

Scanning the same topology again adds a new dated folder next to the old one, so earlier runs are
kept.

| File | What's in it |
|---|---|
| `topology.html` | Interactive diagram plus searchable tables (ports, neighbors, MACs, ARP, VLANs, links, and host computers with `--hosts`). Open it in any browser. It works offline. |
| `topology.json` | Everything collected, for scripts and other tools |
| `links.csv`, `neighbors.csv`, `ports.csv`, `mac_table.csv`, `arp.csv` | Tables for the whole topology that you can open in Excel |
| `changes.csv` | What changed since the last scan with the same name: see [What changed](#what-changed) |
| `quiet_devices.csv` | With Find IPs: devices that answered but aren't on a switch's list right now, and their last known port |
| `port_errors.csv` | Ports that are err-disabled or have input/output errors, CRC errors or discards, worst first. A switch with none gets one row saying how many ports were checked |
| `switch_logs.csv` | The switches' own log messages, with the port each one is about |
| `environment.csv`, `poe.csv`, `spanning_tree.csv`, `inventory.csv` | Hardware health: see [below](#hardware-health) (Cisco over SSH) |
| `scan.log` | What the scan did and when, including warnings, failures and the ports with errors |
| `endpoints.csv` | Which switch port each host computer is plugged into (only with `--hosts`) |
| `topology.dot` | Graphviz diagram (`dot -Tsvg topology.dot -o topology.svg`) |
| `<switch name>/` | One folder per switch found, holding only that switch's data |

## Setup

Requires Python 3.10+.

```powershell
cd switch-topology
python -m pip install --user pysnmp netmiko
```

Run everything below from the `switch-topology` folder (or install it with
`python -m pip install --user -e .` to get a `switchscan` command).

## Command line

Try it without a switch. This scans a built-in simulated 3-switch network:

```powershell
python -m switchscan --demo --open
```

Scan a real switch. With no credential options, it asks how to connect before scanning:

```powershell
python -m switchscan 10.0.99.1 --open
```

```text
How should switchscan log in to the switch?
  1) SNMP v2c (community string)  (default)
  2) SNMP v3 (user + passphrases)
  3) SSH (CLI login)
  4) SNMP v1
Choose 1-4 [1]: 3
Switch platform:
  1) Cisco IOS  (default)
  ...
SSH username: admin
SSH password:
Enable secret (press Enter if not needed):

Find the other switches through CDP/LLDP and scan them with the same SSH login? [Y/n]:
Add end devices (PCs, servers, printers, phones) to the topology? [y/N]:

Scanning 10.0.99.1 via SSH (cisco_ios) as admin, crawling to every switch found (up to 50)
```

Passwords, passphrases and community strings are hidden as you type. SNMPv3 passphrases must be
at least 8 characters, and it asks again if one is too short. It prompts only for what you didn't
supply, so `-v 3 -u netops` still asks for the two passphrases. In scripts, pass `--no-prompt`
(plus `-n NAME` and `--crawl` or `--no-crawl`) and supply secrets through the environment variables
listed below.

### Crawling the network

Answer **Y** to the crawl question (or pass `--crawl`) and switchscan finds the rest of the network
by itself:

1. It scans the switch you gave it and reads its CDP and LLDP neighbors.
2. Every neighbor that is a switch or router and advertises a management IP is logged in to with
   the same SSH user and password (or SNMP credentials).
3. Those switches' neighbors are scanned in turn, until no new switches turn up.

Over SSH, each neighbor's platform (IOS/IOS-XE, NX-OS or Arista EOS) is worked out from what it
advertises over CDP/LLDP, so a mixed Cisco/Arista network crawls correctly from one starting switch.
A neighbor that gives no platform details is assumed to run the same OS as the switch that reported
it. Vendors switchscan can't read over SSH (Aruba, Juniper, Meraki and so on) are listed as
skipped rather than logged in to. Switches that refuse the login or can't be reached are listed at
the end of the scan, and the crawl carries on without them.

Only network gear is logged in to: never access points, phones, servers or PCs (even an ESXi host that
advertises itself as a switch), and never anything without a management IP. The crawl stops after `--max-devices` switches (50 by default). `--depth N`
limits it to N hops from the starting switch.

### End devices (host computers and phones)

By default the topology only shows network equipment: switches, routers, firewalls and access points.
End devices (PCs, servers, printers, cameras, storage and IP phones) are left off. Answer **y** to the
end-device question (or pass `--hosts`) to add them:

- **End devices that announce themselves over LLDP/CDP**, such as ESXi hosts and phones.
- **Every device found in the switches' MAC tables on an access port**, labelled with its IP (from the
  ARP tables) or MAC address. These appear as small nodes on a dashed line to the exact switch port
  they're plugged into.

With them on, the report also gets a **Host computers** tab and `endpoints.csv`. Each switch's folder
always keeps its full MAC, ARP and neighbor tables either way. `--no-hosts` skips the question.

**How end devices are recognised.** The capability flags a device advertises aren't trusted on their
own: ESXi hosts call themselves a "Switch", Linux servers running lldpd usually say "Bridge, Router",
and many PCs and docks send no flags at all. So switchscan reads the platform and OS description first.
A network OS (Cisco IOS/NX-OS, Arista EOS, Aruba, Junos, FortiGate, pfSense, Cumulus and so on) means
network gear. A server/PC OS, printer, camera or NAS means an end device. The flags are only used when
the description doesn't say. A neighbor with no description and no flags is treated as an end device,
because switches always send a description. The crawl uses the same check, so switchscan only ever
logs in to network gear, never to a server that calls itself a switch.

Scan over SNMP v2c without prompts, crawling every switch found:

```powershell
python -m switchscan 10.0.99.1 -c public --crawl --no-prompt --open
```

Scan a switch and everything it connects to, up to 2 hops away:

```powershell
python -m switchscan 10.0.99.1 -c public --depth 2
```

SNMPv3 with authentication and encryption (the passphrases are prompted for):

```powershell
python -m switchscan 10.0.99.1 -v 3 -u netops --auth-proto sha256 --priv-proto aes
```

SSH instead of SNMP (Cisco IOS/IOS-XE/NX-OS, Arista EOS):

```powershell
python -m switchscan 10.0.99.1 --ssh cisco_ios --ssh-user admin --crawl
```

Other useful options:

- `-o DIR` sets the base output folder (default `scan-output`).
- `-n NAME` names the topology up front, so it isn't asked for after the scan.
- `--no-mac` skips the MAC table, which is faster on large switches.
- `--no-logs` skips the switches' own log messages.
- `--no-health` skips temperature, PoE, spanning tree and inventory.
- `--find-ips` finds the IPs of devices the switches only know by MAC address. See
  [Finding IP addresses](#finding-ip-addresses).
- `--names FILE` uses your own names for devices. See [Device names](#device-names).
- `--must-be-up 4,12` warns when those ports are down. See [What changed](#what-changed).
- `--format html,csv` writes only some of the outputs.
- `--max-devices N` caps a crawl.
- `--timeout` and `--retries` tune SNMP for slow links.

Run `python -m switchscan --help` for the full list.

You can supply secrets through environment variables, so they don't end up in shell history:
`SWITCHSCAN_COMMUNITY`, `SWITCHSCAN_AUTH_KEY`, `SWITCHSCAN_PRIV_KEY`, `SWITCHSCAN_SSH_PASSWORD`,
`SWITCHSCAN_ENABLE_SECRET`.

## What changed

Each scan is compared with the previous one saved under the same name: switches found, lost or
restarted; ports that went up or down or changed speed, duplex, VLAN or description; growing error
counters; neighbors, VLANs, PoE, spanning tree, hardware status and modules; and devices that
appeared, came back, left or moved to another port. "Came back" means an earlier scan with the same name
saw the device, and says when. A switch forgets a device after about 5 silent minutes, so a missing one
"left or went quiet". With [Find IPs](#finding-ip-addresses) on, devices that still answer aren't
reported as gone, and the others are said to have "left". Devices that answer but aren't on a switch's list
are named at the end of the Changes tab, in the scan log and in `quiet_devices.csv`, with the last port a
saved scan has for them. That includes Wi-Fi devices no switch has heard yet. Phones and tablets often use made-up MAC addresses that they
change now and then; those are marked "randomised address".

A cable being unplugged is one line, such as "Gi0/2 (Steam Deck) went down. Device 38:7c:76:3f:19:a0
left." Speed and duplex are only reported while the link stays up, where a drop from 1000 to 100 can mean
a bad cable (or a console going to sleep).

Changes are **information** unless they need attention; those are marked as a **warning** and listed
first: a port that should always be up going down, ports the switch shut down, growing error counters,
hardware faults, restarts and lost switches. Ports that should always be up are:

- links to other network equipment, and ports with "uplink" in their description, automatically;
- the ones you list under **Ports that must stay up** in the app, or with `--must-be-up`. Give a port
  number (`4`), name (`Gi0/12`) or word from its description (`NAS`), separated by commas. Put the switch
  first to mean only that one (`core-sw1:4`). Listed ports also show under Problems whenever they're down.

For the same reason, "link up/down" messages in the switch log are shown as information,
although Cisco logs them as errors. Only a port that should always be up going down stays an error.

Only things both scans read are compared. To keep comparing the same network, keep using the same scan
name. The comparison reads the earlier `topology.json`, so `--format` must include `json`.

## Device names

Press **Device names** on the Changes, Ports or MAC table tab (or **File > Device names**) to give devices names, so that reports say "PS5
(28:40:dd:17:24:9c, 192.168.68.65) left" instead of only the MAC address. Names also show in the port,
MAC and end device tables, on the map, and in the CSV and HTML files. Files that were already saved keep
the names they had.

They are kept in `%APPDATA%\switchscan\device_names.txt`, one per line, which you can also edit yourself:

```
28:40:dd:17:24:9c = PS5
```

The command line uses the same file, or another one with `--names FILE`. A phone or tablet that changes
its randomised address needs its name again.

## Finding IP addresses

A switch that doesn't route knows its devices by MAC address, with few IPs. **Find IPs** in the app, or
`--find-ips` on the command line, fills most of them in: it sends one tiny packet to
every address on this computer's subnet and notes which MAC address answers. This works even for
devices that ignore pings. It is off by default because it contacts every device, which security
monitoring may notice.

The size of the subnet comes from a scanned switch with an address on it (`Internet address is
192.168.68.51/22`). If none has one, a /24 is assumed, and the scan log says so.

It finds devices on the subnets this computer is directly connected to. Naming other subnets
(`--find-ips 192.168.1.0/24,10.0.5.0/24`) helps when their router is scanned too. Only private
addresses are allowed, up to 1,024 at a time. Devices that are asleep or on another VLAN stay without an IP.

## Port errors and switch logs

Every scan reads the error counters of each port and lists the ports with errors in the scan log, the
report and `port_errors.csv`. The counters are totals since they were last cleared (usually the last
reboot), so an old fault still shows; scan again later and compare to see whether a number is growing.
CRC errors usually mean a bad cable, transceiver or duplex mismatch. Discards alone are normally
congestion, so they are listed but not counted as errors.

It also reads up to 1,000 of the newest messages from each switch's log. SSH gives the best result:

- **SSH** reads the whole log buffer and also shows which ports are err-disabled. Some switches only
  allow `show logging` in enable mode; if so the scan notes a warning, and supplying the enable secret
  fixes it.
- **SNMP** can read the log only on Cisco switches, which by default keep just the last message there
  (`logging history size 500` on the switch keeps more). It can't tell that a port is err-disabled.

**Log times** are converted to the time zone of the computer running the scan, with the switch's own
text kept beside them. IOS writes UTC without a label unless `service timestamps log datetime localtime`
is set, so unlabelled IOS times are read as UTC; the scan checks that one setting
(`show running-config | include service timestamps`) and `show clock` to be sure. After a
restart, a Cisco switch starts from a made-up date until it learns the time. Those messages get
the time the switch started, and "startup, clock not set" under Notes. If a time can't be pinned down, the
time column is blank and Notes says so; the switch's own text is still there.

## Hardware health

Over SSH, scans of Cisco switches also read:

- **Environment**: temperature, fans, power supplies and the PoE budget (IOS and IOS-XE).
- **PoE**: the power each port delivers, and to what (IOS and IOS-XE).
- **Spanning tree**: the root, topology changes and where the last one came from, and blocked or
  inconsistent ports, per VLAN (IOS, IOS-XE and NX-OS).
- **Inventory**: models and serial numbers of the switch and its modules (IOS, IOS-XE and NX-OS).

Faults, such as a failed fan or a faulty PoE port, are listed as warnings, and so is a link where two
scanned switches disagree on duplex. Commands a model doesn't have are listed as notes, not errors.

## What it reads

**SNMP** (read-only; it never writes to the switch):

| Data | MIB |
|---|---|
| Name, model, uptime, location | SNMPv2-MIB `system` |
| Interfaces, speed, status, descriptions | IF-MIB `ifTable` / `ifXTable` |
| Port errors and discards | IF-MIB, EtherLike-MIB |
| Log messages (Cisco) | CISCO-SYSLOG-MIB |
| Neighbors (any vendor) | LLDP-MIB (IEEE 802.1AB) |
| Neighbors (Cisco) | CISCO-CDP-MIB |
| MAC table, VLANs, port VLAN | Q-BRIDGE-MIB, BRIDGE-MIB |
| Cisco MAC table and VLANs | BRIDGE-MIB per VLAN (`community@vlan` / v3 context `vlan-N`), CISCO-VTP-MIB, CISCO-VLAN-MEMBERSHIP-MIB |
| IP ↔ MAC | IP-MIB ARP tables |

**SSH**: `show version`, `show interfaces status`, `show lldp neighbors detail`,
`show cdp neighbors detail`, `show mac address-table`, `show ip arp`, `show vlan`, `show interfaces`,
`show logging`, `show clock` and, on Cisco, `show env all`, `show power inline`,
`show spanning-tree detail` and `show inventory`. The first seven are parsed with the ntc-templates
TextFSM library.

### Older Cisco switches (2960, 3560, 3560-CX, 3750 and similar)

Choose **Cisco IOS** (`--ssh cisco_ios`). These switches work without any extra settings:

- **Old SSH crypto.** IOS 12.x and 15.x only offer SHA-1 key exchange
  (`diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group1-sha1`)
  and the `ssh-rsa` host key. Current versions of the SSH library switchscan uses (paramiko) have
  removed these, so a plain connection fails with "Incompatible ssh peer". switchscan adds them back
  as a last resort: a switch that supports modern algorithms still gets modern ones, and the SHA-1
  ones are only used when a switch offers nothing newer. When that happens, the scan adds a
  note for that switch, because the switch's SSH could use an upgrade.
- **Slow CPUs.** Logins and long MAC tables get extra time.
- **IOS 12.x commands.** If `show mac address-table` is rejected, `show mac-address-table` is used
  instead.
- **No LLDP.** Many older switches only run CDP. "LLDP is not enabled" is shown as a note and
  CDP is used for neighbors.

Not supported: switches that only allow SSH version 1 or Telnet. Run `ip ssh version 2` on the
switch (it needs a crypto image and an RSA key: `crypto key generate rsa modulus 2048`).

## How the topology is built

- **Links.** Each switch reports its neighbors. The same link seen from both ends, or through both
  LLDP and CDP, is merged into one. Interface names are matched loosely, so `GigabitEthernet1/0/1`
  matches `Gi1/0/1`.
- **Crawling.** See [Crawling the network](#crawling-the-network). Only neighbors recognised as
  network gear are logged in to (see [End devices](#end-devices-host-computers-and-phones)). A switch reached through two
  different addresses is only scanned once, because switches are matched by name.
- **Host computers (`--hosts`).** A MAC address is learned on every switch along its path. The host's location is
  the port that doesn't lead to another switch. IPs come from every ARP table collected, so an
  L3 core's ARP table fills in IPs for hosts on the access switches. If a MAC is only ever seen on an
  uplink, it's marked "beyond scan" (the device sits past a switch that wasn't scanned).

## Switch-side requirements

- SNMP read access (v2c community, or a v3 user) from the machine running the scan. The
  switch's SNMP view must include the MIBs above. Some vendors' default views exclude LLDP or
  BRIDGE-MIB.
- LLDP and/or CDP must be enabled for neighbor discovery.
- On Cisco IOS, the MAC table is read once per VLAN. With SNMPv3 that requires
  `snmp-server group <grp> v3 priv context vlan- match prefix`.

## Tests

```powershell
python -m pip install --user snmpsim pysmi   # only needed for the SNMP end-to-end test
python -m unittest discover -s tests -v
```

- `test_topology`: crawling, link merging, endpoint location, and the named/dated output folders
  with one folder per switch.
- `test_ssh_parse`: parsing of captured Cisco IOS command output.
- `test_legacy_ssh`: SSH to a fake old Catalyst on localhost that only offers SHA-1 key exchange and
  `ssh-rsa`, plus IOS 12.x commands and no LLDP. It runs the full SSH collection against it.
- `test_ssh_crawl`: crawling a mixed Cisco IOS / NX-OS / Arista network over SSH with one login,
  including skipped vendors, failed logins and crawl limits.
- `test_names`: your own names for devices.
- `test_compare`: comparing scans, and looking up IP addresses.
- `test_health`: port error counters and log messages from IOS, NX-OS and EOS, and the saved files.
- `test_gui`: the Windows app: form checks, background scans and stopping them, saved scans, the map
  layout, and the window itself (skipped without a display).
- `test_cli`: the credential and topology-name prompts, using scripted answers.
- `test_snmpsim`: serves the demo network from the snmpsim SNMP agent on localhost and scans it
  with the real SNMP code (v1, v2c, v3 auth+priv, Cisco per-VLAN tables, wrong community).
