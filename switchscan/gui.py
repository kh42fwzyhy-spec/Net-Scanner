"""The switchscan desktop app: ``python -m switchscan.gui`` or ``switchscan.exe``."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.font import nametofont

from . import __version__
from .cli import METHODS, SSH_DEVICE_TYPES
from .gui_core import (
    DEMO_HOST,
    TABLES,
    FormError,
    FormSettings,
    ScanJob,
    ScanResult,
    Secrets,
    build_options,
    clean,
    compare_with,
    demo_options,
    layout,
    known_devices,
    load_names,
    load_settings,
    load_topology,
    node_category,
    parse_hosts,
    save_names,
    save_settings,
    set_names,
    sort_key,
    table_rows,
)
from .health import has_errors
from .model import Topology
from .report import HEALTH_TABLES

AUTH_CHOICES = [("sha", "SHA-1"), ("sha224", "SHA-224"), ("sha256", "SHA-256"), ("sha384", "SHA-384"),
                ("sha512", "SHA-512"), ("md5", "MD5"), ("none", "None")]
PRIV_CHOICES = [("aes", "AES-128"), ("aes192", "AES-192"), ("aes256", "AES-256"), ("des", "DES"), ("none", "None")]
CATEGORIES = {  # map colours: category -> (fill, legend text)
    "scanned": ("#2f6fde", "Scanned"),
    "switch": ("#5c6577", "Not scanned"),
    "ap": ("#9a4fc4", "Access point"),
    "phone": ("#22835a", "Phone"),
    "host": ("#a35c12", "End device"),
}
ALL_SWITCHES = "All switches"
HEALTH_TABS = ("Port errors", *HEALTH_TABLES)
MAX_ROWS = 5000  # rows shown at once in a table; filtering searches all of them


def open_path(path: Path) -> None:
    """Open a file or folder with whatever the desktop uses for it."""
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 - our own output folder
    elif path.is_file():
        webbrowser.open(path.resolve().as_uri())
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


class Choice(ttk.Combobox):
    """A read-only drop-down over (key, label) pairs."""

    def __init__(self, parent, options: list[tuple[str, str]], key: str):
        super().__init__(parent, state="readonly", values=[label for _, label in options])
        self._keys = [k for k, _ in options]
        self.current(self._keys.index(key) if key in self._keys else 0)
        # Don't change the selection when the wheel is only meant to scroll the form
        for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.bind(event, lambda _e: "break")

    @property
    def key(self) -> str:
        return self._keys[self.current()]


class Table(ttk.Frame):
    """A sortable, filterable table. Ctrl+C copies the selected rows for pasting into Excel."""

    def __init__(self, parent, columns: list[str], px):
        super().__init__(parent)
        self.columns, self.rows, self.shown = columns, [], []
        self.empty_text = "0 rows"
        self._sort: tuple[int, bool] | None = None
        self._pending = None

        self.bar = bar = ttk.Frame(self, padding=(px(6), px(6)))
        bar.pack(fill="x")
        ttk.Label(bar, text="Filter").pack(side="left", padx=(0, px(6)))
        self.filter = tk.StringVar()
        self.filter.trace_add("write", lambda *_: self._refresh_soon())
        ttk.Entry(bar, textvariable=self.filter, width=34).pack(side="left")
        self.switch = None
        if "Switch" in columns:
            self.switch = ttk.Combobox(bar, state="readonly", width=24, values=[ALL_SWITCHES])
            self.switch.current(0)
            self.switch.pack(side="left", padx=(px(6), 0))
            self.switch.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        self.count = ttk.Label(bar)
        self.count.pack(side="left", padx=px(10))

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        self.tree = ttk.Treeview(body, columns=list(range(len(columns))), show="headings", selectmode="extended")
        ys = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(body, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        self._px = px
        for i, name in enumerate(columns):
            self.tree.heading(i, text=name, anchor="w", command=lambda i=i: self.sort_by(i))
        self.tree.tag_configure("warning", foreground="#b42318")
        self.tree.bind("<Control-c>", self.copy)
        self.tree.bind("<Control-a>", lambda _e: self.tree.selection_set(self.tree.get_children()))
        self.set_rows([])

    def set_rows(self, rows: list[tuple[str, ...]]) -> None:
        self.rows, self._sort = rows, None
        self.filter.set("")
        if self.switch:
            column = self.columns.index("Switch")
            names = sorted({r[column] for r in rows}, key=sort_key)
            self.switch.configure(values=[ALL_SWITCHES, *names])
            self.switch.current(0)
        font = nametofont("TkDefaultFont")
        for i, name in enumerate(self.columns):
            longest = max([name + "  ▲", *(r[i] for r in rows[:300])], key=len)
            width = min(self._px({"Message": 700, "What changed": 900, "IPs": 1500}.get(name, 360)), font.measure(longest) + self._px(18))
            self.tree.column(i, width=max(self._px(60), width), stretch=False)
        self.refresh()

    def sort_by(self, column: int) -> None:
        reverse = bool(self._sort and self._sort[0] == column and not self._sort[1])
        self._sort = (column, reverse)
        self.rows = sorted(self.rows, key=lambda r: sort_key(r[column]), reverse=reverse)
        self.refresh()

    def _refresh_soon(self) -> None:
        if self._pending:
            self.after_cancel(self._pending)
        self._pending = self.after(200, self.refresh)

    def refresh(self) -> None:
        if self._pending:
            self.after_cancel(self._pending)
            self._pending = None
        for i, name in enumerate(self.columns):
            arrow = ("  ▼" if self._sort[1] else "  ▲") if self._sort and self._sort[0] == i else ""
            self.tree.heading(i, text=name + arrow)
        words = self.filter.get().lower().split()
        matches = self.rows
        if self.switch and self.switch.current() > 0:
            column, name = self.columns.index("Switch"), self.switch.get()
            matches = [r for r in matches if r[column] == name]
        if words:
            matches = [r for r in matches if all(w in "\t".join(r).lower() for w in words)]
        self.shown = matches[:MAX_ROWS]
        self.tree.delete(*self.tree.get_children())
        for i, row in enumerate(self.shown):
            self.tree.insert("", "end", iid=str(i), values=row, tags=("warning",) if "warning" in row[1:2] else ())
        text = f"{len(self.rows):,} rows" if self.rows else self.empty_text
        if len(matches) < len(self.rows):
            text = f"{len(matches):,} of {text}"
        if len(matches) > MAX_ROWS:
            text += f" (showing the first {MAX_ROWS:,}; filter to narrow it down)"
        self.count.configure(text=text)

    def copy(self, _event=None) -> str:
        picked = [self.shown[int(i)] for i in self.tree.selection()]
        if picked:
            self.clipboard_clear()
            self.clipboard_append("\n".join("\t".join(r) for r in [tuple(self.columns), *picked]))
        return "break"


class TopologyMap(ttk.Frame):
    """The network diagram: drag to pan, wheel to zoom, drag a device to move it."""

    def __init__(self, parent, px, on_open):
        super().__init__(parent)
        self._px, self._on_open = px, on_open
        self.topo: Topology | None = None
        self.pos: dict[str, tuple[float, float]] = {}
        self.category: dict[str, str] = {}
        self.scale, self.ox, self.oy = 1.0, 0.0, 0.0
        self.selected: str | None = None
        self._drag: tuple | None = None
        self._auto_fit = True  # keep fitting on resize until the user moves the view

        bar = ttk.Frame(self, padding=(px(6), px(6)))
        bar.pack(fill="x")
        ttk.Button(bar, text="Fit", width=5, command=self.fit).pack(side="left")
        ttk.Button(bar, text="+", width=3, command=lambda: self.zoom(1.25)).pack(side="left", padx=(px(6), 0))
        ttk.Button(bar, text="−", width=3, command=lambda: self.zoom(0.8)).pack(side="left", padx=(px(2), px(10)))
        self.show_ports = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Port names", variable=self.show_ports, command=self.redraw).pack(side="left")
        self.legend = ttk.Frame(bar)
        self.legend.pack(side="right")

        self.info = ttk.Label(self, padding=(px(8), px(5)), text="")
        self.info.pack(side="bottom", fill="x")
        self.canvas = tk.Canvas(self, background="#f6f7f9", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        c = self.canvas
        c.bind("<Configure>", lambda _e: self.fit() if self._auto_fit else self.redraw())
        c.bind("<ButtonPress-1>", self._press)
        c.bind("<B1-Motion>", self._motion)
        c.bind("<ButtonRelease-1>", lambda _e: setattr(self, "_drag", None))
        c.bind("<Double-Button-1>", self._double)
        c.bind("<MouseWheel>", lambda e: self.zoom(1.15 if e.delta > 0 else 1 / 1.15, e.x, e.y))
        c.bind("<Button-4>", lambda e: self.zoom(1.15, e.x, e.y))
        c.bind("<Button-5>", lambda e: self.zoom(1 / 1.15, e.x, e.y))

    def set_topology(self, topo: Topology | None) -> None:
        self.topo, self.selected = topo, None
        self.pos = layout(topo) if topo else {}
        self.category = {n.id: node_category(n) for n in topo.nodes} if topo else {}
        for w in self.legend.winfo_children():
            w.destroy()
        for key, (color, text) in CATEGORIES.items():
            if key in self.category.values():
                tk.Label(self.legend, text="■", foreground=color).pack(side="left", padx=(self._px(10), 0))
                ttk.Label(self.legend, text=text).pack(side="left")
        self._describe()
        self.fit()

    def fit(self) -> None:
        self._auto_fit = True
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        if self.pos and w > 50 and h > 50:
            xs, ys = zip(*self.pos.values())
            x0, x1, y0, y1 = min(xs) - 95, max(xs) + 95, min(ys) - 45, max(ys) + 45
            self.scale = max(0.05, min(w / (x1 - x0), h / (y1 - y0), 1.3 * self._px(100) / 100))
            self.ox = w / 2 - (x0 + x1) / 2 * self.scale
            self.oy = h / 2 - (y0 + y1) / 2 * self.scale
        self.redraw()

    def zoom(self, factor: float, x: float | None = None, y: float | None = None) -> None:
        self._auto_fit = False
        x = self.canvas.winfo_width() / 2 if x is None else x
        y = self.canvas.winfo_height() / 2 if y is None else y
        new = max(0.05, min(5.0, self.scale * factor))
        self.ox = x - (x - self.ox) * new / self.scale
        self.oy = y - (y - self.oy) * new / self.scale
        self.scale = new
        self.redraw()

    def redraw(self) -> None:
        c, s = self.canvas, self.scale
        c.delete("all")
        if not self.topo:
            c.create_text(c.winfo_width() / 2, c.winfo_height() / 2, justify="center", fill="#5c6577",
                          text="Enter a switch address and press Scan.\n\n"
                               "To look around first, press Try the demo.")
            return
        family = nametofont("TkDefaultFont").actual("family")
        bold, small, tiny = ((family, -max(1, round(n * s)), *style)
                             for n, style in ((13, ("bold",)), (11, ()), (10, ())))
        at = {n: (x * s + self.ox, y * s + self.oy) for n, (x, y) in self.pos.items()}

        drawn: dict[frozenset, int] = {}  # parallel links are bowed apart
        for l in self.topo.links:
            if l.a not in at or l.b not in at or l.a == l.b:
                continue
            pair = frozenset((l.a, l.b))
            k = drawn[pair] = drawn.get(pair, -1) + 1
            first, second = sorted((l.a, l.b))
            (x1, y1), (x2, y2) = at[first], at[second]
            dx, dy = x2 - x1, y2 - y1
            length = max(1.0, (dx * dx + dy * dy) ** 0.5)
            bow = (k + 1) // 2 * 44 * s * (1 if k % 2 else -1)
            if abs(dy) < 1 and length > 200 * s and not k:
                bow = 60 * s  # same row: arch around the devices in between
            mx, my = (x1 + x2) / 2 - dy / length * bow, (y1 + y2) / 2 + dx / length * bow
            active = self.selected in pair
            c.create_line(x1, y1, mx, my, x2, y2, smooth=True, width=max(1, (3 if active else 1.6) * s),
                          fill="#2f6fde" if active else "#9aa3b2", dash=(4, 3) if "MAC" in l.protocols else ())
            if self.show_ports.get() and s > 0.45:
                ports = {l.a: l.a_port, l.b: l.b_port}
                for port, t in ((ports[first], 0.36), (ports[second], 0.64)):
                    if port:
                        u = 1 - t
                        c.create_text(u * u * x1 + 2 * u * t * mx + t * t * x2,
                                      u * u * y1 + 2 * u * t * my + t * t * y2,
                                      text=_shorten(port, 18), font=tiny, fill="#3d4556")

        for n in self.topo.nodes:
            x, y = at[n.id]
            hw, hh = 76 * s, 24 * s
            tag = ("node", "n:" + n.id)
            c.create_rectangle(x - hw, y - hh, x + hw, y + hh, tags=tag,
                               fill=CATEGORIES[self.category[n.id]][0],
                               outline="#111827" if n.id == self.selected else "#ffffff",
                               width=max(1, (3 if n.id == self.selected else 1) * s))
            if s > 0.3:
                sub = n.mgmt_ip if n.mgmt_ip != n.label else n.platform.split(",")[0]
                c.create_text(x, y - (7 * s if sub else 0), text=_shorten(n.label, 20), font=bold,
                              fill="white", tags=tag)
                if sub:
                    c.create_text(x, y + 9 * s, text=_shorten(sub, 25), font=small, fill="white", tags=tag)

    def _node_at(self, x: int, y: int) -> str | None:
        for item in reversed(self.canvas.find_overlapping(x, y, x, y)):
            for tag in self.canvas.gettags(item):
                if tag.startswith("n:"):
                    return tag[2:]
        return None

    def _press(self, e) -> None:
        node = self._node_at(e.x, e.y)
        self._drag = (node, e.x, e.y)
        self.selected = node
        self._describe()
        self.redraw()

    def _motion(self, e) -> None:
        if not self._drag:
            return
        node, x, y = self._drag
        self._auto_fit = False
        if node:
            nx, ny = self.pos[node]
            self.pos[node] = (nx + (e.x - x) / self.scale, ny + (e.y - y) / self.scale)
        else:
            self.ox += e.x - x
            self.oy += e.y - y
        self._drag = (node, e.x, e.y)
        self.redraw()

    def _double(self, e) -> None:
        node = self._node_at(e.x, e.y)
        if node and self.category[node] == "scanned":
            self._on_open(node)

    def _describe(self) -> None:
        if not self.topo:
            text = ""
        elif self.selected is None:
            text = "Click a device for details. Double-click a scanned switch to see its ports."
        else:
            n = next(n for n in self.topo.nodes if n.id == self.selected)
            count = sum(self.selected in (l.a, l.b) for l in self.topo.links)
            parts = [n.label, n.mgmt_ip if n.mgmt_ip != n.label else "", n.platform,
                     f"{count} link{'' if count == 1 else 's'}"]
            text = "   |   ".join(p for p in parts if p)
        self.info.configure(text=text)


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


class NamesWindow(tk.Toplevel):
    """Give devices names. ``on_save`` gets the changed ones, with "" for a name that was removed."""

    COLUMNS = ("Name", "MAC", "IP", "Port")

    def __init__(self, parent, px, devices: list[tuple[str, str, str, str]], on_save):
        super().__init__(parent)
        self.title("Device names")
        self.transient(parent)
        self.changed: dict[str, str] = {}
        self._saved = {mac: name for name, mac, _, _ in devices}
        self._on_save = on_save
        body = ttk.Frame(self, padding=px(12))
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Pick a device, type its name and press Enter. Clear a name to remove it.\n"
                             "Names show in this app now, and in the files of every scan from now on.").pack(anchor="w")
        # Packed from the bottom first, so that a small window shrinks the list rather than the buttons
        buttons = ttk.Frame(body)
        buttons.pack(side="bottom", fill="x", pady=(px(10), 0))
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        ttk.Button(buttons, text="Save", command=self.save).pack(side="right", padx=px(6))
        row = ttk.Frame(body)
        row.pack(side="bottom", fill="x", pady=(px(8), 0))
        ttk.Label(row, text="Name").pack(side="left", padx=(0, px(6)))
        self.name = ttk.Entry(row)
        self.name.pack(side="left", fill="x", expand=True)
        self.name.bind("<Return>", lambda _e: self.apply(move=True))
        table = ttk.Frame(body)
        table.pack(fill="both", expand=True, pady=(px(8), 0))
        self.tree = ttk.Treeview(table, columns=self.COLUMNS, show="headings", selectmode="browse", height=16)
        ys = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ys.set)
        ys.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        for column, width in zip(self.COLUMNS, (190, 150, 120, 280)):
            self.tree.heading(column, text=column, anchor="w")
            self.tree.column(column, width=px(width))
        for device in devices:
            self.tree.insert("", "end", iid=device[1], values=device)
        self._current = ""
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._select())
        self.bind("<Escape>", lambda _e: self.destroy())
        if devices:
            self.tree.selection_set(devices[0][1])
            self._select()  # the event only comes later
            self.name.focus_set()
        self.grab_set()

    def _select(self) -> None:
        selected = (self.tree.selection() or ("",))[0]
        if selected == self._current:
            return
        self.apply()  # keeps a name that was typed without pressing Enter
        self._current = selected
        self.name.delete(0, "end")
        if self._current:
            self.name.insert(0, self.tree.set(self._current, "Name"))
            self.name.selection_range(0, "end")

    def apply(self, move: bool = False) -> None:
        mac = self._current
        if not mac:
            return
        name = clean(self.name.get())
        self.tree.set(mac, "Name", name)
        if name != self._saved[mac]:
            self.changed[mac] = name
        else:
            self.changed.pop(mac, None)
        if move and (following := self.tree.next(mac)):
            self.tree.selection_set(following)
            self._select()
            self.tree.see(following)

    def save(self) -> None:
        self.apply()
        if self._on_save(self.changed):
            self.destroy()


class App:
    def __init__(self, root: tk.Tk, settings: FormSettings | None = None):
        self.root = root
        self.settings = settings or load_settings()
        self.job: ScanJob | None = None
        self.topo: Topology | None = None
        self.out_dir: Path | None = None
        self._stale: set[str] = set()  # tables not filled since the last scan

        self.dpi = max(1.0, root.winfo_fpixels("1i") / 96) if sys.platform == "win32" else 1.0
        root.title("switchscan")
        root.geometry(f"{min(self.px(1320), root.winfo_screenwidth())}x"
                      f"{min(self.px(800), root.winfo_screenheight() - self.px(80))}")
        root.minsize(self.px(980), self.px(480))
        icon = Path(__file__).with_name("switchscan.ico")
        if sys.platform == "win32" and icon.exists():
            root.iconbitmap(default=str(icon))
        style = ttk.Style(root)
        if sys.platform != "win32" and "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=nametofont("TkDefaultFont").metrics("linespace") + self.px(6))
        style.configure("Section.TLabel", font=(nametofont("TkDefaultFont").actual("family"), 10, "bold"))

        self._build_menu()
        self._build_status()
        self._build_form()
        self._build_results()
        self._show_method()
        self._update_buttons()
        root.bind("<F5>", lambda _e: self.start_scan())
        root.bind("<Control-o>", lambda _e: self.open_saved())
        root.protocol("WM_DELETE_WINDOW", self.close)

    def px(self, n: float) -> int:
        return round(n * self.dpi)

    # --- building the window ----------------------------------------------
    def _build_menu(self) -> None:
        self.root.option_add("*tearOff", False)
        bar = tk.Menu(self.root)
        self.file_menu = tk.Menu(bar)
        self.file_menu.add_command(label="Open saved scan…", accelerator="Ctrl+O", command=self.open_saved)
        self.file_menu.add_command(label="Compare with another scan…", command=self.compare_saved)
        self.file_menu.add_command(label="Device names…", command=self.edit_names)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Exit", command=self.close)
        help_menu = tk.Menu(bar)
        help_menu.add_command(label="About switchscan", command=lambda: messagebox.showinfo(
            "About switchscan", f"switchscan {__version__}\n\nMaps network switches over SNMP or SSH.\n"
                                "It only reads from switches; it never changes their configuration."))
        bar.add_cascade(label="File", menu=self.file_menu)
        bar.add_cascade(label="Help", menu=help_menu)
        self.root.configure(menu=bar)

    def _build_status(self) -> None:
        bar = ttk.Frame(self.root, padding=(self.px(10), self.px(5)))
        bar.pack(side="bottom", fill="x")
        self.status = ttk.Label(bar, text="Ready")
        self.status.pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=self.px(160))

    def _build_form(self) -> None:
        px, s = self.px, self.settings
        side = ttk.Frame(self.root, width=px(320))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        buttons = ttk.Frame(side, padding=(px(12), px(8)))
        buttons.pack(side="bottom", fill="x")
        self.scan_button = ttk.Button(buttons, text="Scan", command=self.start_scan)
        self.scan_button.pack(side="left", fill="x", expand=True, ipady=px(3))
        self.stop_button = ttk.Button(buttons, text="Stop", command=self.stop_scan)
        self.stop_button.pack(side="left", padx=(px(6), 0), ipady=px(3))
        self.demo_button = ttk.Button(side, text="Try the demo", command=self.start_demo)
        self.demo_button.pack(side="bottom", fill="x", padx=px(12), pady=(px(6), 0))

        # The rest scrolls, so every field stays reachable on a small laptop screen
        holder = ttk.Frame(side)
        holder.pack(fill="both", expand=True)
        background = ttk.Style().lookup("TFrame", "background") or self.root.cget("background")
        canvas = tk.Canvas(holder, highlightthickness=0, background=background)
        scroll = ttk.Scrollbar(holder, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        form = ttk.Frame(canvas, padding=(px(12), px(10), px(12), px(4)))
        form.columnconfigure(0, weight=1)
        window = canvas.create_window(0, 0, anchor="nw", window=form)

        def fit_form(_event=None):
            canvas.itemconfigure(window, width=canvas.winfo_width())
            canvas.configure(scrollregion=(0, 0, 1, form.winfo_reqheight()))
            if form.winfo_reqheight() > canvas.winfo_height():
                scroll.pack(side="right", fill="y", before=canvas)
            else:
                scroll.pack_forget()
                canvas.yview_moveto(0)

        def wheel(event):
            if scroll.winfo_ismapped():
                up = event.num == 4 or event.delta > 0
                canvas.yview_scroll(-1 if up else 1, "units")

        form.bind("<Configure>", fit_form)
        canvas.bind("<Configure>", fit_form)
        for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            holder.bind_all(event, lambda e: wheel(e) if str(e.widget).startswith(str(holder)) else None, add="+")

        def section(text):
            ttk.Label(form, text=text, style="Section.TLabel").grid(sticky="w", pady=(px(8), px(2)))

        section("Switch")
        self.hosts = self._entry(form, "IP address or hostname", s.hosts)
        section("Login")
        self.method = Choice(form, METHODS, s.method)
        self.method.grid(sticky="ew", pady=(px(2), px(4)))
        self.method.bind("<<ComboboxSelected>>", lambda _e: self._show_method())

        self.method_frames: dict[str, ttk.Frame] = {}
        for name in ("community", "v3", "ssh"):
            frame = self.method_frames[name] = ttk.Frame(form)
            frame.columnconfigure(0, weight=1)
        self.method_row = form.grid_size()[1]

        f = self.method_frames["community"]
        self.community = self._entry(f, "Community string (blank = public)", secret=True)
        f = self.method_frames["v3"]
        self.snmp_user = self._entry(f, "Username", s.snmp_user)
        self.auth_proto = self._choice(f, "Authentication", AUTH_CHOICES, s.auth_proto)
        self.auth_key = self._entry(f, "Authentication passphrase", secret=True)
        self.priv_proto = self._choice(f, "Privacy (encryption)", PRIV_CHOICES, s.priv_proto)
        self.priv_key = self._entry(f, "Privacy passphrase", secret=True)
        for box in (self.auth_proto, self.priv_proto):
            box.bind("<<ComboboxSelected>>", lambda _e: self._show_method())
        f = self.method_frames["ssh"]
        self.ssh_type = self._choice(f, "Switch platform", SSH_DEVICE_TYPES, s.ssh_device_type)
        self.ssh_user = self._entry(f, "Username", s.ssh_user)
        self.ssh_password = self._entry(f, "Password", secret=True)
        self.enable_secret = self._entry(f, "Enable secret (if needed)", secret=True)
        form.rowconfigure(self.method_row, weight=0)
        self.form = form

        options = ttk.Frame(form)
        options.columnconfigure(0, weight=1)
        options.grid(row=self.method_row + 1, sticky="ew")
        ttk.Label(options, text="Options", style="Section.TLabel").grid(sticky="w", pady=(px(8), px(2)))
        self.crawl = tk.BooleanVar(value=s.crawl)
        self.include_hosts = tk.BooleanVar(value=s.include_hosts)
        self.collect_macs = tk.BooleanVar(value=s.collect_macs)
        self.collect_logs = tk.BooleanVar(value=s.collect_logs)
        self.find_ips = tk.BooleanVar(value=s.find_ips)
        self.collect_health = tk.BooleanVar(value=s.collect_health)
        for text, var in (("Find and scan connected switches", self.crawl),
                          ("Show end devices (PCs, phones, …)", self.include_hosts),
                          ("Read MAC address tables", self.collect_macs),
                          ("Read switch logs", self.collect_logs),
                          ("Read hardware health (SSH only)", self.collect_health),
                          ("Find IPs (contacts every address)", self.find_ips)):
            ttk.Checkbutton(options, text=text, variable=var).grid(sticky="w", pady=px(1))
        self.name = self._entry(options, "Scan name (blank = switch name)")
        self.watch_ports = self._entry(options, "Ports that must stay up (e.g. 4, 12)", s.watch_ports)
        ttk.Label(options, text="Save scans in").grid(sticky="w", pady=(px(4), 0))
        row = ttk.Frame(options)
        row.grid(sticky="ew")
        self.out_dir_var = tk.StringVar(value=s.out_dir)
        ttk.Entry(row, textvariable=self.out_dir_var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="…", width=3, command=self._browse).pack(side="left", padx=(px(4), 0))

        self.advanced_shown = tk.BooleanVar(value=False)
        self.advanced = ttk.Frame(options)
        ttk.Checkbutton(options, text="Show advanced settings", variable=self.advanced_shown,
                        command=self._show_method).grid(sticky="w", pady=(px(8), 0))
        self.advanced_row = options.grid_size()[1]
        self.max_devices = tk.StringVar(value=s.max_devices)
        self.snmp_port, self.ssh_port = tk.StringVar(value=s.snmp_port), tk.StringVar(value=s.ssh_port)
        self.timeout, self.retries = tk.StringVar(value=s.timeout), tk.StringVar(value=s.retries)
        self.advanced.columnconfigure(0, weight=1)
        self.advanced_fields = []
        for i, (label, var, only) in enumerate((
                ("Maximum switches to scan", self.max_devices, ""), ("SSH port", self.ssh_port, "ssh"),
                ("SNMP port", self.snmp_port, "snmp"), ("SNMP timeout (seconds)", self.timeout, "snmp"),
                ("SNMP retries", self.retries, "snmp"))):
            widgets = (ttk.Label(self.advanced, text=label), ttk.Entry(self.advanced, textvariable=var, width=7))
            for col, w in enumerate(widgets):
                w.grid(row=i, column=col, sticky="w", pady=px(2))
            self.advanced_fields.append((only, widgets))
        ttk.Label(self.advanced, text="Subnets for Find IPs (blank = this PC's)").grid(
            row=9, columnspan=2, sticky="w", pady=(px(4), 0))
        self.subnets = ttk.Entry(self.advanced)
        self.subnets.insert(0, s.subnets)
        self.subnets.grid(row=10, columnspan=2, sticky="ew")

    def _entry(self, parent, label: str, value: str = "", secret: bool = False) -> ttk.Entry:
        ttk.Label(parent, text=label).grid(sticky="w", pady=(self.px(4), 0))
        entry = ttk.Entry(parent, show="●" if secret else "")
        entry.insert(0, value)
        entry.grid(sticky="ew")
        entry.bind("<Return>", lambda _e: self.start_scan())
        return entry

    def _choice(self, parent, label: str, options: list[tuple[str, str]], key: str) -> Choice:
        ttk.Label(parent, text=label).grid(sticky="w", pady=(self.px(4), 0))
        box = Choice(parent, options, key)
        box.grid(sticky="ew")
        return box

    def _build_results(self) -> None:
        px = self.px
        right = ttk.Frame(self.root, padding=(0, px(8), px(10), 0))
        right.pack(side="left", fill="both", expand=True)
        bar = ttk.Frame(right)
        bar.pack(fill="x", pady=(0, px(6)))
        self.folder_button = ttk.Button(bar, text="Open folder", command=lambda: self._open(self.out_dir))
        self.folder_button.pack(side="right")
        self.report_button = ttk.Button(bar, text="Open HTML report",
                                        command=lambda: self._open(self.out_dir / "topology.html"))
        self.report_button.pack(side="right", padx=px(6))
        self.summary = ttk.Label(bar, style="Section.TLabel", text="No scan yet")
        self.summary.pack(side="left")

        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        self.map = TopologyMap(self.tabs, px, self.show_ports_of)
        self.tabs.add(self.map, text="Map")
        self.tables: dict[str, Table] = {}
        self.health = ttk.Notebook(self.tabs)  # its own row of tabs, so the main row stays short
        for name, columns in TABLES.items():
            book = self.health if name in HEALTH_TABS else self.tabs
            if name == HEALTH_TABS[0]:
                self.tabs.add(self.health, text="Health")
            self.tables[name] = Table(book, columns, px)
            book.add(self.tables[name], text=name)
        for name in ("Changes", "Ports", "MAC table", "End devices"):
            ttk.Button(self.tables[name].bar, text="Device names", command=self.edit_names).pack(side="right")
        for name in HEALTH_TABS[1:]:
            self.tables[name].empty_text = "nothing read (needs an SSH scan of a Cisco switch)"
        log_frame = ttk.Frame(self.tabs)
        self.log = tk.Text(log_frame, state="disabled", wrap="word", font="TkFixedFont", relief="flat",
                           padx=px(8), pady=px(6))
        scroll = ttk.Scrollbar(log_frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        self.log_frame = log_frame
        self.tabs.add(log_frame, text="Scan log")
        for book in (self.tabs, self.health):
            book.bind("<<NotebookTabChanged>>", lambda _e: self._fill_current_table())

    # --- form -------------------------------------------------------------
    def _show_method(self) -> None:
        method = self.method.key
        wanted = {"ssh": "ssh", "snmpv3": "v3"}.get(method, "community")
        for name, frame in self.method_frames.items():
            if name == wanted:
                frame.grid(row=self.method_row, sticky="ew")
            else:
                frame.grid_remove()
        auth = self.auth_proto.key != "none"
        self.auth_key.configure(state="normal" if auth else "disabled")
        self.priv_proto.configure(state="readonly" if auth else "disabled")
        self.priv_key.configure(state="normal" if auth and self.priv_proto.key != "none" else "disabled")
        for only, widgets in self.advanced_fields:
            for w in widgets:
                w.grid() if only in ("", "ssh" if method == "ssh" else "snmp") else w.grid_remove()
        if self.advanced_shown.get():
            self.advanced.grid(row=self.advanced_row, sticky="ew")
        else:
            self.advanced.grid_remove()

    def read_form(self) -> tuple[FormSettings, Secrets]:
        settings = FormSettings(
            hosts=self.hosts.get().strip(), method=self.method.key,
            snmp_user=self.snmp_user.get(), auth_proto=self.auth_proto.key, priv_proto=self.priv_proto.key,
            ssh_device_type=self.ssh_type.key, ssh_user=self.ssh_user.get(),
            crawl=self.crawl.get(), include_hosts=self.include_hosts.get(), collect_macs=self.collect_macs.get(),
            collect_logs=self.collect_logs.get(), collect_health=self.collect_health.get(),
            find_ips=self.find_ips.get(), subnets=self.subnets.get().strip(),
            watch_ports=self.watch_ports.get().strip(),
            max_devices=self.max_devices.get(), snmp_port=self.snmp_port.get(), ssh_port=self.ssh_port.get(),
            timeout=self.timeout.get(), retries=self.retries.get(), out_dir=self.out_dir_var.get().strip())
        secrets = Secrets(community=self.community.get(), auth_key=self.auth_key.get(),
                          priv_key=self.priv_key.get(), ssh_password=self.ssh_password.get(),
                          enable_secret=self.enable_secret.get())
        return settings, secrets

    def _browse(self) -> None:
        chosen = filedialog.askdirectory(title="Save scans in", initialdir=self.out_dir_var.get() or None)
        if chosen:
            self.out_dir_var.set(str(Path(chosen)))

    # --- scanning ---------------------------------------------------------
    def start_scan(self) -> None:
        if self.job:
            return
        settings, secrets = self.read_form()
        try:
            hosts = parse_hosts(settings.hosts)
            opts = build_options(settings, secrets)
            if not settings.out_dir:
                raise FormError("Choose a folder to save scans in.")
        except FormError as exc:
            messagebox.showwarning("Check the settings", str(exc))
            return
        self._remember(settings)
        self._start(ScanJob(hosts, opts, Path(settings.out_dir).expanduser(), self.name.get()))

    def start_demo(self) -> None:
        if self.job:
            return
        settings, _ = self.read_form()
        out = Path(settings.out_dir or load_settings().out_dir).expanduser()
        self._start(ScanJob([DEMO_HOST], demo_options(settings.include_hosts), out, "Demo network"))

    def _start(self, job: ScanJob) -> None:
        self.job = job
        self._set_log("")
        self._show(None, None, "Scanning…")
        self.tabs.select(self.log_frame)
        self.status.configure(text=f"Scanning {', '.join(job.hosts)}…")
        self.progress.pack(side="right")
        self.progress.start(12)
        self._update_buttons()
        job.start()
        self.root.after(50, self._poll, job)

    def stop_scan(self) -> None:
        if self.job:
            self.stop_button.configure(state="disabled")
            self.status.configure(text="Stopping…")
            self.job.cancel()

    def _poll(self, job: ScanJob) -> None:
        lines = []
        while True:
            try:
                kind, payload = job.events.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                lines.append(payload)
                continue
            self._append_log(lines)
            self._finish(kind, payload)
            return
        self._append_log(lines)
        self.root.after(100, self._poll, job)

    def _finish(self, kind: str, payload) -> None:
        self.job = None
        self.progress.stop()
        self.progress.pack_forget()
        if kind == "done":
            self._scan_done(payload)
        elif kind == "cancelled":
            self._append_log(["\nstopped; nothing was saved"])
            self._show(None, None, "Scan stopped")
            self.status.configure(text="Stopped. Nothing was saved.")
        else:
            self._append_log([f"\nscan failed: {payload}"])
            self._show(None, None, "Scan failed")
            self.status.configure(text="Scan failed")
            messagebox.showerror("Scan failed", payload)
        self._update_buttons()

    def _scan_done(self, result: ScanResult) -> None:
        topo = result.topo
        if not topo.devices:
            self._show(topo, None, "No switch could be scanned")
            self.tabs.select(self.tables["Problems"])
            self.status.configure(text="No switch could be scanned. Nothing was saved.")
            reasons = "\n".join(f"{f['host']}: {f['error']}" for f in topo.failures[:5])
            messagebox.showerror("No switch could be scanned", reasons + "\n\nCheck the address and the login.")
            return
        self._show(topo, result.out_dir)
        self.tabs.select(self.map)
        if result.save_error:
            self.status.configure(text="Scan finished, but it could not be saved")
            messagebox.showerror("Could not save the scan", result.save_error)
        else:
            self._append_log([f"saved to {result.out_dir}"])
            self.status.configure(text=f"Saved to {result.out_dir}")

    # --- results ----------------------------------------------------------
    def _show(self, topo: Topology | None, out_dir: Path | None, summary: str = "") -> None:
        self.topo, self.out_dir = topo, out_dir
        if topo and not summary:
            problems = sum(row[1] != "Notice" for row in table_rows(topo, "Problems"))
            faulty = sum(has_errors(i) for d in topo.devices for i in d.interfaces)
            counts = [(len(topo.devices), "switch scanned", "switches scanned"),
                      (len(topo.nodes), "device on the map", "devices on the map"),
                      (len(topo.links), "link", "links"), (faulty, "port with errors", "ports with errors"),
                      (len(topo.changes), "change", "changes"),
                      (sum(c.level == "warning" for c in topo.changes), "to look at", "to look at"),
                      (problems, "problem", "problems")]
            summary = "   ·   ".join(f"{n} {one if n == 1 else many}" for n, one, many in counts
                                     if n or one not in ("problem", "port with errors", "change", "to look at"))
        self.summary.configure(text=summary)
        self.map.set_topology(topo if topo and topo.nodes else None)
        self._stale = set(self.tables)
        self.tables["Changes"].empty_text = "no earlier scan with this name to compare with" if topo else "0 rows"
        self.tabs.tab(self.tables["End devices"],
                      state="normal" if topo and topo.include_hosts else "hidden")
        self._fill_current_table()
        self._update_buttons()

    def _fill_current_table(self) -> None:
        """Fill a table the first time its tab is looked at (MAC tables can be huge)."""
        current = self.tabs.select()
        if current == str(self.health):
            current = self.health.select()
        for name in list(self._stale):
            if str(self.tables[name]) == current:
                self._stale.discard(name)
                self.tables[name].set_rows(table_rows(self.topo, name) if self.topo else [])

    def show_ports_of(self, switch: str) -> None:
        table = self.tables["Ports"]
        self.tabs.select(table)
        self._fill_current_table()
        table.filter.set("")
        table.switch.set(switch)
        table.refresh()

    def open_saved(self) -> None:
        if self.job:
            return
        base = self.out_dir_var.get()
        chosen = filedialog.askopenfilename(
            title="Open a saved scan", initialdir=base if Path(base).is_dir() else None,
            filetypes=[("switchscan topology", "topology.json"), ("JSON files", "*.json")])
        if chosen:
            self.load_saved(Path(chosen))

    def edit_names(self) -> NamesWindow:
        names = (self.topo.names if self.topo else {}) | load_names()
        return NamesWindow(self.root, self.px, known_devices(self.topo, names), self.save_names)

    def save_names(self, changed: dict[str, str]) -> bool:
        try:
            save_names(load_names() | changed)
        except OSError as exc:
            messagebox.showerror("Could not save the names", str(exc))
            return False
        if self.topo and changed:
            names = self.topo.names | changed
            set_names(self.topo, {mac: name for mac, name in names.items() if name})
            self._show(self.topo, self.out_dir)
        return True

    def compare_saved(self) -> None:
        """Redo the Changes tab against a scan of the user's choice. The saved files stay as they are."""
        if self.job or not self.topo:
            return
        base = self.out_dir.parent if self.out_dir else Path(self.out_dir_var.get())
        chosen = filedialog.askopenfilename(
            title="Compare the open scan with an earlier one", initialdir=base if base.is_dir() else None,
            filetypes=[("switchscan topology", "topology.json"), ("JSON files", "*.json")])
        if chosen:
            self.compare_to(Path(chosen))

    def compare_to(self, path: Path) -> None:
        try:
            old = load_topology(path)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not open the scan", f"{path}\n\n{exc}")
            return
        if old.scanned_at > self.topo.scanned_at:
            messagebox.showwarning("Compare", "That scan is newer than the one that is open. "
                                              "Open the newer scan first, then compare it with the older one.")
            return
        compare_with(self.topo, old)
        self._show(self.topo, self.out_dir)
        self.tabs.select(self.tables["Changes"])

    def load_saved(self, path: Path) -> None:
        try:
            topo = load_topology(path)
            set_names(topo, topo.names | load_names())
            self._show(topo, path.parent)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not open the scan", f"{path}\n\n{exc}")
            return
        self.tabs.select(self.map)
        try:
            log = (path.parent / "scan.log").read_text(encoding="utf-8")
        except (OSError, ValueError):
            log = ""  # saved by an older version, or moved on its own
        self._set_log(f"opened {path}\nscanned at {topo.scanned_at}\n\n{log}")
        self.status.configure(text=f"Opened {path}")

    def _open(self, path: Path) -> None:
        try:
            open_path(path)
        except OSError as exc:
            messagebox.showerror("Could not open it", f"{path}\n\n{exc}")

    def _set_log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("end", text)
        self.log.configure(state="disabled")

    def _append_log(self, lines: list[str]) -> None:
        if lines:
            self.log.configure(state="normal")
            self.log.insert("end", "\n".join(lines) + "\n")
            self.log.configure(state="disabled")
            self.log.see("end")

    def _update_buttons(self) -> None:
        busy = self.job is not None
        for button in (self.scan_button, self.demo_button):
            button.configure(state="disabled" if busy else "normal")
        self.stop_button.configure(state="normal" if busy else "disabled")
        self.file_menu.entryconfigure(0, state="disabled" if busy else "normal")
        self.file_menu.entryconfigure(1, state="normal" if self.topo and self.topo.devices and not busy else "disabled")
        self.folder_button.configure(state="normal" if self.out_dir else "disabled")
        has_report = self.out_dir and (self.out_dir / "topology.html").exists()
        self.report_button.configure(state="normal" if has_report else "disabled")

    def _remember(self, settings: FormSettings) -> None:
        try:
            save_settings(settings)
        except OSError:
            pass  # only a convenience: a read-only profile must not stop a scan

    def close(self) -> None:
        if self.job and not messagebox.askyesno("Scan running", "A scan is still running. Stop it and exit?"):
            return
        if self.job:
            self.job.cancel()
        self._remember(self.read_form()[0])
        self.root.destroy()


def enable_high_dpi() -> None:
    """Ask Windows for real pixels, so text isn't blurry on scaled displays."""
    if sys.platform == "win32":
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--selftest"]:
        from .selftest import run

        return run(Path(argv[1]))
    enable_high_dpi()
    root = tk.Tk()
    app = App(root)
    if argv and Path(argv[0]).is_file():
        root.after(100, app.load_saved, Path(argv[0]))
    root.mainloop()
    # SSH sessions left over from a stopped scan would otherwise keep the process alive
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
