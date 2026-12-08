"""Native dark-mode desktop GUI for Drive Sentinel using built-in Tkinter (Tk 9.0+).

Runs standalone without Microsoft Edge, WebView2, or any browser process.
"""

from __future__ import annotations

import ctypes
from datetime import datetime
import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from . import __version__
from .monitor import DriveMonitor

# ---------------------------------------------------------------------------
# Color Palette (Dark Obsidian Theme)
# ---------------------------------------------------------------------------
BG_ROOT = "#0b0f17"
BG_PANEL = "#111827"
BG_CARD = "#151e2e"
BG_ELEVATED = "#1a2538"
BG_ELEVATED_HOVER = "#233149"
BG_INPUT = "#0d1320"
BORDER = "#1a2436"
BORDER_BRIGHT = "#26344d"

TEXT_PRIMARY = "#e5edf8"
TEXT_MUTED = "#90a4c0"
TEXT_DIM = "#607594"

ACCENT_CYAN = "#38bdf8"
ACCENT_CYAN_DARK = "#0c4a6e"
ACCENT_CORAL = "#f87171"
ACCENT_CORAL_LINE = "#fb7185"
ACCENT_AMBER = "#f59e0b"
ACCENT_EMERALD = "#34d399"
ACCENT_PURPLE = "#a78bfa"

BADGE_DANGER_BG = "#3b1722"
BADGE_WARN_BG = "#382810"
BADGE_OK_BG = "#0f2f28"
BADGE_INFO_BG = "#10283d"
BADGE_NEUTRAL_BG = "#1e293b"

FONT_FAMILY = "Segoe UI"
FONT_MONO = "Consolas"


# ---------------------------------------------------------------------------
# Formatting & Filtering Pure Helpers
# ---------------------------------------------------------------------------

def resolve_asset_path(filename: str) -> str | None:
    """Locate a bundled UI asset (`icon.ico`, `icon.png`, etc.) across dev and PyInstaller builds."""
    candidates: list[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "drive_sentinel", "web", filename))
        candidates.append(os.path.join(meipass, filename))
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(pkg_dir, "web", filename))
    candidates.append(os.path.join(pkg_dir, filename))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def fmt_rate(bps: float | None) -> str:
    """Format bytes per second cleanly for display."""
    if bps is None:
        return "N/A"
    val = max(0.0, float(bps))
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB/s"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.2f} MB/s"
    if val >= 1024:
        return f"{val / 1024:.1f} KB/s"
    return f"{int(round(val))} B/s"


def fmt_bytes(num: float | None) -> str:
    """Format byte counts cleanly."""
    if num is None:
        return "N/A"
    val = max(0.0, float(num))
    if val >= 1024 ** 4:
        return f"{val / (1024 ** 4):.2f} TB"
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.1f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(round(val))} B"


def fmt_duration(seconds: float | None) -> str:
    """Format seconds into compact h/m/s string."""
    if seconds is None:
        return "0s"
    total = max(0, int(round(float(seconds))))
    hours, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {mins:02d}m {secs:02d}s"
    if mins > 0:
        return f"{mins}m {secs:02d}s"
    return f"{secs}s"


def fmt_clock(ts: float | None) -> str:
    """Format epoch timestamp into local HH:MM:SS."""
    if not ts:
        return "--:--:--"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return "--:--:--"


def format_baseline_metrics(baseline: dict[str, Any]) -> dict[str, Any]:
    """Compute display labels and colors for the Sustained SSD Wear Baseline panel."""
    status = str(baseline.get("health_status") or "healthy").lower()
    if status == "harmful":
        badge_text = "HARMFUL WEAR RATE (> 1 MB/s)"
        badge_fg = ACCENT_CORAL
        badge_bg = BADGE_DANGER_BG
    elif status == "watch":
        badge_text = "ELEVATED WATCH (256 KB/s - 1 MB/s)"
        badge_fg = ACCENT_AMBER
        badge_bg = BADGE_WARN_BG
    else:
        badge_text = "HEALTHY BASELINE (< 256 KB/s)"
        badge_fg = ACCENT_EMERALD
        badge_bg = BADGE_OK_BG

    sustained_w = float(baseline.get("sustained_write_bps") or 0.0)
    sustained_r = float(baseline.get("sustained_read_bps") or 0.0)
    session_avg_w = float(baseline.get("session_avg_write_bps") or 0.0)
    session_tot_w = float(baseline.get("session_total_write_bytes") or 0.0)
    gb_day = float(baseline.get("tbw_gb_day") or 0.0)
    tb_mo = float(baseline.get("tbw_tb_month") or 0.0)
    tb_yr = float(baseline.get("tbw_tb_year") or 0.0)
    years = baseline.get("years_per_600_tbw")
    ssd_tbw_ref = int(round(float(baseline.get("ssd_tbw_ref") or 600.0)))
    window_s = int(round(float(baseline.get("window_seconds") or 0)))

    if years is None or years >= 999:
        endurance_str = "Minimal impact (>100 yrs)"
    elif years >= 10:
        endurance_str = f"~{years:.1f} yrs @ {ssd_tbw_ref} TBW"
    else:
        endurance_str = f"~{years:.2f} yrs @ {ssd_tbw_ref} TBW"

    # Meter scale: 0 -> 2 MB/s (where 256 KB/s = 12.5%, 1 MB/s = 50%, >= 2 MB/s = 100%)
    meter_max_bps = max(2 * 1024 * 1024.0, float(baseline.get("harmful_min_bps") or 1024 * 1024) * 2.0)
    ratio = max(0.0, min(1.0, sustained_w / meter_max_bps))

    return {
        "badge_text": badge_text,
        "badge_fg": badge_fg,
        "badge_bg": badge_bg,
        "window_label": f"{window_s}s avg" if window_s > 0 else "warming up",
        "sustained_write": fmt_rate(sustained_w),
        "sustained_read": fmt_rate(sustained_r),
        "session_avg_write": fmt_rate(session_avg_w),
        "session_total_write": fmt_bytes(session_tot_w),
        "tbw_projection": f"{gb_day:.1f} GB/d · {tb_mo:.2f} TB/m · {tb_yr:.2f} TB/y",
        "endurance": endurance_str,
        "summary": str(baseline.get("health_summary") or ""),
        "ratio": ratio,
    }


def filter_and_sort_processes(
    processes: list[dict[str, Any]],
    search: str = "",
    eaters_only: bool = False,
    flagged_only: bool = False,
    hide_kernel: bool = False,
    sort_col: str = "write_bps",
    sort_desc: bool = True,
) -> list[dict[str, Any]]:
    """Filter and sort snapshot process dicts cleanly for the Process Table."""
    q = search.strip().lower()
    filtered: list[dict[str, Any]] = []
    for proc in processes:
        if hide_kernel and proc.get("is_system_kernel"):
            continue
        if eaters_only and not proc.get("is_ssd_eater"):
            continue
        if flagged_only and proc.get("severity") not in ("high", "medium", "watch") and not proc.get("is_ssd_eater"):
            continue
        if q:
            hay = " ".join([
                str(proc.get("name") or ""),
                str(proc.get("exe_path") or ""),
                str(proc.get("pid") or ""),
                " ".join(proc.get("active_files") or []),
                " ".join(proc.get("reasons") or []),
            ]).lower()
            if q not in hay:
                continue
        filtered.append(proc)

    def sort_key(item: dict[str, Any]) -> tuple[Any, ...]:
        if sort_col in ("name", "severity"):
            return (str(item.get(sort_col) or "").lower(), -float(item.get("write_bps") or 0.0))
        if sort_col == "pid":
            return (int(item.get("pid") or 0),)
        if sort_col == "target":
            files = item.get("active_files") or item.get("target_drives") or []
            return (",".join(str(x) for x in files).lower(),)
        return (float(item.get(sort_col) or 0.0), float(item.get("session_write_bytes") or 0.0))

    filtered.sort(key=sort_key, reverse=sort_desc)
    return filtered


def _apply_windows_chrome(window: tk.Misc) -> None:
    """Apply Windows 11 dark titlebar (DWMWA_USE_IMMERSIVE_DARK_MODE) safely."""
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        val = ctypes.c_int(1)
        dwmapi = ctypes.windll.dwmapi
        for attr in (20, 19):
            rc = dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
            if rc == 0:
                break
    except Exception:
        pass


def _enable_windows_dpi_and_app_id() -> None:
    """Enable per-monitor DPI awareness and distinct taskbar AppUserModelID on Windows."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("DriveSentinel.Desktop.Monitor")
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Process Inspector Modal
# ---------------------------------------------------------------------------

class ProcessInspectorDialog(tk.Toplevel):
    """Modal inspector displaying executable details, active handles, and written files."""

    def __init__(
        self,
        parent: tk.Widget,
        gui: "DriveSentinelGUI",
        pid: int,
        name_hint: str = "",
        icon_photo: tk.PhotoImage | None = None,
    ) -> None:
        super().__init__(parent)
        self._gui = gui
        self._pid = pid
        self.title(f"Process Inspector — {name_hint or 'PID'} ({pid})")
        self.configure(bg=BG_ROOT)
        self.geometry("920x580")
        self.minsize(720, 440)
        self.transient(parent.winfo_toplevel())
        if icon_photo is not None:
            try:
                self.iconphoto(False, icon_photo)
            except Exception:
                pass
        _apply_windows_chrome(self)

        self.bind("<Escape>", lambda _e: self.destroy())
        self._build_widgets()
        self._load_async()

    def _build_widgets(self) -> None:
        top = tk.Frame(self, bg=BG_PANEL, highlightthickness=0, padx=14, pady=12)
        top.pack(fill="x", padx=12, pady=(12, 8))

        header_row = tk.Frame(top, bg=BG_PANEL)
        header_row.pack(fill="x")
        self._title_lbl = tk.Label(
            header_row,
            text=f"Inspecting PID {self._pid}...",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_FAMILY, 13, "bold"),
        )
        self._title_lbl.pack(side="left")

        btn_bar = tk.Frame(header_row, bg=BG_PANEL)
        btn_bar.pack(side="right")
        self._elevate_btn = tk.Button(
            btn_bar,
            text="Enable Kernel Mode (Admin)",
            command=self._gui._on_elevate,
            bg=BADGE_WARN_BG,
            fg=ACCENT_AMBER,
            activebackground=BG_ELEVATED,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightthickness=0,
            takefocus=0,
            padx=10,
            pady=4,
            cursor="hand2",
            font=(FONT_FAMILY, 9, "bold"),
        )
        tk.Button(
            btn_bar,
            text="Refresh",
            command=self._load_async,
            bg=BG_ELEVATED,
            fg=TEXT_PRIMARY,
            activebackground=BORDER_BRIGHT,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightthickness=0,
            takefocus=0,
            padx=10,
            pady=4,
            cursor="hand2",
            font=(FONT_FAMILY, 9),
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            btn_bar,
            text="Close",
            command=self.destroy,
            bg=BG_ELEVATED,
            fg=TEXT_MUTED,
            activebackground=BORDER_BRIGHT,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightthickness=0,
            takefocus=0,
            padx=10,
            pady=4,
            cursor="hand2",
            font=(FONT_FAMILY, 9),
        ).pack(side="right", padx=(6, 0))

        self._meta_lbl = tk.Label(
            top,
            text="Reading executable path, parent process, and active open/written file handles...",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=(FONT_MONO, 9),
            justify="left",
            anchor="w",
        )
        self._meta_lbl.pack(fill="x", pady=(6, 2))

        self._notice_lbl = tk.Label(
            top,
            text="",
            bg=BG_PANEL,
            fg=ACCENT_AMBER,
            font=(FONT_FAMILY, 9),
            justify="left",
            anchor="w",
            wraplength=860,
        )

        body = tk.Frame(self, bg=BG_PANEL, highlightthickness=0, padx=10, pady=10)
        body.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        cols = ("mode", "path", "size", "delta", "flags")
        self._tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="browse")
        self._tree.heading("mode", text="Mode / Source")
        self._tree.heading("path", text="Target File Path")
        self._tree.heading("size", text="Current Size")
        self._tree.heading("delta", text="Observed Delta")
        self._tree.heading("flags", text="Classification")

        self._tree.column("mode", width=115, stretch=False, anchor="w")
        self._tree.column("path", width=480, stretch=True, anchor="w")
        self._tree.column("size", width=95, stretch=False, anchor="e")
        self._tree.column("delta", width=105, stretch=False, anchor="e")
        self._tree.column("flags", width=110, stretch=False, anchor="center")

        ysb = ttk.Scrollbar(body, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=ysb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")

    def _load_async(self) -> None:
        def worker() -> None:
            data = self._gui.monitor.inspect_process(self._pid)
            try:
                if self.winfo_exists():
                    self.after(0, lambda: self._populate(data))
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _populate(self, data: dict[str, Any]) -> None:
        if not self.winfo_exists():
            return
        name = data.get("name") or f"PID {self._pid}"
        self._title_lbl.configure(text=f"{name}  (PID {data.get('pid', self._pid)})")

        exe = data.get("exe_path") or "Unavailable"
        parent = data.get("parent_name") or "Unknown"
        ppid = data.get("ppid", 0)
        cmd = data.get("cmdline") or "Unavailable"
        if len(cmd) > 150:
            cmd = cmd[:147] + "..."
        self._meta_lbl.configure(
            text=f"Executable : {exe}\nParent     : {parent} (PID {ppid})\nCommand    : {cmd}"
        )

        msg = data.get("message") or ""
        if msg:
            self._notice_lbl.configure(text=msg)
            self._notice_lbl.pack(fill="x", pady=(4, 0))
        else:
            self._notice_lbl.pack_forget()

        if data.get("needs_elevation") and not data.get("elevated") and not self._gui.monitor.collector.is_elevated():
            self._elevate_btn.pack(side="right", padx=(6, 0))
        else:
            self._elevate_btn.pack_forget()

        for iid in self._tree.get_children():
            self._tree.delete(iid)

        files = data.get("files") or []
        if not files:
            self._tree.insert("", "end", values=("-", "No open or actively written files detected.", "-", "-", "-"))
            return
        for item in files:
            flags: list[str] = []
            if item.get("mtime_changed"):
                flags.append("Modified")
            if item.get("is_log_like"):
                flags.append("Log / Cache")
            delta_b = item.get("delta_bytes") or 0
            delta_str = f"+{fmt_bytes(delta_b)}" if delta_b > 0 else fmt_bytes(delta_b)
            self._tree.insert(
                "",
                "end",
                values=(
                    str(item.get("access_mode") or "open"),
                    str(item.get("path") or ""),
                    fmt_bytes(item.get("size_bytes")),
                    delta_str,
                    ", ".join(flags) or "Active",
                ),
            )


# ---------------------------------------------------------------------------
# Main Native Tk Desktop Application
# ---------------------------------------------------------------------------

class DriveSentinelGUI:
    """Native Tkinter standalone desktop UI bound directly to DriveMonitor."""

    def __init__(self, monitor: DriveMonitor) -> None:
        _enable_windows_dpi_and_app_id()
        self.monitor = monitor
        self.root = tk.Tk()
        self.root.title(f"Drive Sentinel v{__version__} — SSD Wear & Bad-Actor Monitor")
        self.root.configure(bg=BG_ROOT)

        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        win_w = min(1440, max(1060, int(sw * 0.90)))
        win_h = min(960, max(700, int(sh * 0.90)))
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 2)
        self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.root.minsize(1000, 660)

        self._icon_photo: tk.PhotoImage | None = None
        self._icon_small: tk.PhotoImage | None = None
        self._load_icons()
        _apply_windows_chrome(self.root)

        self._snapshot: dict[str, Any] = {}
        self._last_tick: int = -1
        self._running = True
        self._snapshot_queue: queue.SimpleQueue[dict[str, Any]] = queue.SimpleQueue()
        self._wake_event = self.monitor.subscribe()

        self._timeline_mode = "live"  # "live" (5m 1s) or "history" (6h 30s)
        self._timeline_points_cache: list[dict[str, Any]] = []
        self._timeline_hover_idx: int | None = None

        self._sort_col = "write_bps"
        self._sort_desc = True
        self._search_var = tk.StringVar(value="")
        self._eaters_only_var = tk.BooleanVar(value=False)
        self._flagged_only_var = tk.BooleanVar(value=False)
        self._hide_kernel_var = tk.BooleanVar(value=False)
        self._idle_after_var = tk.StringVar(value=str(int(round(self.monitor.idle_threshold_s))))
        self._interval_var = tk.StringVar(value=f"{self.monitor.sample_interval_s:g}s")

        self._drive_card_frames: list[tk.Frame] = []
        self._drive_card_widgets: dict[str, dict[str, Any]] = {}
        self._offender_sig: tuple[Any, ...] | None = None
        self._active_eaters_sig: tuple[Any, ...] | None = None
        self._events_sig: tuple[Any, ...] | None = None
        self._allowlist_sig: tuple[str, ...] | None = None
        self._status_clear_after_id: str | None = None

        self._setup_styles()
        self._build_layout()

        self.root.protocol("WM_DELETE_WINDOW", self._quit)
        self._search_var.trace_add("write", lambda *_: self._refresh_process_tree())

        # Start non-blocking background snapshot pump
        self._pump_thread = threading.Thread(target=self._snapshot_pump_worker, name="SentinelUISnapPump", daemon=True)
        self._pump_thread.start()
        self.root.after(80, self._drain_snapshots)

    # ------------------------------------------------------------------
    # Setup & Chrome
    # ------------------------------------------------------------------

    def _load_icons(self) -> None:
        ico_path = resolve_asset_path("icon.ico")
        if ico_path:
            try:
                self.root.iconbitmap(default=ico_path)
            except Exception:
                pass
        png_path = resolve_asset_path("icon.png")
        if png_path:
            try:
                photo = tk.PhotoImage(file=png_path)
                self._icon_photo = photo
                self.root.iconphoto(True, photo)
                factor = max(1, photo.width() // 28)
                self._icon_small = photo.subsample(factor, factor) if factor > 1 else photo
            except Exception:
                pass

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        # Ensure dropdown menus match dark theme
        self.root.option_add("*TCombobox*Listbox.background", BG_CARD)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT_PRIMARY)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT_CYAN_DARK)
        self.root.option_add("*TCombobox*Listbox.selectForeground", TEXT_PRIMARY)
        self.root.option_add("*TCombobox*Listbox.borderWidth", 0)
        self.root.option_add("*TCombobox*Listbox.highlightThickness", 0)

        style.configure(".", background=BG_ROOT, foreground=TEXT_PRIMARY, font=(FONT_FAMILY, 9))
        style.configure("TFrame", background=BG_ROOT, borderwidth=0)
        style.configure("Panel.TFrame", background=BG_PANEL, borderwidth=0)

        # Notebook & Tabs: strip all focus dashes and clam 3D light bevels
        style.configure(
            "Sentinel.TNotebook",
            background=BG_ROOT,
            borderwidth=0,
            lightcolor=BG_ROOT,
            darkcolor=BG_ROOT,
            bordercolor=BG_ROOT,
            tabmargins=[0, 2, 0, 4],
        )
        style.layout(
            "Sentinel.TNotebook.Tab",
            [
                (
                    "Notebook.tab",
                    {
                        "sticky": "nswe",
                        "children": [
                            (
                                "Notebook.padding",
                                {
                                    "side": "top",
                                    "sticky": "nswe",
                                    "children": [("Notebook.label", {"side": "top", "sticky": ""})],
                                },
                            )
                        ],
                    },
                )
            ],
        )
        style.configure(
            "Sentinel.TNotebook.Tab",
            background=BG_PANEL,
            foreground=TEXT_MUTED,
            padding=[16, 8],
            borderwidth=0,
            lightcolor=BG_PANEL,
            darkcolor=BG_PANEL,
            bordercolor=BG_ROOT,
            focuscolor=BG_ELEVATED,
            font=(FONT_FAMILY, 10, "bold"),
        )
        style.map(
            "Sentinel.TNotebook.Tab",
            background=[("selected", BG_ELEVATED), ("active", BG_CARD)],
            foreground=[("selected", ACCENT_CYAN), ("active", TEXT_PRIMARY)],
            lightcolor=[("selected", BG_ELEVATED), ("active", BG_CARD)],
            darkcolor=[("selected", BG_ELEVATED), ("active", BG_CARD)],
        )

        # Treeview: strip outer box border and column heading bevel lines
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure(
            "Treeview",
            background=BG_PANEL,
            fieldbackground=BG_PANEL,
            foreground=TEXT_PRIMARY,
            borderwidth=0,
            lightcolor=BG_PANEL,
            darkcolor=BG_PANEL,
            bordercolor=BG_PANEL,
            focuscolor=ACCENT_CYAN_DARK,
            rowheight=28,
            font=(FONT_FAMILY, 9),
        )
        style.map(
            "Treeview",
            background=[("selected", ACCENT_CYAN_DARK)],
            foreground=[("selected", TEXT_PRIMARY)],
        )
        style.layout(
            "Treeview.Heading",
            [
                ("Treeheading.cell", {"sticky": "nswe"}),
                (
                    "Treeheading.padding",
                    {
                        "sticky": "nswe",
                        "children": [
                            ("Treeheading.image", {"side": "right", "sticky": ""}),
                            ("Treeheading.text", {"sticky": "we"}),
                        ],
                    },
                ),
            ],
        )
        style.configure(
            "Treeview.Heading",
            background=BG_CARD,
            foreground=TEXT_MUTED,
            borderwidth=0,
            lightcolor=BG_CARD,
            darkcolor=BG_CARD,
            bordercolor=BG_PANEL,
            relief="flat",
            padding=[8, 7],
            font=(FONT_FAMILY, 9, "bold"),
        )
        style.map(
            "Treeview.Heading",
            background=[("active", BG_ELEVATED)],
            foreground=[("active", TEXT_PRIMARY)],
        )
        try:
            style.layout(
                "Treeview.Item",
                [
                    (
                        "Treeitem.padding",
                        {
                            "sticky": "nswe",
                            "children": [
                                ("Treeitem.indicator", {"side": "left", "sticky": ""}),
                                ("Treeitem.image", {"side": "left", "sticky": ""}),
                                ("Treeitem.text", {"side": "left", "sticky": ""}),
                            ],
                        },
                    )
                ],
            )
        except Exception:
            pass

        # Scrollbars: flat arrowless dark pill bars (zero white disabled/classic blocks)
        style.layout(
            "Vertical.TScrollbar",
            [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": 1, "sticky": "nswe"})]})],
        )
        style.layout(
            "Horizontal.TScrollbar",
            [("Horizontal.Scrollbar.trough", {"sticky": "we", "children": [("Horizontal.Scrollbar.thumb", {"expand": 1, "sticky": "nswe"})]})],
        )
        for orient in ("Vertical.TScrollbar", "Horizontal.TScrollbar", "TScrollbar"):
            style.configure(
                orient,
                background=BG_ELEVATED,
                troughcolor=BG_PANEL,
                bordercolor=BG_PANEL,
                lightcolor=BG_ELEVATED,
                darkcolor=BG_ELEVATED,
                arrowcolor=BG_PANEL,
                gripcount=0,
                borderwidth=0,
                width=10,
            )
            style.map(
                orient,
                background=[
                    ("disabled", BG_PANEL),
                    ("pressed", BORDER_BRIGHT),
                    ("active", BG_ELEVATED_HOVER),
                    ("!disabled", BG_ELEVATED),
                ],
                lightcolor=[("disabled", BG_PANEL), ("!disabled", BG_ELEVATED)],
                darkcolor=[("disabled", BG_PANEL), ("!disabled", BG_ELEVATED)],
                troughcolor=[("disabled", BG_PANEL), ("!disabled", BG_INPUT)],
            )

        # Combobox
        style.configure(
            "TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_ELEVATED,
            foreground=TEXT_PRIMARY,
            arrowcolor=TEXT_MUTED,
            bordercolor=BORDER,
            lightcolor=BG_INPUT,
            darkcolor=BG_INPUT,
            focusfill=BG_INPUT,
            borderwidth=0,
            padding=[6, 4],
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", BG_INPUT)],
            foreground=[("readonly", TEXT_PRIMARY)],
            selectbackground=[("readonly", BG_INPUT)],
            selectforeground=[("readonly", TEXT_PRIMARY)],
        )

    def _make_btn(
        self,
        parent: tk.Widget,
        text: str,
        command: Any,
        bg: str = BG_ELEVATED,
        fg: str = TEXT_PRIMARY,
        bold: bool = False,
        padx: int = 10,
        pady: int = 5,
    ) -> tk.Button:
        hover_bg = BG_ELEVATED_HOVER if bg == BG_ELEVATED else BORDER_BRIGHT
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=hover_bg,
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightthickness=0,
            takefocus=0,
            padx=padx,
            pady=pady,
            cursor="hand2",
            font=(FONT_FAMILY, 9, "bold" if bold else "normal"),
        )
        if bg in (BG_ELEVATED, BG_CARD):
            btn.bind("<Enter>", lambda _e, b=btn, h=hover_bg: b.configure(bg=h))
            btn.bind("<Leave>", lambda _e, b=btn, orig=bg: b.configure(bg=orig))
        return btn

    # ------------------------------------------------------------------
    # Main Layout Construction
    # ------------------------------------------------------------------

    def _build_layout(self) -> None:
        self._build_header()
        self._build_statusbar()
        self._build_kpi_strip()
        self._build_drives_strip()
        self._build_notebook()

    def _build_header(self) -> None:
        hdr = tk.Frame(self.root, bg=BG_PANEL, highlightthickness=0, padx=14, pady=8)
        hdr.pack(fill="x", padx=12, pady=(8, 5))

        row1 = tk.Frame(hdr, bg=BG_PANEL)
        row1.pack(fill="x")

        left = tk.Frame(row1, bg=BG_PANEL)
        left.pack(side="left", fill="y")

        if self._icon_small is not None:
            tk.Label(left, image=self._icon_small, bg=BG_PANEL).pack(side="left", padx=(0, 8))

        tk.Label(
            left,
            text="Drive Sentinel",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_FAMILY, 13, "bold"),
        ).pack(side="left")
        tk.Label(
            left,
            text=f"v{__version__} · Native",
            bg=BADGE_INFO_BG,
            fg=ACCENT_CYAN,
            font=(FONT_MONO, 8, "bold"),
            padx=6,
            pady=1,
        ).pack(side="left", padx=(8, 0))

        # Row 1 Right: primary action buttons (always visible with plenty of horizontal margin)
        actions = tk.Frame(row1, bg=BG_PANEL)
        actions.pack(side="right", fill="y")

        self._sim_idle_btn = self._make_btn(
            actions,
            "Simulate Idle",
            self._on_toggle_simulate_idle,
            bg=BG_ELEVATED,
            fg=TEXT_PRIMARY,
            padx=9,
            pady=3,
        )
        self._sim_idle_btn.pack(side="left", padx=(0, 5))

        self._make_btn(
            actions,
            "Export JSON",
            lambda: self._on_export("json"),
            bg=BG_ELEVATED,
            fg=ACCENT_CYAN,
            padx=9,
            pady=3,
        ).pack(side="left", padx=(0, 5))

        self._make_btn(
            actions,
            "Export CSV",
            lambda: self._on_export("csv"),
            bg=BG_ELEVATED,
            fg=ACCENT_CYAN,
            padx=9,
            pady=3,
        ).pack(side="left", padx=(0, 6))

        self._make_btn(
            actions,
            "Quit",
            self._quit,
            bg=BADGE_DANGER_BG,
            fg=ACCENT_CORAL,
            bold=True,
            padx=10,
            pady=3,
        ).pack(side="left")

        # Row 2: Telemetry mode + Host summary on left, live status + sampling controls on right
        row2 = tk.Frame(hdr, bg=BG_PANEL)
        row2.pack(fill="x", pady=(6, 0))

        row2_left = tk.Frame(row2, bg=BG_PANEL)
        row2_left.pack(side="left")

        self._mode_badge = tk.Label(
            row2_left,
            text="Initializing telemetry...",
            bg=BADGE_WARN_BG,
            fg=ACCENT_AMBER,
            font=(FONT_FAMILY, 8, "bold"),
            padx=7,
            pady=1,
        )
        self._mode_badge.pack(side="left")

        self._elevate_btn = self._make_btn(
            row2_left,
            "Enable Kernel Mode (Admin)",
            self._on_elevate,
            bg=BADGE_WARN_BG,
            fg=ACCENT_AMBER,
            bold=True,
            padx=8,
            pady=1,
        )

        self._host_lbl = tk.Label(
            row2_left,
            text="Detecting OS & physical disks...",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=(FONT_FAMILY, 8),
        )
        self._host_lbl.pack(side="left", padx=(8, 0))

        controls = tk.Frame(row2, bg=BG_PANEL)
        controls.pack(side="right")

        self._live_lbl = tk.Label(
            controls,
            text="● LIVE · Self 0 B/s",
            bg=BG_CARD,
            fg=ACCENT_EMERALD,
            font=(FONT_MONO, 8, "bold"),
            padx=8,
            pady=2,
        )
        self._live_lbl.pack(side="left", padx=(0, 10))

        tk.Label(controls, text="Idle(s):", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 8)).pack(side="left")
        idle_entry = tk.Entry(
            controls,
            textvariable=self._idle_after_var,
            width=4,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightbackground=BORDER,
            highlightcolor=ACCENT_CYAN,
            highlightthickness=1,
            font=(FONT_MONO, 9),
            justify="center",
        )
        idle_entry.pack(side="left", padx=(4, 10))
        idle_entry.bind("<Return>", lambda _e: self._on_apply_idle_threshold())
        idle_entry.bind("<FocusOut>", lambda _e: self._on_apply_idle_threshold())

        tk.Label(controls, text="Poll:", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 8)).pack(side="left")
        interval_cb = ttk.Combobox(
            controls,
            textvariable=self._interval_var,
            values=("0.5s", "1s", "2s", "5s"),
            state="readonly",
            width=5,
            takefocus=0,
        )
        interval_cb.pack(side="left", padx=(4, 0))
        interval_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_interval_changed())

    def _build_kpi_strip(self) -> None:
        strip = tk.Frame(self.root, bg=BG_ROOT)
        strip.pack(fill="x", padx=12, pady=(0, 5))
        for col in range(4):
            strip.columnconfigure(col, weight=1, uniform="kpi")

        self._kpi_cards: dict[str, dict[str, tk.Label]] = {}
        specs = [
            ("write", "Physical SSD Write Rate", ACCENT_CORAL),
            ("read", "Physical SSD Read Rate", ACCENT_CYAN),
            ("idle", "Input / Idle State", ACCENT_EMERALD),
            ("eaters", "SSD Eaters & Bad Actors", ACCENT_AMBER),
        ]
        for idx, (key, title, accent) in enumerate(specs):
            card = tk.Frame(strip, bg=BG_PANEL, highlightthickness=0, padx=12, pady=6)
            pad_r = 6 if idx < 3 else 0
            card.grid(row=0, column=idx, sticky="nsew", padx=(0, pad_r))

            hdr_lbl = tk.Label(card, text=title, bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 9, "bold"), anchor="w")
            hdr_lbl.pack(fill="x")

            val_lbl = tk.Label(card, text="--", bg=BG_PANEL, fg=accent, font=(FONT_FAMILY, 16, "bold"), anchor="w")
            val_lbl.pack(fill="x", pady=(1, 1))

            sub_lbl = tk.Label(card, text="Waiting for samples...", bg=BG_PANEL, fg=TEXT_DIM, font=(FONT_FAMILY, 8), anchor="w")
            sub_lbl.pack(fill="x")

            self._kpi_cards[key] = {"title": hdr_lbl, "value": val_lbl, "sub": sub_lbl}

    def _build_drives_strip(self) -> None:
        self._drives_wrap = tk.Frame(self.root, bg=BG_ROOT)
        self._drives_wrap.pack(fill="x", padx=12, pady=(0, 6))

    def _build_notebook(self) -> None:
        self._nb = ttk.Notebook(self.root, style="Sentinel.TNotebook", takefocus=0)
        self._nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))

        self._tab_overview = tk.Frame(self._nb, bg=BG_ROOT)
        self._tab_processes = tk.Frame(self._nb, bg=BG_ROOT)
        self._tab_offenders = tk.Frame(self._nb, bg=BG_ROOT)

        self._nb.add(self._tab_overview, text="  Overview & SSD Wear Baseline  ")
        self._nb.add(self._tab_processes, text="  Live Processes (0)  ")
        self._nb.add(self._tab_offenders, text="  Offenders Ledger (0)  ")

        self._build_overview_tab()
        self._build_processes_tab()
        self._build_offenders_tab()

    def _build_overview_tab(self) -> None:
        # 1) Separate Sustained SSD Wear & Health Baseline card
        wear_card = tk.Frame(
            self._tab_overview,
            bg=BG_PANEL,
            highlightthickness=0,
            padx=12,
            pady=7,
        )
        wear_card.pack(fill="x", pady=(4, 5))

        wear_top = tk.Frame(wear_card, bg=BG_PANEL)
        wear_top.pack(fill="x")
        tk.Label(
            wear_top,
            text="Sustained SSD Wear & Health Baseline (Separate from Instantaneous Display)",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(side="left")

        self._wear_badge = tk.Label(
            wear_top,
            text="HEALTHY BASELINE (< 256 KB/s)",
            bg=BADGE_OK_BG,
            fg=ACCENT_EMERALD,
            font=(FONT_FAMILY, 8, "bold"),
            padx=8,
            pady=2,
        )
        self._wear_badge.pack(side="right")

        wear_grid = tk.Frame(wear_card, bg=BG_PANEL)
        wear_grid.pack(fill="x", pady=(6, 4))
        for col in range(4):
            wear_grid.columnconfigure(col, weight=1, uniform="wear")

        self._wear_fields: dict[str, tk.Label] = {}
        wear_specs = [
            ("sustained_write", "Sustained Write (5m avg)"),
            ("session_avg", "Session Avg & Total Written"),
            ("tbw_proj", "Projected TBW Consumption"),
            ("endurance", "Est. 600 TBW Lifespan"),
        ]
        for idx, (k, lbl_txt) in enumerate(wear_specs):
            box = tk.Frame(wear_grid, bg=BG_CARD, highlightthickness=0, padx=10, pady=5)
            box.grid(row=0, column=idx, sticky="nsew", padx=(0, 6 if idx < 3 else 0))
            tk.Label(box, text=lbl_txt, bg=BG_CARD, fg=TEXT_MUTED, font=(FONT_FAMILY, 8), anchor="w").pack(fill="x")
            val = tk.Label(box, text="--", bg=BG_CARD, fg=TEXT_PRIMARY, font=(FONT_FAMILY, 10, "bold"), anchor="w")
            val.pack(fill="x", pady=(1, 0))
            self._wear_fields[k] = val

        # Visual threshold bar (needle sits cleanly above track; labels sit cleanly below track)
        self._wear_meter = tk.Canvas(wear_card, height=32, bg=BG_PANEL, highlightthickness=0, takefocus=0)
        self._wear_meter.pack(fill="x", pady=(1, 2))
        self._wear_meter.bind("<Configure>", lambda _e: self._draw_wear_meter())

        self._wear_summary_lbl = tk.Label(
            wear_card,
            text="Sustained threshold baseline: < 256 KB/s healthy background, 256 KB/s - 1 MB/s watch, > 1 MB/s harmful sustained SSD wear.",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=(FONT_FAMILY, 8),
            anchor="w",
        )
        self._wear_summary_lbl.pack(fill="x")

        # 2) Custom Canvas Throughput Timeline
        tl_card = tk.Frame(
            self._tab_overview,
            bg=BG_PANEL,
            highlightthickness=0,
            padx=12,
            pady=7,
        )
        tl_card.pack(fill="x", pady=(0, 5))

        tl_hdr = tk.Frame(tl_card, bg=BG_PANEL)
        tl_hdr.pack(fill="x", pady=(0, 4))
        tk.Label(
            tl_hdr,
            text="Disk Throughput Timeline",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(side="left")

        self._btn_tl_live = self._make_btn(
            tl_hdr,
            "5m Live (1s)",
            lambda: self._set_timeline_mode("live"),
            bg=ACCENT_CYAN_DARK,
            fg=ACCENT_CYAN,
            bold=True,
            padx=8,
            pady=2,
        )
        self._btn_tl_live.pack(side="left", padx=(12, 4))
        self._btn_tl_hist = self._make_btn(
            tl_hdr,
            "6h History (30s avg)",
            lambda: self._set_timeline_mode("history"),
            bg=BG_ELEVATED,
            fg=TEXT_MUTED,
            padx=8,
            pady=2,
        )
        self._btn_tl_hist.pack(side="left")

        legend = tk.Frame(tl_hdr, bg=BG_PANEL)
        legend.pack(side="right")
        for color, lbl in (
            (ACCENT_CORAL_LINE, "■ Write"),
            (ACCENT_CYAN, "■ Read"),
            (ACCENT_AMBER, "■ User Idle"),
            (ACCENT_PURPLE, "● Flagged"),
        ):
            tk.Label(legend, text=lbl, bg=BG_PANEL, fg=color, font=(FONT_FAMILY, 8, "bold")).pack(side="left", padx=(8, 0))

        self._tl_hover_lbl = tk.Label(
            legend,
            text="",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_MONO, 8),
        )
        self._tl_hover_lbl.pack(side="left", padx=(14, 0))

        self._tl_canvas = tk.Canvas(tl_card, height=80, bg=BG_INPUT, highlightthickness=0, takefocus=0)
        self._tl_canvas.pack(fill="x", expand=False)
        self._tl_canvas.bind("<Configure>", lambda _e: self._draw_timeline())
        self._tl_canvas.bind("<Motion>", self._on_timeline_hover)
        self._tl_canvas.bind("<Leave>", self._on_timeline_leave)

        # 3) Bottom Split: Active SSD Eaters + Incident Log & Allowlist
        split = tk.Frame(self._tab_overview, bg=BG_ROOT)
        split.pack(fill="both", expand=True)
        split.columnconfigure(0, weight=1, uniform="ov_split")
        split.columnconfigure(1, weight=1, uniform="ov_split")
        split.rowconfigure(0, weight=1)

        # Left: Active SSD Eaters
        eaters_card = tk.Frame(split, bg=BG_PANEL, highlightthickness=0, padx=10, pady=8)
        eaters_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        eh = tk.Frame(eaters_card, bg=BG_PANEL)
        eh.pack(fill="x", pady=(0, 4))
        tk.Label(eh, text="Active SSD Eaters & Bad Actors", bg=BG_PANEL, fg=TEXT_PRIMARY, font=(FONT_FAMILY, 10, "bold")).pack(side="left")
        self._eaters_action_row = tk.Frame(eh, bg=BG_PANEL)
        self._eaters_action_row.pack(side="right")
        self._make_btn(
            self._eaters_action_row,
            "Inspect",
            self._inspect_selected_active_eater,
            bg=BG_ELEVATED,
            fg=ACCENT_CYAN,
            padx=8,
            pady=2,
        ).pack(side="left", padx=(0, 4))
        self._make_btn(
            self._eaters_action_row,
            "Allowlist",
            self._allowlist_selected_active_eater,
            bg=BG_ELEVATED,
            fg=TEXT_MUTED,
            padx=8,
            pady=2,
        ).pack(side="left")

        e_cols = ("proc", "rate", "high_t", "share", "reason")
        self._eaters_tree = ttk.Treeview(eaters_card, columns=e_cols, show="headings", height=3, selectmode="browse")
        self._eaters_tree.heading("proc", text="Process (PID)")
        self._eaters_tree.heading("rate", text="Write / Idle")
        self._eaters_tree.heading("high_t", text="High Time")
        self._eaters_tree.heading("share", text="SSD %")
        self._eaters_tree.heading("reason", text="Why Flagged")
        self._eaters_tree.column("proc", width=142, stretch=False)
        self._eaters_tree.column("rate", width=114, stretch=False)
        self._eaters_tree.column("high_t", width=106, stretch=False, anchor="e")
        self._eaters_tree.column("share", width=72, stretch=False, anchor="e")
        self._eaters_tree.column("reason", width=180, stretch=True)
        e_sb = ttk.Scrollbar(eaters_card, orient="vertical", command=self._eaters_tree.yview)
        self._eaters_tree.configure(yscrollcommand=e_sb.set)
        self._eaters_tree.pack(side="left", fill="both", expand=True)
        e_sb.pack(side="right", fill="y")
        self._eaters_tree.bind("<Double-1>", lambda _e: self._inspect_selected_active_eater())

        # Right: Incident Log & Allowlist
        inc_card = tk.Frame(split, bg=BG_PANEL, highlightthickness=0, padx=10, pady=8)
        inc_card.grid(row=0, column=1, sticky="nsew")

        ih = tk.Frame(inc_card, bg=BG_PANEL)
        ih.pack(fill="x", pady=(0, 4))
        tk.Label(ih, text="Incident Log & Allowlist", bg=BG_PANEL, fg=TEXT_PRIMARY, font=(FONT_FAMILY, 10, "bold")).pack(side="left")
        self._allowlist_bar = tk.Frame(ih, bg=BG_PANEL)
        self._allowlist_bar.pack(side="right")

        ev_cols = ("time", "proc", "sev", "rate", "dur", "detail")
        self._events_tree = ttk.Treeview(inc_card, columns=ev_cols, show="headings", height=3, selectmode="browse")
        self._events_tree.heading("time", text="Time")
        self._events_tree.heading("proc", text="Process")
        self._events_tree.heading("sev", text="Severity")
        self._events_tree.heading("rate", text="Write/s")
        self._events_tree.heading("dur", text="High Time")
        self._events_tree.heading("detail", text="Detection Reason")
        self._events_tree.column("time", width=74, stretch=False)
        self._events_tree.column("proc", width=120, stretch=False)
        self._events_tree.column("sev", width=86, stretch=False, anchor="center")
        self._events_tree.column("rate", width=84, stretch=False, anchor="e")
        self._events_tree.column("dur", width=106, stretch=False, anchor="e")
        self._events_tree.column("detail", width=150, stretch=True)
        ev_sb = ttk.Scrollbar(inc_card, orient="vertical", command=self._events_tree.yview)
        self._events_tree.configure(yscrollcommand=ev_sb.set)
        self._events_tree.pack(side="left", fill="both", expand=True)
        ev_sb.pack(side="right", fill="y")

    def _build_processes_tab(self) -> None:
        bar = tk.Frame(self._tab_processes, bg=BG_PANEL, highlightthickness=0, padx=10, pady=8)
        bar.pack(fill="x", pady=(6, 6))

        tk.Label(bar, text="Filter:", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 9)).pack(side="left")
        search_entry = tk.Entry(
            bar,
            textvariable=self._search_var,
            width=28,
            bg=BG_INPUT,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            highlightbackground=BORDER,
            highlightcolor=ACCENT_CYAN,
            highlightthickness=1,
            font=(FONT_FAMILY, 9),
        )
        search_entry.pack(side="left", padx=(6, 12))

        for var, txt in (
            (self._eaters_only_var, "SSD Eaters only"),
            (self._flagged_only_var, "Active / Flagged only"),
            (self._hide_kernel_var, "Hide Kernel"),
        ):
            cb = tk.Checkbutton(
                bar,
                text=txt,
                variable=var,
                command=self._refresh_process_tree,
                bg=BG_PANEL,
                fg=TEXT_PRIMARY,
                selectcolor=BG_INPUT,
                activebackground=BG_PANEL,
                activeforeground=TEXT_PRIMARY,
                highlightthickness=0,
                bd=0,
                takefocus=0,
                font=(FONT_FAMILY, 9),
            )
            cb.pack(side="left", padx=(0, 10))

        self._proc_count_lbl = tk.Label(bar, text="0 processes", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 9))
        self._proc_count_lbl.pack(side="left", padx=(6, 0))

        self._make_btn(
            bar,
            "Toggle Allowlist",
            self._allowlist_selected_process,
            bg=BG_ELEVATED,
            fg=TEXT_MUTED,
        ).pack(side="right", padx=(6, 0))
        self._make_btn(
            bar,
            "Inspect Files",
            self._inspect_selected_process,
            bg=ACCENT_CYAN_DARK,
            fg=ACCENT_CYAN,
            bold=True,
        ).pack(side="right")

        wrap = tk.Frame(self._tab_processes, bg=BG_PANEL, highlightthickness=0, padx=6, pady=6)
        wrap.pack(fill="both", expand=True)

        cols = (
            "pid",
            "name",
            "write_bps",
            "avg_write_bps_1m",
            "read_bps",
            "write_ops_sec",
            "session_write_bytes",
            "idle_write_bytes",
            "high_write_seconds",
            "ssd_share_pct",
            "score",
            "severity",
            "target",
        )
        headings = {
            "pid": ("PID", 66, "e"),
            "name": ("Process", 175, "w"),
            "write_bps": ("Write/s", 92, "e"),
            "avg_write_bps_1m": ("1m Avg", 88, "e"),
            "read_bps": ("Read/s", 88, "e"),
            "write_ops_sec": ("Wr IOPS", 96, "e"),
            "session_write_bytes": ("Session Wr", 114, "e"),
            "idle_write_bytes": ("Idle Wr", 90, "e"),
            "high_write_seconds": ("High Time", 106, "e"),
            "ssd_share_pct": ("SSD %", 74, "e"),
            "score": ("Score", 70, "e"),
            "severity": ("State", 82, "center"),
            "target": ("Target / Active Files", 180, "w"),
        }

        self._proc_tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        for col, (title, width, anchor) in headings.items():
            self._proc_tree.heading(col, text=title, command=lambda c=col: self._on_sort_column(c))
            self._proc_tree.column(col, width=width, stretch=(col == "target"), anchor=anchor)

        self._proc_tree.tag_configure("eater", foreground=ACCENT_CORAL)
        self._proc_tree.tag_configure("high", foreground=ACCENT_CORAL)
        self._proc_tree.tag_configure("medium", foreground=ACCENT_AMBER)
        self._proc_tree.tag_configure("watch", foreground=ACCENT_AMBER)
        self._proc_tree.tag_configure("muted", foreground=TEXT_DIM)

        ysb = ttk.Scrollbar(wrap, orient="vertical", command=self._proc_tree.yview)
        xsb = ttk.Scrollbar(wrap, orient="horizontal", command=self._proc_tree.xview)
        self._proc_tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self._proc_tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)

        self._proc_tree.bind("<Double-1>", lambda _e: self._inspect_selected_process())
        self._proc_tree.bind("<Return>", lambda _e: self._inspect_selected_process())

    def _build_offenders_tab(self) -> None:
        hdr = tk.Frame(self._tab_offenders, bg=BG_PANEL, highlightthickness=0, padx=12, pady=8)
        hdr.pack(fill="x", pady=(6, 6))

        info = tk.Frame(hdr, bg=BG_PANEL)
        info.pack(side="left", fill="x", expand=True)
        tk.Label(
            info,
            text="Session Offenders & Heavy Writers Ledger",
            bg=BG_PANEL,
            fg=TEXT_PRIMARY,
            font=(FONT_FAMILY, 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            info,
            text="Keeps a sticky record of processes that wrote heavily (> 50 MB or >= 256 KB/s sustained) including exact High-Write duration — even after exit.",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=(FONT_FAMILY, 8),
            anchor="w",
        ).pack(fill="x")

        self._make_btn(
            hdr,
            "Clear Ledger",
            self._on_clear_offenders,
            bg=BADGE_DANGER_BG,
            fg=ACCENT_CORAL,
            bold=True,
        ).pack(side="right")

        wrap = tk.Frame(self._tab_offenders, bg=BG_ROOT)
        wrap.pack(fill="both", expand=True)

        self._offenders_canvas = tk.Canvas(wrap, bg=BG_ROOT, highlightthickness=0)
        ysb = ttk.Scrollbar(wrap, orient="vertical", command=self._offenders_canvas.yview)
        self._offenders_canvas.configure(yscrollcommand=ysb.set)
        self._offenders_canvas.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")

        self._offenders_inner = tk.Frame(self._offenders_canvas, bg=BG_ROOT)
        self._offenders_win_id = self._offenders_canvas.create_window((0, 0), window=self._offenders_inner, anchor="nw")
        self._offenders_inner.bind(
            "<Configure>",
            lambda _e: self._offenders_canvas.configure(scrollregion=self._offenders_canvas.bbox("all")),
        )
        self._offenders_canvas.bind(
            "<Configure>",
            lambda e: self._offenders_canvas.itemconfigure(self._offenders_win_id, width=e.width),
        )
        self._offenders_canvas.bind(
            "<MouseWheel>",
            lambda e: self._offenders_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"),
        )

    def _build_statusbar(self) -> None:
        bar = tk.Frame(self.root, bg=BG_PANEL, highlightthickness=0, padx=12, pady=4)
        bar.pack(side="bottom", fill="x", padx=12, pady=(0, 7))
        self._status_lbl = tk.Label(
            bar,
            text="Ready — RAM-only monitoring active (0 disk writes by Drive Sentinel).",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=(FONT_FAMILY, 8),
            anchor="w",
        )
        self._status_lbl.pack(side="left", fill="x", expand=True)
        self._tick_lbl = tk.Label(bar, text="Ticks: 0", bg=BG_PANEL, fg=TEXT_DIM, font=(FONT_MONO, 8))
        self._tick_lbl.pack(side="right")

    def _set_status(self, message: str, color: str = TEXT_MUTED, duration_ms: int = 6000) -> None:
        self._status_lbl.configure(text=message, fg=color)
        if self._status_clear_after_id:
            try:
                self.root.after_cancel(self._status_clear_after_id)
            except Exception:
                pass
        if duration_ms > 0:
            self._status_clear_after_id = self.root.after(
                duration_ms,
                lambda: self._status_lbl.configure(
                    text="RAM-only monitoring active (0 telemetry files written).",
                    fg=TEXT_MUTED,
                ),
            )

    # ------------------------------------------------------------------
    # Background Snapshot Pump
    # ------------------------------------------------------------------

    def _snapshot_pump_worker(self) -> None:
        last_seen_tick = -1
        while self._running:
            self._wake_event.wait(timeout=0.5)
            self._wake_event.clear()
            if not self._running:
                break
            try:
                snap = self.monitor.get_snapshot(limit=500)
                tick = int(snap.get("meta", {}).get("tick_count") or 0)
                if tick != last_seen_tick:
                    last_seen_tick = tick
                    self._snapshot_queue.put(snap)
            except Exception:
                pass

    def _drain_snapshots(self) -> None:
        if not self._running:
            return
        latest: dict[str, Any] | None = None
        while True:
            try:
                latest = self._snapshot_queue.get_nowait()
            except queue.Empty:
                break
        if latest is not None:
            self._apply_snapshot(latest)
        self.root.after(120, self._drain_snapshots)

    # ------------------------------------------------------------------
    # UI Refresh & Rendering
    # ------------------------------------------------------------------

    def _apply_snapshot(self, snap: dict[str, Any]) -> None:
        self._snapshot = snap
        meta = snap.get("meta") or {}
        settings = snap.get("settings") or {}
        summary = snap.get("summary") or {}
        baseline = snap.get("baseline") or {}
        drives = snap.get("drives") or []

        self._last_tick = int(meta.get("tick_count") or 0)
        self._tick_lbl.configure(text=f"Ticks: {self._last_tick} | Uptime: {fmt_duration(meta.get('uptime_s'))}")

        # Header meta
        elevated = bool(meta.get("elevated"))
        mode_lbl = str(meta.get("telemetry_label") or meta.get("telemetry_mode") or "Standard")
        self._mode_badge.configure(
            text=mode_lbl,
            bg=BADGE_OK_BG if elevated else BADGE_WARN_BG,
            fg=ACCENT_EMERALD if elevated else ACCENT_AMBER,
        )
        can_elevate = sys.platform == "win32" and not elevated
        if can_elevate:
            if not self._elevate_btn.winfo_ismapped():
                self._elevate_btn.pack(before=self._host_lbl, side="left", padx=(8, 0))
        else:
            if self._elevate_btn.winfo_ismapped():
                self._elevate_btn.pack_forget()

        os_str = f"{meta.get('os', '')} {meta.get('release', '')}".strip()
        host = meta.get("hostname") or ""
        unreadable = int(meta.get("unreadable_processes") or 0)
        unread_note = f"  ·  {unreadable} restricted PIDs" if unreadable > 0 else ""
        self._host_lbl.configure(text=f"{os_str} · {host}{unread_note}")

        self_rate = fmt_rate(meta.get("self_write_bps") or 0.0)
        self_tot = fmt_bytes(meta.get("self_session_write_bytes") or 0)
        self._live_lbl.configure(text=f"● LIVE · Self {self_rate} ({self_tot})")

        # Simulate Idle button visual state
        forced = bool(settings.get("force_idle_mode"))
        if forced:
            self._sim_idle_btn.configure(text="Idle Simulated (ON)", bg=BADGE_WARN_BG, fg=ACCENT_AMBER)
        else:
            self._sim_idle_btn.configure(text="Simulate Idle", bg=BG_ELEVATED, fg=TEXT_PRIMARY)

        # KPI Cards (Instantaneous Real-Time Rates — unchanged behavior)
        phys_w = summary.get("physical_write_bps")
        proc_w = float(summary.get("total_write_bps") or 0.0)
        main_w = phys_w if phys_w is not None else proc_w
        w_iops = summary.get("physical_write_ops_sec")
        active_pct = summary.get("physical_active_percent")
        w_parts = [f"Logical sum: {fmt_rate(proc_w)}"]
        if w_iops is not None:
            w_parts.append(f"{w_iops:.0f} IOPS")
        if active_pct is not None:
            w_parts.append(f"{active_pct:.0f}% busy")
        self._kpi_cards["write"]["value"].configure(
            text=fmt_rate(main_w),
            fg=ACCENT_CORAL if main_w >= 256 * 1024 else TEXT_PRIMARY,
        )
        self._kpi_cards["write"]["sub"].configure(text=" · ".join(w_parts) + f" · Session {fmt_bytes(summary.get('session_write_bytes'))}")

        phys_r = summary.get("physical_read_bps")
        proc_r = float(summary.get("total_read_bps") or 0.0)
        main_r = phys_r if phys_r is not None else proc_r
        self._kpi_cards["read"]["value"].configure(text=fmt_rate(main_r), fg=ACCENT_CYAN if main_r > 1024 else TEXT_PRIMARY)
        self._kpi_cards["read"]["sub"].configure(
            text=f"Logical read: {fmt_rate(proc_r)} · {int(summary.get('process_count') or 0)} active processes"
        )

        is_idle = bool(summary.get("is_idle"))
        idle_s = float(summary.get("user_idle_seconds") or 0.0)
        thresh_s = float(settings.get("idle_threshold_s") or 60.0)
        if forced:
            idle_label = "SIMULATED IDLE"
            idle_fg = ACCENT_AMBER
        elif is_idle:
            idle_label = "USER IDLE"
            idle_fg = ACCENT_AMBER
        else:
            idle_label = "USER ACTIVE"
            idle_fg = ACCENT_EMERALD
        self._kpi_cards["idle"]["value"].configure(text=idle_label, fg=idle_fg)
        self._kpi_cards["idle"]["sub"].configure(text=f"No input for {fmt_duration(idle_s)} (trigger >= {int(thresh_s)}s)")

        eaters_cnt = int(summary.get("ssd_eater_count") or 0)
        flagged_cnt = int(summary.get("flagged_count") or 0)
        watch_cnt = int(summary.get("watch_count") or 0)
        off_cnt = int(summary.get("offender_count") or 0)
        eater_fg = ACCENT_CORAL if eaters_cnt > 0 or flagged_cnt > 0 else (ACCENT_AMBER if watch_cnt > 0 else ACCENT_EMERALD)
        self._kpi_cards["eaters"]["value"].configure(text=f"{eaters_cnt} SSD Eaters", fg=eater_fg)
        self._kpi_cards["eaters"]["sub"].configure(text=f"{flagged_cnt} high · {watch_cnt} watch · {off_cnt} session offenders")

        # Drives Cards
        self._update_drives(drives)

        # Baseline Panel
        b_fmt = format_baseline_metrics(baseline)
        self._wear_badge.configure(text=b_fmt["badge_text"], bg=b_fmt["badge_bg"], fg=b_fmt["badge_fg"])
        self._wear_fields["sustained_write"].configure(
            text=f"{b_fmt['sustained_write']}  ({b_fmt['window_label']})",
            fg=b_fmt["badge_fg"],
        )
        self._wear_fields["session_avg"].configure(
            text=f"{b_fmt['session_avg_write']} avg  ({b_fmt['session_total_write']})",
        )
        self._wear_fields["tbw_proj"].configure(text=b_fmt["tbw_projection"], fg=b_fmt["badge_fg"])
        self._wear_fields["endurance"].configure(text=b_fmt["endurance"])
        self._wear_summary_lbl.configure(text=b_fmt["summary"])
        self._draw_wear_meter(b_fmt["ratio"], b_fmt["badge_fg"])

        # Timeline
        self._draw_timeline()

        # Notebook badge counts
        proc_total = len(snap.get("processes") or [])
        self._nb.tab(self._tab_processes, text=f"  Live Processes ({proc_total})  ")
        self._nb.tab(self._tab_offenders, text=f"  Offenders Ledger ({off_cnt})  ")

        # Active Eaters, Events, Allowlist, Processes, Offenders
        self._update_active_eaters(snap.get("processes") or [])
        self._update_events_and_allowlist(snap.get("events") or [], settings.get("allowlist") or [])
        self._refresh_process_tree()
        self._update_offenders_ledger(snap.get("session_offenders") or [])

    # ------------------------------------------------------------------
    # Drive Cards
    # ------------------------------------------------------------------

    def _update_drives(self, drives: list[dict[str, Any]]) -> None:
        key_list = [f"{d.get('mount', '')}:{d.get('disk_number', '')}" for d in drives]
        existing_keys = list(self._drive_card_widgets.keys())
        if key_list != existing_keys:
            for child in self._drives_wrap.winfo_children():
                child.destroy()
            self._drive_card_widgets.clear()
            if not drives:
                return
            for col in range(len(drives)):
                self._drives_wrap.columnconfigure(col, weight=1, uniform="drv")
            for idx, drv in enumerate(drives):
                dk = key_list[idx]
                card = tk.Frame(
                    self._drives_wrap,
                    bg=BG_PANEL,
                    highlightthickness=0,
                    padx=12,
                    pady=6,
                )
                card.grid(row=0, column=idx, sticky="nsew", padx=(0, 6 if idx < len(drives) - 1 else 0))

                top = tk.Frame(card, bg=BG_PANEL)
                top.pack(fill="x")
                title = tk.Label(top, text="", bg=BG_PANEL, fg=TEXT_PRIMARY, font=(FONT_FAMILY, 9, "bold"), anchor="w")
                title.pack(side="left")
                media = tk.Label(top, text="", bg=BADGE_INFO_BG, fg=ACCENT_CYAN, font=(FONT_FAMILY, 7, "bold"), padx=6, pady=1)
                media.pack(side="right")

                rates = tk.Label(card, text="", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_MONO, 8), anchor="w")
                rates.pack(fill="x", pady=(3, 3))

                bar = tk.Canvas(card, height=6, bg=BG_INPUT, highlightthickness=0)
                bar.pack(fill="x")

                cap = tk.Label(card, text="", bg=BG_PANEL, fg=TEXT_DIM, font=(FONT_FAMILY, 8), anchor="w")
                cap.pack(fill="x", pady=(2, 0))

                self._drive_card_widgets[dk] = {
                    "title": title,
                    "media": media,
                    "rates": rates,
                    "bar": bar,
                    "cap": cap,
                }

        for idx, drv in enumerate(drives):
            dk = key_list[idx]
            w = self._drive_card_widgets.get(dk)
            if not w:
                continue
            mount = drv.get("mount") or "?"
            label = drv.get("label") or ""
            model = drv.get("model") or ""
            model_short = (model[:26] + "...") if len(model) > 29 else model
            title_txt = f"{mount} {label}".strip()
            if model_short:
                title_txt += f" · {model_short}"
            w["title"].configure(text=title_txt)

            media_t = str(drv.get("media_type") or "Drive")
            w["media"].configure(text=media_t)

            wr = fmt_rate(drv.get("write_bps"))
            rd = fmt_rate(drv.get("read_bps"))
            w_iops = drv.get("write_ops_sec")
            act = drv.get("active_percent")
            extra = []
            if w_iops is not None:
                extra.append(f"{w_iops:.0f} wIOPS")
            if act is not None:
                extra.append(f"{act:.0f}% act")
            extra_str = (" · " + " · ".join(extra)) if extra else ""
            w["rates"].configure(text=f"Wr {wr}   Rd {rd}{extra_str}")

            used_pct = float(drv.get("used_percent") or 0.0)
            w["cap"].configure(
                text=f"{fmt_bytes(drv.get('used_bytes'))} used / {fmt_bytes(drv.get('total_bytes'))} ({used_pct:.1f}%) · {fmt_bytes(drv.get('free_bytes'))} free"
            )
            bar: tk.Canvas = w["bar"]
            bw = max(80, bar.winfo_width())
            bar.delete("all")
            fill_w = max(2, int(bw * min(1.0, max(0.0, used_pct / 100.0))))
            bar_color = ACCENT_CORAL if used_pct >= 90 else (ACCENT_AMBER if used_pct >= 75 else ACCENT_CYAN)
            bar.create_rectangle(0, 0, fill_w, 6, fill=bar_color, outline="")

    # ------------------------------------------------------------------
    # Sustained Wear Meter Canvas
    # ------------------------------------------------------------------

    def _draw_wear_meter(self, ratio: float | None = None, indicator_color: str | None = None) -> None:
        if ratio is None:
            baseline = self._snapshot.get("baseline") or {}
            b_fmt = format_baseline_metrics(baseline)
            ratio = b_fmt["ratio"]
            indicator_color = b_fmt["badge_fg"]

        c = self._wear_meter
        w = max(220, c.winfo_width())
        c.delete("all")

        # Track occupies y=9..17 so needle sits cleanly above (y=0..8) and labels below (y=24)
        x_watch = int(w * 0.125)
        x_harm = int(w * 0.50)

        c.create_rectangle(0, 9, x_watch, 17, fill="#0f3d33", outline="")
        c.create_rectangle(x_watch, 9, x_harm, 17, fill="#473212", outline="")
        c.create_rectangle(x_harm, 9, w, 17, fill="#4a1924", outline="")

        c.create_line(x_watch, 7, x_watch, 19, fill=ACCENT_EMERALD)
        c.create_line(x_harm, 7, x_harm, 19, fill=ACCENT_CORAL)

        c.create_text(2, 25, text="OK <256 KB/s", fill=ACCENT_EMERALD, anchor="w", font=(FONT_FAMILY, 7, "bold"))
        c.create_text(x_watch + 6, 25, text="Watch 256 KB/s - 1 MB/s", fill=ACCENT_AMBER, anchor="w", font=(FONT_FAMILY, 7, "bold"))
        c.create_text(x_harm + 6, 25, text="Harmful Wear > 1 MB/s sustained", fill=ACCENT_CORAL, anchor="w", font=(FONT_FAMILY, 7, "bold"))

        pos_x = max(5, min(w - 5, int(w * ratio)))
        col = indicator_color or ACCENT_EMERALD
        c.create_polygon(pos_x - 5, 1, pos_x + 5, 1, pos_x, 8, fill=col, outline="")
        c.create_line(pos_x, 8, pos_x, 19, fill=col, width=2)

    # ------------------------------------------------------------------
    # Custom Throughput Timeline Canvas
    # ------------------------------------------------------------------

    def _set_timeline_mode(self, mode: str) -> None:
        self._timeline_mode = mode
        self._timeline_hover_idx = None
        self._tl_hover_lbl.configure(text="")
        if mode == "live":
            self._btn_tl_live.configure(bg=ACCENT_CYAN_DARK, fg=ACCENT_CYAN)
            self._btn_tl_hist.configure(bg=BG_ELEVATED, fg=TEXT_MUTED)
        else:
            self._btn_tl_hist.configure(bg=ACCENT_CYAN_DARK, fg=ACCENT_CYAN)
            self._btn_tl_live.configure(bg=BG_ELEVATED, fg=TEXT_MUTED)
        self._draw_timeline()

    def _get_active_timeline_points(self) -> list[dict[str, Any]]:
        if self._timeline_mode == "history":
            return list(self._snapshot.get("history_timeline") or [])
        return list(self._snapshot.get("timeline") or [])

    def _draw_timeline(self) -> None:
        c = self._tl_canvas
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 40 or h < 40:
            return
        c.delete("all")

        pts = self._get_active_timeline_points()
        self._timeline_points_cache = pts
        pad_l, pad_r, pad_t, pad_b = 88, 14, 12, 22
        plot_w = max(20, w - pad_l - pad_r)
        plot_h = max(20, h - pad_t - pad_b)

        if len(pts) < 2:
            c.create_text(
                w // 2,
                h // 2,
                text="Collecting throughput timeline samples...",
                fill=TEXT_DIM,
                font=(FONT_FAMILY, 9),
            )
            return

        max_val = 64 * 1024.0
        for p in pts:
            max_val = max(max_val, float(p.get("write_bps") or 0.0), float(p.get("read_bps") or 0.0))
        max_val *= 1.15

        # Gridlines
        for step in range(5):
            frac = step / 4.0
            y = pad_t + int(plot_h * (1.0 - frac))
            c.create_line(pad_l, y, w - pad_r, y, fill="#161f2e")
            lbl = fmt_rate(max_val * frac)
            c.create_text(pad_l - 6, y, text=lbl, fill=TEXT_DIM, anchor="e", font=(FONT_MONO, 8))

        n = len(pts)
        xs = [pad_l + (i / (n - 1)) * plot_w for i in range(n)]

        # Idle background bands
        band_start: float | None = None
        for i, p in enumerate(pts):
            if p.get("idle"):
                if band_start is None:
                    band_start = xs[i]
            elif band_start is not None:
                c.create_rectangle(band_start, pad_t, xs[i], pad_t + plot_h, fill="#241c12", outline="")
                band_start = None
        if band_start is not None:
            c.create_rectangle(band_start, pad_t, xs[-1], pad_t + plot_h, fill="#241c12", outline="")

        def y_for(val: float) -> float:
            ratio = max(0.0, min(1.0, val / max_val))
            return pad_t + plot_h * (1.0 - ratio)

        # Write fill polygon (subtle shaded dark coral)
        fill_coords: list[float] = [xs[0], pad_t + plot_h]
        write_coords: list[float] = []
        read_coords: list[float] = []
        for i, p in enumerate(pts):
            wy = y_for(float(p.get("write_bps") or 0.0))
            ry = y_for(float(p.get("read_bps") or 0.0))
            fill_coords.extend([xs[i], wy])
            write_coords.extend([xs[i], wy])
            read_coords.extend([xs[i], ry])
        fill_coords.extend([xs[-1], pad_t + plot_h])
        c.create_polygon(*fill_coords, fill="#3b1620", outline="")

        # Lines
        c.create_line(*read_coords, fill=ACCENT_CYAN, width=1.6, smooth=False)
        c.create_line(*write_coords, fill=ACCENT_CORAL_LINE, width=2.0, smooth=False)

        # Flagged spike markers
        for i, p in enumerate(pts):
            if p.get("flagged"):
                wy = write_coords[i * 2 + 1]
                c.create_oval(xs[i] - 3, wy - 3, xs[i] + 3, wy + 3, fill=ACCENT_PURPLE, outline="")

        # X-axis timestamps (start, mid, end)
        for idx, anchor in ((0, "w"), (n // 2, "center"), (n - 1, "e")):
            c.create_text(
                xs[idx],
                h - 8,
                text=fmt_clock(pts[idx].get("t")),
                fill=TEXT_DIM,
                anchor=anchor,
                font=(FONT_MONO, 8),
            )

        # Hover crosshair
        if self._timeline_hover_idx is not None and 0 <= self._timeline_hover_idx < n:
            hi = self._timeline_hover_idx
            hx = xs[hi]
            c.create_line(hx, pad_t, hx, pad_t + plot_h, fill=TEXT_MUTED, dash=(2, 2))
            wy = write_coords[hi * 2 + 1]
            ry = read_coords[hi * 2 + 1]
            c.create_oval(hx - 4, wy - 4, hx + 4, wy + 4, fill=ACCENT_CORAL_LINE, outline=BG_INPUT)
            c.create_oval(hx - 4, ry - 4, hx + 4, ry + 4, fill=ACCENT_CYAN, outline=BG_INPUT)

    def _on_timeline_hover(self, event: tk.Event) -> None:
        pts = self._timeline_points_cache
        w = self._tl_canvas.winfo_width()
        pad_l, pad_r = 88, 14
        plot_w = max(20, w - pad_l - pad_r)
        if len(pts) < 2:
            return
        rel = max(0.0, min(1.0, (event.x - pad_l) / plot_w))
        idx = int(round(rel * (len(pts) - 1)))
        self._timeline_hover_idx = idx
        pt = pts[idx]
        t_str = fmt_clock(pt.get("t"))
        wr = fmt_rate(pt.get("write_bps"))
        rd = fmt_rate(pt.get("read_bps"))
        idle_tag = " [IDLE]" if pt.get("idle") else ""
        self._tl_hover_lbl.configure(text=f"{t_str} | Wr {wr} | Rd {rd}{idle_tag}")
        self._draw_timeline()

    def _on_timeline_leave(self, _event: tk.Event) -> None:
        self._timeline_hover_idx = None
        self._tl_hover_lbl.configure(text="")
        self._draw_timeline()

    # ------------------------------------------------------------------
    # Overview Lists & Allowlist
    # ------------------------------------------------------------------

    def _update_active_eaters(self, processes: list[dict[str, Any]]) -> None:
        eaters = [
            p
            for p in processes
            if p.get("is_ssd_eater") or p.get("severity") in ("high", "medium")
        ]
        eaters.sort(key=lambda p: float(p.get("write_bps") or 0.0), reverse=True)
        sig = tuple(
            (
                p.get("key"),
                int(p.get("write_bps") or 0),
                int(p.get("idle_write_bytes") or 0),
                int(p.get("high_write_seconds") or 0),
            )
            for p in eaters[:30]
        )
        if sig == self._active_eaters_sig:
            return
        self._active_eaters_sig = sig

        sel = self._eaters_tree.selection()
        sel_iid = sel[0] if sel else None
        for iid in self._eaters_tree.get_children():
            self._eaters_tree.delete(iid)

        if not eaters:
            self._eaters_tree.insert("", "end", iid="__none__", values=("No active SSD eaters", "-", "-", "-", "System background writes look clean."))
            return

        for p in eaters[:30]:
            iid = str(p.get("key") or p.get("pid"))
            share = float(p.get("ssd_share_pct") or 0.0)
            reasons = "; ".join(p.get("reasons") or []) or (", ".join(p.get("tags") or []))
            self._eaters_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    f"{p.get('name')} ({p.get('pid')})",
                    f"{fmt_rate(p.get('write_bps'))} / {fmt_bytes(p.get('idle_write_bytes'))}",
                    fmt_duration(p.get("high_write_seconds")),
                    f"{share:.0f}%" if share > 0 else "-",
                    reasons or "High sustained SSD write",
                ),
            )
        if sel_iid and self._eaters_tree.exists(sel_iid):
            self._eaters_tree.selection_set(sel_iid)

    def _update_events_and_allowlist(self, events: list[dict[str, Any]], allowlist: list[str]) -> None:
        allow_sig = tuple(sorted(str(a) for a in allowlist))
        if allow_sig != self._allowlist_sig:
            self._allowlist_sig = allow_sig
            for w in self._allowlist_bar.winfo_children():
                w.destroy()
            if allow_sig:
                tk.Label(self._allowlist_bar, text="Allowlisted:", bg=BG_PANEL, fg=TEXT_MUTED, font=(FONT_FAMILY, 8)).pack(side="left")
                for name in allow_sig[:8]:
                    self._make_btn(
                        self._allowlist_bar,
                        f"{name} ×",
                        lambda n=name: self._toggle_allowlist_name(n, allow=False),
                        bg=BG_CARD,
                        fg=ACCENT_CYAN,
                        padx=6,
                        pady=1,
                    ).pack(side="left", padx=(4, 0))
            else:
                tk.Label(
                    self._allowlist_bar,
                    text="Allowlist: 0",
                    bg=BG_PANEL,
                    fg=TEXT_DIM,
                    font=(FONT_FAMILY, 8),
                ).pack(side="right")

        ev_sig = tuple((ev.get("timestamp"), ev.get("pid"), ev.get("severity"), int(ev.get("high_write_seconds") or 0)) for ev in events[:50])
        if ev_sig == self._events_sig:
            return
        self._events_sig = ev_sig

        for iid in self._events_tree.get_children():
            self._events_tree.delete(iid)
        if not events:
            self._events_tree.insert("", "end", values=("--:--:--", "No incidents yet", "OK", "-", "-", "Monitoring idle & active spikes."))
            return
        for ev in events[:50]:
            self._events_tree.insert(
                "",
                "end",
                values=(
                    fmt_clock(ev.get("timestamp")),
                    f"{ev.get('name')} ({ev.get('pid')})",
                    str(ev.get("severity") or "info").upper(),
                    fmt_rate(ev.get("write_bps")),
                    fmt_duration(ev.get("high_write_seconds")),
                    "; ".join(ev.get("reasons") or []),
                ),
            )

    # ------------------------------------------------------------------
    # Processes Tab
    # ------------------------------------------------------------------

    def _on_sort_column(self, col: str) -> None:
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col not in ("name", "target", "pid")
        self._refresh_process_tree()

    def _refresh_process_tree(self) -> None:
        processes = self._snapshot.get("processes") or []
        filtered = filter_and_sort_processes(
            processes,
            search=self._search_var.get(),
            eaters_only=self._eaters_only_var.get(),
            flagged_only=self._flagged_only_var.get(),
            hide_kernel=self._hide_kernel_var.get(),
            sort_col=self._sort_col,
            sort_desc=self._sort_desc,
        )
        self._proc_count_lbl.configure(text=f"Showing {len(filtered)} of {len(processes)} processes")

        sel = self._proc_tree.selection()
        sel_iid = sel[0] if sel else None
        y_top = self._proc_tree.yview()[0]

        for iid in self._proc_tree.get_children():
            self._proc_tree.delete(iid)

        for p in filtered:
            pid = int(p.get("pid") or 0)
            key = str(p.get("key") or pid)
            iid = f"{pid}:{key}"
            files = p.get("active_files") or p.get("target_drives") or []
            target_str = ", ".join(str(x) for x in files[:2]) if files else (p.get("exe_path") or "")
            if len(target_str) > 64:
                target_str = "..." + target_str[-61:]

            sev = str(p.get("severity") or "normal")
            if p.get("allowlisted"):
                tag = "muted"
                sev_lbl = "MUTED"
            elif p.get("is_ssd_eater"):
                tag = "eater"
                sev_lbl = "EATER"
            else:
                tag = sev
                sev_lbl = sev.upper()

            share = float(p.get("ssd_share_pct") or 0.0)
            self._proc_tree.insert(
                "",
                "end",
                iid=iid,
                tags=(tag,),
                values=(
                    pid,
                    str(p.get("name") or ""),
                    fmt_rate(p.get("write_bps")),
                    fmt_rate(p.get("avg_write_bps_1m")),
                    fmt_rate(p.get("read_bps")),
                    f"{float(p.get('write_ops_sec') or 0.0):.1f}",
                    fmt_bytes(p.get("session_write_bytes")),
                    fmt_bytes(p.get("idle_write_bytes")),
                    fmt_duration(p.get("high_write_seconds")),
                    f"{share:.0f}%" if share > 0 else "-",
                    int(p.get("score") or 0),
                    sev_lbl,
                    target_str,
                ),
            )

        if sel_iid and self._proc_tree.exists(sel_iid):
            self._proc_tree.selection_set(sel_iid)
        try:
            self._proc_tree.yview_moveto(y_top)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Offenders Ledger Cards
    # ------------------------------------------------------------------

    def _update_offenders_ledger(self, offenders: list[dict[str, Any]]) -> None:
        sig = tuple(
            (
                o.get("key"),
                o.get("status"),
                int(o.get("total_write_bytes") or 0),
                int(o.get("high_write_seconds") or 0),
                len(o.get("written_files") or []),
            )
            for o in offenders[:40]
        )
        if sig == self._offender_sig:
            return
        self._offender_sig = sig

        for child in self._offenders_inner.winfo_children():
            child.destroy()

        if not offenders:
            empty = tk.Frame(self._offenders_inner, bg=BG_PANEL, highlightthickness=0, padx=20, pady=28)
            empty.pack(fill="x", padx=4, pady=8)
            tk.Label(
                empty,
                text="No persistent heavy-write offenders recorded in this session yet.",
                bg=BG_PANEL,
                fg=TEXT_MUTED,
                font=(FONT_FAMILY, 10, "bold"),
            ).pack()
            tk.Label(
                empty,
                text="Leave Drive Sentinel running while away — any app writing > 50 MB or >= 256 KB/s sustained stays logged here even after closing.",
                bg=BG_PANEL,
                fg=TEXT_DIM,
                font=(FONT_FAMILY, 9),
            ).pack(pady=(4, 0))
            return

        for off in offenders[:40]:
            is_running = str(off.get("status") or "").lower() == "running"
            is_active_eater = bool(off.get("is_ssd_eater") and is_running)
            card = tk.Frame(
                self._offenders_inner,
                bg=BG_PANEL,
                highlightbackground=ACCENT_CORAL if is_active_eater else BG_PANEL,
                highlightcolor=ACCENT_CORAL if is_active_eater else BG_PANEL,
                highlightthickness=1 if is_active_eater else 0,
                padx=12,
                pady=10,
            )
            card.pack(fill="x", padx=4, pady=(0, 8))

            top = tk.Frame(card, bg=BG_PANEL)
            top.pack(fill="x")

            st_text = "RUNNING" if is_running else f"EXITED @ {fmt_clock(off.get('exited_ts') or off.get('last_seen_ts'))}"
            st_bg = BADGE_DANGER_BG if is_running else BADGE_NEUTRAL_BG
            st_fg = ACCENT_CORAL if is_running else TEXT_MUTED
            tk.Label(top, text=st_text, bg=st_bg, fg=st_fg, font=(FONT_MONO, 8, "bold"), padx=7, pady=2).pack(side="left")

            name = str(off.get("name") or "Unknown")
            pid = int(off.get("pid") or 0)
            tk.Label(top, text=f"  {name}  (PID {pid})", bg=BG_PANEL, fg=TEXT_PRIMARY, font=(FONT_FAMILY, 10, "bold")).pack(side="left")

            if off.get("is_ssd_eater"):
                tk.Label(top, text="SSD EATER", bg=BADGE_DANGER_BG, fg=ACCENT_CORAL, font=(FONT_FAMILY, 7, "bold"), padx=6, pady=1).pack(side="left", padx=(8, 0))

            btns = tk.Frame(top, bg=BG_PANEL)
            btns.pack(side="right")
            if is_running:
                self._make_btn(
                    btns,
                    "Inspect",
                    lambda p=pid, n=name: self._open_inspector(p, n),
                    bg=ACCENT_CYAN_DARK,
                    fg=ACCENT_CYAN,
                    padx=8,
                    pady=2,
                ).pack(side="left", padx=(0, 4))
            self._make_btn(
                btns,
                "Allowlist",
                lambda n=name: self._toggle_allowlist_name(n, allow=True),
                bg=BG_ELEVATED,
                fg=TEXT_MUTED,
                padx=8,
                pady=2,
            ).pack(side="left")

            metrics = (
                f"Total Written: {fmt_bytes(off.get('total_write_bytes'))}   |   "
                f"Idle Written: {fmt_bytes(off.get('idle_write_bytes'))}   |   "
                f"High-Write Duration: {fmt_duration(off.get('high_write_seconds'))}   |   "
                f"Peak: {fmt_rate(off.get('peak_write_bps'))}   |   "
                f"Window: {fmt_clock(off.get('first_seen_ts'))} -> {fmt_clock(off.get('last_seen_ts'))}"
            )
            tk.Label(card, text=metrics, bg=BG_PANEL, fg=TEXT_PRIMARY, font=(FONT_MONO, 8), anchor="w").pack(fill="x", pady=(6, 2))

            exe = off.get("exe_path") or ""
            drives = ", ".join(off.get("target_drives") or []) or "Unknown"
            reasons = "; ".join(off.get("reasons") or [])
            files = ", ".join((off.get("written_files") or [])[:3])
            sub_parts = [f"Drives: {drives}"]
            if exe:
                sub_parts.append(f"Exe: {exe}")
            if reasons:
                sub_parts.append(f"Why: {reasons}")
            if files:
                sub_parts.append(f"Files: {files}")
            tk.Label(
                card,
                text="   ·   ".join(sub_parts),
                bg=BG_PANEL,
                fg=TEXT_MUTED,
                font=(FONT_FAMILY, 8),
                anchor="w",
                wraplength=1180,
                justify="left",
            ).pack(fill="x")

    # ------------------------------------------------------------------
    # Actions & Event Handlers
    # ------------------------------------------------------------------

    def _on_apply_idle_threshold(self) -> None:
        raw = self._idle_after_var.get().strip()
        try:
            val = max(5.0, float(raw))
        except ValueError:
            self._set_status("Idle threshold must be a number in seconds (>= 5).", ACCENT_CORAL)
            return
        self.monitor.update_settings(idle_threshold_s=val)
        self._set_status(f"Idle threshold updated to {int(round(val))}s.", ACCENT_CYAN)

    def _on_interval_changed(self) -> None:
        raw = self._interval_var.get().rstrip("s").strip()
        try:
            val = float(raw)
        except ValueError:
            return
        self.monitor.update_settings(sample_interval_s=val)
        self._set_status(f"Sampling interval updated to {val:g}s.", ACCENT_CYAN)

    def _on_toggle_simulate_idle(self) -> None:
        forced = bool((self._snapshot.get("settings") or {}).get("force_idle_mode"))
        updated = self.monitor.update_settings(force_idle_mode=not forced)
        state_txt = "enabled" if updated.get("force_idle_mode") else "disabled"
        self._set_status(f"Simulated Idle {state_txt}.", ACCENT_AMBER if updated.get("force_idle_mode") else ACCENT_EMERALD)
        # Immediate UI feedback on next tick
        self._wake_event.set()

    def _on_export(self, fmt: str) -> None:
        body, _ctype, default_name = self.monitor.export_report(fmt=fmt)
        ext = ".csv" if fmt.lower() == "csv" else ".json"
        ftypes = [("CSV Files", "*.csv")] if fmt.lower() == "csv" else [("JSON Files", "*.json")]
        save_path = filedialog.asksaveasfilename(
            parent=self.root,
            title=f"Export Drive Sentinel {fmt.upper()} Report",
            initialfile=default_name,
            defaultextension=ext,
            filetypes=ftypes + [("All Files", "*.*")],
        )
        if not save_path:
            return
        try:
            with open(save_path, "w", encoding="utf-8", newline="") as fh:
                fh.write(body)
            self._set_status(f"Exported report to {save_path}", ACCENT_EMERALD)
        except OSError as exc:
            messagebox.showerror("Export Failed", f"Could not write report:\n{exc}", parent=self.root)

    def _on_clear_offenders(self) -> None:
        self.monitor.clear_offenders()
        self._offender_sig = ()
        self._set_status("Session offenders ledger cleared.", ACCENT_CYAN)
        self._wake_event.set()

    def _on_elevate(self) -> None:
        ok, msg = self.monitor.collector.try_elevate(0, "")
        self._set_status(msg, ACCENT_EMERALD if ok else ACCENT_AMBER, duration_ms=10000)
        if ok:
            self.root.after(1100, self._quit)
        elif "cancelled" in msg.lower():
            messagebox.showinfo("Kernel Mode Elevation", msg, parent=self.root)

    def _selected_process_pid_and_name(self, tree: ttk.Treeview) -> tuple[int, str] | None:
        sel = tree.selection()
        if not sel or sel[0] == "__none__":
            return None
        iid = sel[0]
        if ":" in iid:
            pid_str = iid.split(":", 1)[0]
            try:
                pid = int(pid_str)
            except ValueError:
                return None
            vals = tree.item(iid, "values")
            name = str(vals[1]) if vals and len(vals) > 1 else ""
            return pid, name
        # Active eaters tree ("name (pid)")
        vals = tree.item(iid, "values")
        if vals:
            txt = str(vals[0])
            if "(" in txt and txt.endswith(")"):
                base, pid_part = txt.rsplit("(", 1)
                try:
                    return int(pid_part[:-1]), base.strip()
                except ValueError:
                    pass
        return None

    def _inspect_selected_process(self) -> None:
        info = self._selected_process_pid_and_name(self._proc_tree)
        if not info:
            self._set_status("Select a process row first to inspect its written files.", ACCENT_AMBER)
            return
        self._open_inspector(info[0], info[1])

    def _inspect_selected_active_eater(self) -> None:
        info = self._selected_process_pid_and_name(self._eaters_tree)
        if not info:
            self._set_status("Select an active SSD eater first.", ACCENT_AMBER)
            return
        self._open_inspector(info[0], info[1])

    def _allowlist_selected_process(self) -> None:
        info = self._selected_process_pid_and_name(self._proc_tree)
        if not info:
            self._set_status("Select a process row first to toggle allowlist.", ACCENT_AMBER)
            return
        self._toggle_allowlist_name(info[1], allow=None)

    def _allowlist_selected_active_eater(self) -> None:
        info = self._selected_process_pid_and_name(self._eaters_tree)
        if not info:
            self._set_status("Select an active SSD eater first.", ACCENT_AMBER)
            return
        self._toggle_allowlist_name(info[1], allow=True)

    def _toggle_allowlist_name(self, name: str, allow: bool | None) -> None:
        if not name:
            return
        updated = self.monitor.toggle_allowlist(name, allow=allow)
        is_now = name.lower() in {a.lower() for a in updated}
        self._set_status(f"Allowlist {'added' if is_now else 'removed'}: {name}", ACCENT_CYAN)
        self._wake_event.set()

    def _open_inspector(self, pid: int, name_hint: str) -> None:
        ProcessInspectorDialog(self.root, self, pid, name_hint=name_hint, icon_photo=self._icon_photo)

    def _quit(self) -> None:
        self._running = False
        try:
            self.monitor.unsubscribe(self._wake_event)
        except Exception:
            pass
        try:
            self.root.quit()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self) -> None:
        """Enter the Tk event loop until the user closes the window."""
        self.root.mainloop()


def run_native_gui(monitor: DriveMonitor) -> None:
    """Launch the standalone native desktop window for Drive Sentinel."""
    app = DriveSentinelGUI(monitor)
    app.run()
