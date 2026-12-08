"""Background monitoring loop, in-memory state store, and report exporter."""

from __future__ import annotations

from collections import deque
import csv
from dataclasses import asdict
import io
import json
import os
import platform
import threading
import time
from typing import Any

from .collectors import create_collector
from .collectors.base import BaseCollector
from .detector import BadActorDetector
from .models import BadActorEvent, DriveInfo, ProcessInspection, ProcessView


class DriveMonitor:
    """Orchestrates periodic OS sampling and stores all telemetry strictly in RAM."""

    def __init__(
        self,
        collector: BaseCollector | None = None,
        sample_interval_s: float = 1.0,
        idle_threshold_s: float = 60.0,
    ) -> None:
        self.collector = collector or create_collector()
        self.detector = BadActorDetector(self_pids=self.collector.get_self_pids())
        self.sample_interval_s = max(0.5, min(10.0, sample_interval_s))
        self.idle_threshold_s = max(5.0, idle_threshold_s)
        self.force_idle_mode = False

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._allowlist: set[str] = set()
        self._latest_processes: list[ProcessView] = []
        self._latest_drives: list[DriveInfo] = []
        self._latest_phys_summary: dict[str, float] = {}
        self._timeline: deque[dict[str, Any]] = deque(maxlen=300)
        self._events: deque[BadActorEvent] = deque(maxlen=250)

        self._tick_count = 0
        self._started_at = time.time()
        self._last_sample_time = 0.0
        self._user_idle_seconds: float | None = 0.0
        self._is_idle_now = False
        self._unreadable_count = 0
        self._subscribers: list[threading.Event] = []

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.sample_once()
        self._thread = threading.Thread(target=self._run_loop, name="DriveSentinelSampler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        try:
            self.collector.close()
        except Exception:
            pass

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            t0 = time.monotonic()
            try:
                self.sample_once()
            except Exception:
                pass
            elapsed = time.monotonic() - t0
            wait_s = max(0.1, self.sample_interval_s - elapsed)
            self._stop_event.wait(wait_s)

    def sample_once(self) -> None:
        now = time.time()
        mono_now = time.monotonic()

        # Sample drives first so PDH physical disk totals align with this tick
        drives = self.collector.sample_drives()
        phys_summary = self.collector.get_physical_disk_summary()
        phys_write_bps = phys_summary.get("write_bps")

        raw_procs, unreadable = self.collector.sample_processes()
        idle_s = self.collector.get_user_idle_seconds()
        is_idle = self.force_idle_mode or (idle_s is not None and idle_s >= self.idle_threshold_s)

        with self._lock:
            allowlist = set(self._allowlist)

        views, new_events = self.detector.ingest(
            raw_procs, mono_now, is_idle, allowlist, physical_write_bps=phys_write_bps
        )

        user_read_bps = sum(v.read_bps for v in views if not v.is_system_kernel)
        user_write_bps = sum(v.write_bps for v in views if not v.is_system_kernel)
        kernel_write_bps = sum(v.write_bps for v in views if v.is_system_kernel)
        flagged_count = sum(1 for v in views if v.severity in ("warning", "critical"))

        # Sort SSD eaters & bad actors first, then active write rate, then session writes
        views.sort(
            key=lambda v: (
                -int(v.is_ssd_eater),
                -v.score,
                -v.write_bps,
                -v.avg_write_bps_1m,
                -v.session_write_bytes,
            )
        )

        chart_write = phys_write_bps if phys_write_bps is not None else user_write_bps
        chart_read = phys_summary.get("read_bps", user_read_bps)

        point = {
            "t": round(now, 2),
            "read_bps": round(chart_read, 1),
            "write_bps": round(chart_write, 1),
            "proc_write_bps": round(user_write_bps, 1),
            "kernel_write_bps": round(kernel_write_bps, 1),
            "idle": is_idle,
            "flagged": flagged_count,
        }

        with self._lock:
            self._tick_count += 1
            self._last_sample_time = now
            self._user_idle_seconds = idle_s
            self._is_idle_now = is_idle
            self._unreadable_count = unreadable
            self._latest_processes = views
            self._latest_drives = drives
            self._latest_phys_summary = phys_summary
            self._timeline.append(point)
            for ev in new_events:
                self._events.appendleft(ev)
            subs = list(self._subscribers)

        for ev in subs:
            ev.set()

    def subscribe(self) -> threading.Event:
        ev = threading.Event()
        with self._lock:
            self._subscribers.append(ev)
        return ev

    def unsubscribe(self, ev: threading.Event) -> None:
        with self._lock:
            if ev in self._subscribers:
                self._subscribers.remove(ev)

    def toggle_allowlist(self, name: str, allow: bool | None = None) -> list[str]:
        clean = name.strip()
        if not clean:
            return self.get_allowlist()
        with self._lock:
            existing = next((a for a in self._allowlist if a.lower() == clean.lower()), None)
            if allow is True:
                if not existing:
                    self._allowlist.add(clean)
            elif allow is False:
                if existing:
                    self._allowlist.remove(existing)
            else:
                if existing:
                    self._allowlist.remove(existing)
                else:
                    self._allowlist.add(clean)
            return sorted(self._allowlist, key=str.lower)

    def get_allowlist(self) -> list[str]:
        with self._lock:
            return sorted(self._allowlist, key=str.lower)

    def update_settings(
        self,
        sample_interval_s: float | None = None,
        idle_threshold_s: float | None = None,
        force_idle_mode: bool | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if sample_interval_s is not None:
                self.sample_interval_s = max(0.5, min(10.0, float(sample_interval_s)))
            if idle_threshold_s is not None:
                self.idle_threshold_s = max(5.0, min(3600.0, float(idle_threshold_s)))
            if force_idle_mode is not None:
                self.force_idle_mode = bool(force_idle_mode)
            return {
                "sample_interval_s": self.sample_interval_s,
                "idle_threshold_s": self.idle_threshold_s,
                "force_idle_mode": self.force_idle_mode,
            }

    def get_snapshot(self, limit: int = 500) -> dict[str, Any]:
        with self._lock:
            procs = self._latest_processes[:limit]
            self_proc = next((v for v in self._latest_processes if v.is_self), None)
            total_read = sum(v.read_bps for v in self._latest_processes if not v.is_system_kernel)
            total_write = sum(v.write_bps for v in self._latest_processes if not v.is_system_kernel)
            session_written = sum(
                v.session_write_bytes for v in self._latest_processes if not v.is_system_kernel
            )
            flagged = [v for v in self._latest_processes if v.severity in ("watch", "warning", "critical")]
            ssd_eaters = sum(1 for v in self._latest_processes if v.is_ssd_eater)
            mode_id, mode_label = self.collector.get_telemetry_mode()
            phys = dict(self._latest_phys_summary)

            return {
                "meta": {
                    "os": self.collector.platform_name,
                    "release": platform.release(),
                    "hostname": platform.node(),
                    "elevated": self.collector.is_elevated(),
                    "telemetry_mode": mode_id,
                    "telemetry_label": mode_label,
                    "unreadable_processes": self._unreadable_count,
                    "tick_count": self._tick_count,
                    "uptime_s": round(time.time() - self._started_at, 1),
                    "last_sample_ts": self._last_sample_time,
                    "self_pid": os.getpid(),
                    "self_write_bps": self_proc.write_bps if self_proc else 0.0,
                    "self_session_write_bytes": self_proc.session_write_bytes if self_proc else 0,
                },
                "settings": {
                    "sample_interval_s": self.sample_interval_s,
                    "idle_threshold_s": self.idle_threshold_s,
                    "force_idle_mode": self.force_idle_mode,
                    "allowlist": sorted(self._allowlist, key=str.lower),
                },
                "summary": {
                    "process_count": len(self._latest_processes),
                    "flagged_count": sum(1 for v in flagged if v.severity in ("warning", "critical")),
                    "watch_count": sum(1 for v in flagged if v.severity == "watch"),
                    "ssd_eater_count": ssd_eaters,
                    "total_read_bps": round(total_read, 1),
                    "total_write_bps": round(total_write, 1),
                    "physical_read_bps": phys.get("read_bps"),
                    "physical_write_bps": phys.get("write_bps"),
                    "physical_write_ops_sec": phys.get("write_ops_sec"),
                    "physical_active_percent": phys.get("active_percent"),
                    "session_write_bytes": session_written,
                    "user_idle_seconds": self._user_idle_seconds,
                    "is_idle": self._is_idle_now,
                },
                "drives": [
                    {**asdict(d), "used_percent": d.used_percent}
                    for d in self._latest_drives
                ],
                "timeline": list(self._timeline),
                "events": [asdict(ev) for ev in list(self._events)[:60]],
                "processes": [asdict(v) for v in procs],
            }

    def inspect_process(self, pid: int) -> dict[str, Any]:
        with self._lock:
            match = next((v for v in self._latest_processes if v.pid == pid), None)
            hint = match.name if match else ""
        res: ProcessInspection = self.collector.inspect_process(pid, name_hint=hint)
        return asdict(res)

    def export_report(self, fmt: str = "json") -> tuple[str, str, str]:
        """Generate an in-memory JSON or CSV forensic report. Returns (body, content_type, filename)."""
        snap = self.get_snapshot(limit=500)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        if fmt.lower() == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "PID",
                    "Name",
                    "Severity",
                    "Score",
                    "SSD_Eater",
                    "SSD_Share_Pct",
                    "IO_Source",
                    "Tags",
                    "Write_Bps",
                    "Avg_1m_Write_Bps",
                    "Projected_GB_Day",
                    "Write_Ops_Sec",
                    "Avg_Op_Bytes",
                    "Session_Write_Bytes",
                    "Idle_Write_Bytes",
                    "Duty_Cycle",
                    "Write_Read_Ratio",
                    "Target_Drives",
                    "Active_Files",
                    "Reasons",
                    "Exe_Path",
                ]
            )
            for p in snap["processes"]:
                writer.writerow(
                    [
                        p["pid"],
                        p["name"],
                        p["severity"],
                        p["score"],
                        p["is_ssd_eater"],
                        p["ssd_share_pct"],
                        p["io_source"],
                        "|".join(p["tags"]),
                        p["write_bps"],
                        p["avg_write_bps_1m"],
                        p["projected_gb_day"],
                        p["write_ops_sec"],
                        p["avg_write_op_bytes"],
                        p["session_write_bytes"],
                        p["idle_write_bytes"],
                        p["write_duty_cycle"],
                        p["write_read_ratio"],
                        "|".join(p["target_drives"]),
                        "|".join(p["active_files"]),
                        "; ".join(p["reasons"]),
                        p["exe_path"],
                    ]
                )
            return buf.getvalue(), "text/csv; charset=utf-8", f"drive-sentinel-report-{stamp}.csv"

        payload = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "meta": snap["meta"],
            "summary": snap["summary"],
            "drives": snap["drives"],
            "events": snap["events"],
            "processes": snap["processes"],
        }
        return (
            json.dumps(payload, indent=2),
            "application/json; charset=utf-8",
            f"drive-sentinel-report-{stamp}.json",
        )
