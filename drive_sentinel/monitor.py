"""Background monitoring loop, in-memory state store, sustained TBW baseline, and report exporter."""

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

HEALTHY_SUSTAINED_WRITE_BPS = 256 * 1024   # <= 256 KB/s (~22.1 GB/day) healthy background level
HARMFUL_SUSTAINED_WRITE_BPS = 1024 * 1024  # >= 1 MB/s (~86.4 GB/day / 31.5 TB/yr) harmful sustained wear
TYPICAL_SSD_TBW_RATING = 600.0             # Reference endurance rating (typical 1TB consumer NVMe)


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
        self._timeline: deque[dict[str, Any]] = deque(maxlen=300)          # ~5 min live 1s chart
        self._history_timeline: deque[dict[str, Any]] = deque(maxlen=720)  # 6h @ 30s buckets
        self._bucket_acc: dict[str, Any] | None = None
        self._sustained_samples: deque[tuple[float, float, float, float]] = deque(maxlen=900)
        self._events: deque[BadActorEvent] = deque(maxlen=250)

        self._tick_count = 0
        self._started_at = time.time()
        self._last_sample_time = 0.0
        self._last_mono_sample: float | None = None
        self._session_sys_read_bytes = 0.0
        self._session_sys_write_bytes = 0.0
        self._session_sys_dt = 0.0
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

    def _record_history_bucket(self, now: float, read_bps: float, write_bps: float, idle: bool) -> None:
        bucket_id = int(now // 30)
        acc = self._bucket_acc
        if acc is None or acc["id"] != bucket_id:
            if acc is not None and acc["n"] > 0:
                self._history_timeline.append(
                    {
                        "t": acc["t"],
                        "read_bps": round(acc["r_sum"] / acc["n"], 1),
                        "write_bps": round(acc["w_sum"] / acc["n"], 1),
                        "idle": acc["idle_n"] >= (acc["n"] / 2.0),
                    }
                )
            self._bucket_acc = {
                "id": bucket_id,
                "t": round(bucket_id * 30.0, 1),
                "r_sum": read_bps,
                "w_sum": write_bps,
                "n": 1,
                "idle_n": 1 if idle else 0,
            }
        else:
            acc["r_sum"] += read_bps
            acc["w_sum"] += write_bps
            acc["n"] += 1
            if idle:
                acc["idle_n"] += 1

    def sample_once(self) -> None:
        now = time.time()
        mono_now = time.monotonic()
        dt = self.sample_interval_s if self._last_mono_sample is None else max(0.1, mono_now - self._last_mono_sample)
        self._last_mono_sample = mono_now

        drives = self.collector.sample_drives()
        phys_summary = self.collector.get_physical_disk_summary()
        phys_write_bps = phys_summary.get("write_bps")

        raw_procs, unreadable = self.collector.sample_processes()
        idle_s = self.collector.get_user_idle_seconds()
        is_idle = self.force_idle_mode or (idle_s is not None and idle_s >= self.idle_threshold_s)

        with self._lock:
            allowlist = set(self._allowlist)

        views, new_events = self.detector.ingest(
            raw_procs, mono_now, is_idle, allowlist, physical_write_bps=phys_write_bps, wall_now=now
        )

        user_read_bps = sum(v.read_bps for v in views if not v.is_system_kernel)
        user_write_bps = sum(v.write_bps for v in views if not v.is_system_kernel)
        kernel_write_bps = sum(v.write_bps for v in views if v.is_system_kernel)
        flagged_count = sum(1 for v in views if v.severity in ("warning", "critical"))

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
            self._record_history_bucket(now, chart_read, chart_write, is_idle)

            if self._tick_count > 1:
                self._session_sys_dt += dt
                self._session_sys_read_bytes += chart_read * dt
                self._session_sys_write_bytes += chart_write * dt
                self._sustained_samples.append((mono_now, dt, chart_read, chart_write))
                cutoff = mono_now - 300.0
                while self._sustained_samples and self._sustained_samples[0][0] < cutoff:
                    self._sustained_samples.popleft()

            for ev in new_events:
                self._events.appendleft(ev)
            subs = list(self._subscribers)

        for ev in subs:
            ev.set()

    def _compute_baseline(self) -> dict[str, Any]:
        tot_dt = sum(s[1] for s in self._sustained_samples)
        if tot_dt > 0:
            sust_r = sum(s[2] * s[1] for s in self._sustained_samples) / tot_dt
            sust_w = sum(s[3] * s[1] for s in self._sustained_samples) / tot_dt
        else:
            sust_r = 0.0
            sust_w = 0.0

        if self._session_sys_dt > 0:
            sess_avg_r = self._session_sys_read_bytes / self._session_sys_dt
            sess_avg_w = self._session_sys_write_bytes / self._session_sys_dt
        else:
            sess_avg_r = 0.0
            sess_avg_w = 0.0

        pace_w = sust_w if tot_dt >= 15.0 else sess_avg_w
        tbw_gb_day = (pace_w * 86400.0) / 1_000_000_000.0
        tbw_tb_month = (pace_w * 86400.0 * 30.0) / 1_000_000_000_000.0
        tbw_tb_year = (pace_w * 86400.0 * 365.0) / 1_000_000_000_000.0
        years_per_600_tbw = round(TYPICAL_SSD_TBW_RATING / tbw_tb_year, 1) if tbw_tb_year >= 0.05 else None

        if pace_w >= HARMFUL_SUSTAINED_WRITE_BPS:
            status = "harmful"
            summary = (
                f"Sustained writes exceed the 1 MB/s background threshold (~{tbw_gb_day:.0f} GB/day). "
                "If you aren't actively transferring or downloading files, a background process is wearing your SSD."
            )
        elif pace_w >= HEALTHY_SUSTAINED_WRITE_BPS:
            status = "elevated"
            summary = (
                f"Sustained writes sit in the watch zone (256 KB/s – 1 MB/s, ~{tbw_gb_day:.1f} GB/day). "
                "Normal during active browsing/apps; worth inspecting if persistent while idle."
            )
        else:
            status = "healthy"
            summary = (
                f"Sustained writes are within healthy background baseline (< 256 KB/s, ~{tbw_gb_day:.1f} GB/day). "
                "Minimal SSD endurance impact."
            )

        return {
            "window_seconds": round(tot_dt, 1),
            "sustained_read_bps": round(sust_r, 1),
            "sustained_write_bps": round(sust_w, 1),
            "session_avg_read_bps": round(sess_avg_r, 1),
            "session_avg_write_bps": round(sess_avg_w, 1),
            "session_total_read_bytes": int(self._session_sys_read_bytes),
            "session_total_write_bytes": int(self._session_sys_write_bytes),
            "healthy_max_bps": HEALTHY_SUSTAINED_WRITE_BPS,
            "harmful_min_bps": HARMFUL_SUSTAINED_WRITE_BPS,
            "tbw_gb_day": round(tbw_gb_day, 2),
            "tbw_tb_month": round(tbw_tb_month, 3),
            "tbw_tb_year": round(tbw_tb_year, 2),
            "ssd_tbw_ref": TYPICAL_SSD_TBW_RATING,
            "years_per_600_tbw": years_per_600_tbw,
            "health_status": status,
            "health_summary": summary,
        }

    def clear_offenders(self) -> None:
        with self._lock:
            self.detector.clear_offenders()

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
            offenders = self.detector.get_offenders()
            baseline = self._compute_baseline()

            history = list(self._history_timeline)
            if self._bucket_acc and self._bucket_acc["n"] > 0:
                acc = self._bucket_acc
                history.append(
                    {
                        "t": acc["t"],
                        "read_bps": round(acc["r_sum"] / acc["n"], 1),
                        "write_bps": round(acc["w_sum"] / acc["n"], 1),
                        "idle": acc["idle_n"] >= (acc["n"] / 2.0),
                    }
                )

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
                    "offender_count": len(offenders),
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
                "baseline": baseline,
                "drives": [
                    {**asdict(d), "used_percent": d.used_percent}
                    for d in self._latest_drives
                ],
                "timeline": list(self._timeline),
                "history_timeline": history,
                "events": [asdict(ev) for ev in list(self._events)[:60]],
                "session_offenders": [asdict(o) for o in offenders],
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
                    "High_Write_Seconds",
                    "Peak_Write_Bps",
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
                        p["high_write_seconds"],
                        p["peak_write_bps"],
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
            "baseline": snap["baseline"],
            "drives": snap["drives"],
            "session_offenders": snap["session_offenders"],
            "events": snap["events"],
            "processes": snap["processes"],
        }
        return (
            json.dumps(payload, indent=2),
            "application/json; charset=utf-8",
            f"drive-sentinel-report-{stamp}.json",
        )
