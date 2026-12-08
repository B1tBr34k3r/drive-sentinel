"""Unit tests for BadActorDetector and DriveMonitor reporting."""

from __future__ import annotations

import csv
import io
import json
import os
import unittest

from drive_sentinel.collectors.base import BaseCollector
from drive_sentinel.detector import BadActorDetector
from drive_sentinel.models import DriveInfo, ProcessInspection, RawProcessIO
from drive_sentinel.monitor import DriveMonitor


def _proc(
    pid: int,
    name: str,
    r: int,
    w: int,
    ro: int = 0,
    wo: int = 0,
    create_time: int = 100,
    is_kernel: bool = False,
) -> RawProcessIO:
    return RawProcessIO(
        pid=pid,
        ppid=1,
        name=name,
        create_time=create_time,
        read_bytes=r,
        write_bytes=w,
        read_ops=ro,
        write_ops=wo,
        threads=4,
        memory_bytes=50_000_000,
        exe_path=f"/opt/{name}",
        is_system_kernel=is_kernel,
    )


class DetectorTests(unittest.TestCase):
    def test_catches_idle_hammer_and_tiny_op_log_loop(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 1000.0
        r_b, w_b, wo = 1000, 100_000, 10

        # Baseline tick
        det.ingest([_proc(42, "rogue_logger.exe", r_b, w_b, 1, wo)], t, False, set())

        # 20 idle ticks writing 80 KB/s in tiny 4 KB ops with zero reads
        views = []
        events = []
        for i in range(1, 21):
            w_b += 80 * 1024
            wo += 20
            views, evs = det.ingest([_proc(42, "rogue_logger.exe", r_b, w_b, 1, wo)], t + i, True, set())
            events.extend(evs)

        self.assertEqual(len(views), 1)
        v = views[0]
        self.assertIn(v.severity, ("warning", "critical"))
        self.assertGreaterEqual(v.score, 70)
        self.assertIn("IDLE_HAMMER", v.tags)
        self.assertIn("LOG_LOOP", v.tags)
        self.assertGreater(len(events), 0)

    def test_ignores_normal_read_heavy_or_single_burst(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 2000.0
        det.ingest([_proc(77, "compiler.exe", 10_000, 10_000, 10, 10)], t, False, set())

        # Balanced read+write build activity while user is active (not idle)
        r_b, w_b = 10_000, 10_000
        for i in range(1, 10):
            r_b += 500_000
            w_b += 400_000
            views, evs = det.ingest([_proc(77, "compiler.exe", r_b, w_b, 10 + i * 20, 10 + i * 15)], t + i, False, set())

        self.assertEqual(views[0].severity, "normal")
        self.assertEqual(len(evs), 0)

    def test_allowlist_mutes_process_and_pid_reuse_resets(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 3000.0
        w_b = 0
        det.ingest([_proc(55, "steam.exe", 0, w_b, 0, 0, create_time=111)], t, True, set())
        for i in range(1, 16):
            w_b += 4 * 1024 * 1024
            views, _ = det.ingest(
                [_proc(55, "steam.exe", 0, w_b, 0, i * 100, create_time=111)], t + i, True, set()
            )
        self.assertEqual(views[0].severity, "critical")

        # Allowlist clears score & severity
        w_b += 4 * 1024 * 1024
        views, _ = det.ingest(
            [_proc(55, "steam.exe", 0, w_b, 0, 1700, create_time=111)], t + 16, True, {"Steam.exe"}
        )
        self.assertEqual(views[0].score, 0)
        self.assertEqual(views[0].severity, "normal")
        self.assertIn("ALLOWLISTED", views[0].tags)

        # PID reuse with new create_time starts fresh session counter
        views, _ = det.ingest(
            [_proc(55, "other.exe", 0, 9_999_999_999, 0, 5000, create_time=222)], t + 17, False, set()
        )
        self.assertEqual(views[0].session_write_bytes, 0)

    def test_self_and_kernel_excluded_from_alerts(self) -> None:
        my_pid = os.getpid()
        det = BadActorDetector(self_pid=my_pid)
        t = 4000.0
        det.ingest(
            [
                _proc(my_pid, "python.exe", 0, 0, 0, 0),
                _proc(4, "System", 0, 0, 0, 0, is_kernel=True),
            ],
            t,
            True,
            set(),
        )
        for i in range(1, 15):
            views, evs = det.ingest(
                [
                    _proc(my_pid, "python.exe", 0, i * 2_000_000, 0, i * 50),
                    _proc(4, "System", 0, i * 5_000_000, 0, i * 50, is_kernel=True),
                ],
                t + i,
                True,
                set(),
            )
        self.assertTrue(all(v.severity == "normal" for v in views))
        self.assertEqual(evs, [])

    def test_avg_op_bytes_exact_at_two_second_interval(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 5000.0
        w_b, wo = 0, 0
        det.ingest([_proc(88, "logger2s.exe", 0, w_b, 0, wo)], t, False, set())
        for i in range(1, 15):
            w_b += 80 * 1024  # 40 KB/s across 2s = 80 KB per 2s tick
            wo += 20          # 20 ops per 2s tick -> exact 4096 B/op
            views, _ = det.ingest([_proc(88, "logger2s.exe", 0, w_b, 0, wo)], t + i * 2.0, True, set())
        self.assertAlmostEqual(views[0].avg_write_op_bytes, 4096.0, delta=1.0)
        self.assertIn("LOG_LOOP", views[0].tags)

    def test_ssd_eater_vs_pipe_or_cached_differentiation(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 6000.0
        det.ingest(
            [_proc(201, "ssd_burner.exe", 0, 0, 0, 0), _proc(202, "pipe_worker.exe", 0, 0, 0, 0)],
            t,
            False,
            set(),
            physical_write_bps=0.0,
        )
        # First confirm pipe_worker with 5 MB/s logical writes while physical SSD is 0 B/s -> PIPE_OR_CACHED
        for i in range(1, 12):
            views, _ = det.ingest(
                [
                    _proc(201, "ssd_burner.exe", 0, 0, 0, 0),
                    _proc(202, "pipe_worker.exe", 0, i * 5 * 1024 * 1024, 0, i * 100),
                ],
                t + i,
                False,
                set(),
                physical_write_bps=0.0,
            )
        pipe_v = next(v for v in views if v.pid == 202)
        self.assertIn("PIPE_OR_CACHED", pipe_v.tags)
        self.assertFalse(pipe_v.is_ssd_eater)
        self.assertEqual(pipe_v.severity, "normal")

        # Now test real physical SSD eater
        for i in range(12, 24):
            views, _ = det.ingest(
                [
                    _proc(201, "ssd_burner.exe", 0, (i - 11) * 6 * 1024 * 1024, 0, (i - 11) * 120),
                ],
                t + i,
                False,
                set(),
                physical_write_bps=6.0 * 1024 * 1024,
            )
        burner_v = next(v for v in views if v.pid == 201)
        self.assertTrue(burner_v.is_ssd_eater)
        self.assertIn("SSD_EATER", burner_v.tags)
        self.assertGreaterEqual(burner_v.ssd_share_pct, 90.0)
        self.assertIn(burner_v.severity, ("warning", "critical"))

    def test_startup_read_does_not_suppress_later_log_loop(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 7000.0
        r_b = 500 * 1024 * 1024
        w_b = 0
        wo = 0
        det.ingest([_proc(301, "app_with_init_read.exe", r_b, w_b, 1000, wo)], t, False, set())
        for i in range(1, 16):
            w_b += 64 * 1024
            wo += 16
            views, _ = det.ingest([_proc(301, "app_with_init_read.exe", r_b, w_b, 1000, wo)], t + i, False, set())
        self.assertIn("LOG_LOOP", views[0].tags)

    def test_idle_hammer_decays_after_writes_stop(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 8000.0
        w_b, wo = 0, 0
        det.ingest([_proc(401, "temp_writer.exe", 0, w_b, 0, wo)], t, True, set())
        for i in range(1, 15):
            w_b += 256 * 1024
            wo += 40
            views, _ = det.ingest([_proc(401, "temp_writer.exe", 0, w_b, 0, wo)], t + i, True, set())
        self.assertIn("IDLE_HAMMER", views[0].tags)
        # Stop writing completely for 60 active ticks -> decays cleanly
        for i in range(15, 80):
            views, _ = det.ingest([_proc(401, "temp_writer.exe", 0, w_b, 0, wo)], t + i, False, set())
        self.assertEqual(views[0].severity, "normal")
        self.assertNotIn("IDLE_HAMMER", views[0].tags)

    def test_session_offender_persists_after_exit_with_high_write_duration(self) -> None:
        det = BadActorDetector(self_pid=99999)
        t = 9000.0
        w_b = 0
        det.ingest([_proc(501, "away_burner.exe", 0, 0, 0, 0)], t, True, set(), wall_now=1700000000.0)
        for i in range(1, 16):
            w_b += 4 * 1024 * 1024
            det.ingest(
                [_proc(501, "away_burner.exe", 0, w_b, 0, i * 100)],
                t + i,
                True,
                set(),
                physical_write_bps=4.0 * 1024 * 1024,
                wall_now=1700000000.0 + i,
            )
        # Process now exits (disappears from samples)
        det.ingest([], t + 16, True, set(), physical_write_bps=0.0, wall_now=1700000016.0)

        offenders = det.get_offenders()
        self.assertEqual(len(offenders), 1)
        off = offenders[0]
        self.assertEqual(off.name, "away_burner.exe")
        self.assertEqual(off.status, "EXITED")
        self.assertIsNotNone(off.exited_ts)
        self.assertTrue(off.is_ssd_eater)
        self.assertEqual(off.total_write_bytes, 15 * 4 * 1024 * 1024)
        self.assertGreaterEqual(off.high_write_seconds, 14.0)
        self.assertGreaterEqual(off.peak_write_bps, 4 * 1024 * 1024)


class _FakeCollector(BaseCollector):
    platform_name = "FakeOS"

    def __init__(self) -> None:
        self.tick = 0

    def is_elevated(self) -> bool:
        return False

    def get_user_idle_seconds(self) -> float | None:
        return 120.0

    def sample_processes(self) -> tuple[list[RawProcessIO], int]:
        self.tick += 1
        return [
            _proc(101, "bad_daemon", 0, self.tick * 250_000, 0, self.tick * 40),
        ], 0

    def sample_drives(self) -> list[DriveInfo]:
        return [
            DriveInfo(
                mount="/",
                label="Root",
                filesystem="ext4",
                total_bytes=100_000_000_000,
                free_bytes=40_000_000_000,
                used_bytes=60_000_000_000,
            )
        ]

    def inspect_process(self, pid: int, name_hint: str = "") -> ProcessInspection:
        return ProcessInspection(
            pid=pid,
            name=name_hint or "bad_daemon",
            exe_path="/usr/bin/bad_daemon",
            cmdline="/usr/bin/bad_daemon --loop",
            ppid=1,
            parent_name="init",
            elevated=False,
            needs_elevation=False,
            message="ok",
            files=[],
        )


class MonitorExportTests(unittest.TestCase):
    def test_monitor_snapshot_and_exports(self) -> None:
        mon = DriveMonitor(collector=_FakeCollector(), idle_threshold_s=60.0)
        for _ in range(15):
            mon.sample_once()

        snap = mon.get_snapshot()
        self.assertEqual(snap["meta"]["os"], "FakeOS")
        self.assertTrue(snap["summary"]["is_idle"])
        self.assertGreaterEqual(snap["summary"]["flagged_count"], 1)
        self.assertGreaterEqual(len(snap["session_offenders"]), 1)
        self.assertIn("tbw_gb_day", snap["baseline"])
        self.assertIn("health_status", snap["baseline"])
        self.assertGreaterEqual(len(snap["history_timeline"]), 1)

        json_body, json_ct, _ = mon.export_report("json")
        self.assertIn("application/json", json_ct)
        parsed = json.loads(json_body)
        self.assertEqual(parsed["processes"][0]["name"], "bad_daemon")

        csv_body, csv_ct, _ = mon.export_report("csv")
        self.assertIn("text/csv", csv_ct)
        rows = list(csv.reader(io.StringIO(csv_body)))
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual(rows[1][1], "bad_daemon")


if __name__ == "__main__":
    unittest.main()
