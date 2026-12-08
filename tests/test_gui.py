"""Tests for the native standalone desktop GUI helpers and CLI defaults."""

from __future__ import annotations

import os
import unittest

from drive_sentinel import cli, gui
from drive_sentinel.monitor import DriveMonitor


class TestGuiHelpersAndCli(unittest.TestCase):
    def test_cli_defaults_to_native_without_web(self) -> None:
        args = cli.parse_args([])
        self.assertFalse(args.web)
        self.assertFalse(args.no_browser)

        web_args = cli.parse_args(["--web", "--port", "9001"])
        self.assertTrue(web_args.web)
        self.assertEqual(web_args.port, 9001)

    def test_formatting_helpers(self) -> None:
        self.assertEqual(gui.fmt_rate(0), "0 B/s")
        self.assertEqual(gui.fmt_rate(2048), "2.0 KB/s")
        self.assertEqual(gui.fmt_rate(5 * 1024 * 1024), "5.00 MB/s")
        self.assertEqual(gui.fmt_rate(None), "N/A")

        self.assertEqual(gui.fmt_bytes(512), "512 B")
        self.assertEqual(gui.fmt_bytes(10 * 1024 * 1024), "10.0 MB")
        self.assertEqual(gui.fmt_duration(65), "1m 05s")
        self.assertEqual(gui.fmt_duration(3661), "1h 01m 01s")

    def test_format_baseline_metrics_status_levels(self) -> None:
        healthy = gui.format_baseline_metrics(
            {
                "health_status": "healthy",
                "sustained_write_bps": 100 * 1024,
                "sustained_read_bps": 50 * 1024,
                "session_avg_write_bps": 80 * 1024,
                "session_total_write_bytes": 1024 * 1024,
                "tbw_gb_day": 8.4,
                "tbw_tb_month": 0.25,
                "tbw_tb_year": 3.07,
                "ssd_tbw_ref": 600.0,
                "years_per_600_tbw": 195.4,
                "harmful_min_bps": 1024 * 1024,
                "window_seconds": 300,
                "health_summary": "OK baseline",
            }
        )
        self.assertIn("HEALTHY", healthy["badge_text"])
        self.assertEqual(healthy["badge_fg"], gui.ACCENT_EMERALD)

        harmful = gui.format_baseline_metrics(
            {
                "health_status": "harmful",
                "sustained_write_bps": 4 * 1024 * 1024,
                "harmful_min_bps": 1024 * 1024,
                "years_per_600_tbw": 4.9,
            }
        )
        self.assertIn("HARMFUL", harmful["badge_text"])
        self.assertEqual(harmful["badge_fg"], gui.ACCENT_CORAL)
        self.assertAlmostEqual(harmful["ratio"], 1.0)

    def test_filter_and_sort_processes(self) -> None:
        sample = [
            {
                "pid": 4,
                "name": "System",
                "is_system_kernel": True,
                "is_ssd_eater": False,
                "severity": "normal",
                "write_bps": 100.0,
                "active_files": [],
            },
            {
                "pid": 100,
                "name": "nvcontainer.exe",
                "is_system_kernel": False,
                "is_ssd_eater": True,
                "severity": "high",
                "write_bps": 5_000_000.0,
                "active_files": [r"C:\ProgramData\NVIDIA\nvlog.log"],
            },
            {
                "pid": 200,
                "name": "notepad.exe",
                "is_system_kernel": False,
                "is_ssd_eater": False,
                "severity": "normal",
                "write_bps": 250.0,
                "active_files": [],
            },
        ]
        no_kernel = gui.filter_and_sort_processes(sample, hide_kernel=True)
        self.assertEqual([p["pid"] for p in no_kernel], [100, 200])

        eaters = gui.filter_and_sort_processes(sample, eaters_only=True)
        self.assertEqual([p["pid"] for p in eaters], [100])

        by_search = gui.filter_and_sort_processes(sample, search="nvlog.log")
        self.assertEqual([p["pid"] for p in by_search], [100])

    def test_assets_resolve(self) -> None:
        self.assertTrue(os.path.isfile(gui.resolve_asset_path("icon.ico") or ""))
        self.assertTrue(os.path.isfile(gui.resolve_asset_path("icon.png") or ""))

    def test_native_gui_snapshot_render_smoke(self) -> None:
        mon = DriveMonitor(sample_interval_s=1.0)
        mon.sample_once()
        snap = mon.get_snapshot(limit=50)
        try:
            app = gui.DriveSentinelGUI(mon)
        except gui.tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
            return

        try:
            app.root.withdraw()
            app._apply_snapshot(snap)
            app.root.update_idletasks()
            self.assertIn("Physical SSD", app._kpi_cards["write"]["title"].cget("text"))
        finally:
            app._quit()


if __name__ == "__main__":
    unittest.main()
