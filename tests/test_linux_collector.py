"""Unit tests for LinuxCollector using temporary /proc fixtures."""

from __future__ import annotations

import os
import tempfile
import unittest

from drive_sentinel.collectors.linux import LinuxCollector


class LinuxCollectorFixtureTests(unittest.TestCase):
    def test_parses_proc_stat_with_parens_and_io_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = os.path.join(tmp, "proc")
            pid_dir = os.path.join(proc_root, "4242")
            os.makedirs(pid_dir)

            # Process name deliberately contains spaces and parentheses
            stat_line = (
                "4242 (Web (Content) Helper) S 100 4242 100 0 -1 4194304 "
                "10 0 0 0 50 12 0 0 20 0 6 0 987654 12345678 500 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0"
            )
            with open(os.path.join(pid_dir, "stat"), "w", encoding="utf-8") as f:
                f.write(stat_line)
            with open(os.path.join(pid_dir, "io"), "w", encoding="utf-8") as f:
                f.write(
                    "rchar: 1000\nwchar: 9000\nsyscr: 5\nsyscw: 44\n"
                    "read_bytes: 4096\nwrite_bytes: 819200\ncancelled_write_bytes: 0\n"
                )
            with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
                f.write(b"/usr/bin/helper\x00--verbose\x00")

            # Diskstats fixture
            with open(os.path.join(proc_root, "diskstats"), "w", encoding="utf-8") as f:
                f.write(" 259       0 nvme0n1 100 0 2000 10 200 0 8000 20 0 30 30\n")

            collector = LinuxCollector(proc_root=proc_root)
            procs, unreadable = collector.sample_processes()
            self.assertEqual(unreadable, 0)
            self.assertEqual(len(procs), 1)
            p = procs[0]
            self.assertEqual(p.pid, 4242)
            self.assertEqual(p.ppid, 100)
            self.assertEqual(p.name, "Web (Content) Helper")
            self.assertEqual(p.create_time, 987654)
            self.assertEqual(p.threads, 6)
            self.assertEqual(p.read_bytes, 4096)
            self.assertEqual(p.write_bytes, 819200)
            self.assertEqual(p.write_ops, 44)
            self.assertEqual(p.cmdline, "/usr/bin/helper --verbose")

            rates = collector._sample_diskstats_rates()
            self.assertEqual(rates, {})


if __name__ == "__main__":
    unittest.main()
