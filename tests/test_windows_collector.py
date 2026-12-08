"""Windows collector & ETW binary parser verification tests."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform == "win32", "Windows-only live API test")
class WindowsCollectorLiveTests(unittest.TestCase):
    def test_live_process_io_idle_and_drives(self) -> None:
        from drive_sentinel.collectors.windows import WindowsCollector

        collector = WindowsCollector(enable_etw=False)
        try:
            self.assertIsNotNone(collector._file_type_index)
            drives = collector.sample_drives()
            self.assertGreater(len(drives), 0)
            self.assertTrue(any(d.total_bytes > 0 for d in drives))
            c_drive = next((d for d in drives if d.mount.upper() == "C:"), None)
            if c_drive is not None:
                self.assertIsNotNone(c_drive.disk_number)
                self.assertNotEqual(c_drive.media_type, "")

            idle_s = collector.get_user_idle_seconds()
            self.assertIsNotNone(idle_s)
            self.assertGreaterEqual(idle_s, 0.0)

            procs_before, _ = collector.sample_processes()
            mypid = os.getpid()
            me_before = next((p for p in procs_before if p.pid == mypid), None)
            self.assertIsNotNone(me_before)
            assert me_before is not None
            self.assertTrue(me_before.exe_path.lower().endswith("python.exe"))

            # Write 64 KB to a temporary file and confirm NtQuerySystemInformation observes the delta
            with tempfile.NamedTemporaryFile(delete=True) as f:
                f.write(b"A" * 65536)
                f.flush()

            procs_after, _ = collector.sample_processes()
            me_after = next((p for p in procs_after if p.pid == mypid), None)
            self.assertIsNotNone(me_after)
            assert me_after is not None
            self.assertGreaterEqual(me_after.write_bytes - me_before.write_bytes, 65536)

            insp = collector.inspect_process(mypid)
            self.assertEqual(insp.pid, mypid)
            self.assertIn("python", insp.exe_path.lower())
        finally:
            collector.close()

    def test_etw_payload_decoders_x64(self) -> None:
        from drive_sentinel.collectors.windows_etw import (
            normalize_nt_device_path,
            parse_diskio_init_payload,
            parse_diskio_payload,
            parse_fileio_name_payload,
            parse_thread_payload,
        )

        # DiskIo_TypeGroup1 x64 payload (52 bytes)
        dio = struct.pack("<IIIIqQQQI", 0, 0x43, 65536, 0, 1024 * 1024, 0xFFFFAA0011223344, 0xFFFFBB0011223344, 500, 4242)
        parsed = parse_diskio_payload(dio, is_32bit=False)
        self.assertEqual(parsed, (0, 65536, 0xFFFFAA0011223344, 0xFFFFBB0011223344, 4242))

        # DiskIo_TypeGroup2 init (12 bytes)
        self.assertEqual(parse_diskio_init_payload(struct.pack("<QI", 0xABCDEF0123456789, 7777)), (0xABCDEF0123456789, 7777))

        # FileIo_Name x64 payload
        nt_path = r"\Device\HarddiskVolume3\ProgramData\NVIDIA Corporation\nvtopps\nvlog.nvlgstg"
        fpayload = struct.pack("<Q", 0xFFFFAA0011223344) + (nt_path + "\x00").encode("utf-16-le")
        fobj, fname = parse_fileio_name_payload(fpayload, is_32bit=False) or (0, "")
        self.assertEqual(fobj, 0xFFFFAA0011223344)
        self.assertEqual(fname, nt_path)
        self.assertEqual(
            normalize_nt_device_path(fname, {r"\device\harddiskvolume3": "C:"}),
            r"C:\ProgramData\NVIDIA Corporation\nvtopps\nvlog.nvlgstg",
        )

        # Thread_TypeGroup1
        self.assertEqual(parse_thread_payload(struct.pack("<II", 1234, 5678)), (1234, 5678))


if __name__ == "__main__":
    unittest.main()
