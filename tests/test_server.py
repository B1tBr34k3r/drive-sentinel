"""Integration tests for the HTTP API and SSE stream."""

from __future__ import annotations

import json
import os
import threading
import unittest
import urllib.error
import urllib.request

from drive_sentinel.monitor import DriveMonitor
from drive_sentinel.server import start_server
from tests.test_detector import _FakeCollector


class ServerIntegrationTests(unittest.TestCase):
    def test_exclusive_port_fallback_and_csrf_protection(self) -> None:
        mon = DriveMonitor(collector=_FakeCollector(), sample_interval_s=0.5)
        s1, p1 = start_server(mon, port=0)
        s2, p2 = start_server(mon, port=p1)
        try:
            self.assertNotEqual(p1, p2)

            t1 = threading.Thread(target=s1.serve_forever, daemon=True)
            t1.start()
            base = f"http://127.0.0.1:{p1}"

            # Cross-origin POST must be rejected (403)
            bad_req = urllib.request.Request(
                f"{base}/api/shutdown",
                data=b"{}",
                headers={"Origin": "http://evil.example", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=3)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # Token-authenticated shutdown succeeds
            ok_req = urllib.request.Request(
                f"{base}/api/shutdown",
                data=b"{}",
                headers={"X-Drive-Sentinel-Token": s1.shutdown_token},
                method="POST",
            )
            with urllib.request.urlopen(ok_req, timeout=3) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["shutting_down"])
        finally:
            s1.shutdown()
            s1.server_close()
            s2.server_close()
            mon.stop()

    def test_http_endpoints_and_sse_stream(self) -> None:
        monitor = DriveMonitor(collector=_FakeCollector(), sample_interval_s=0.5)
        monitor.start()
        srv, port = start_server(monitor, port=0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        base = f"http://127.0.0.1:{port}"
        try:
            # 1. Static assets
            with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("Drive Sentinel", html)

            # 2. Snapshot endpoint
            with urllib.request.urlopen(f"{base}/api/snapshot", timeout=3) as resp:
                snap = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(snap["meta"]["os"], "FakeOS")
                self.assertEqual(len(snap["processes"]), 1)

            # 3. Settings & allowlist POST
            req = urllib.request.Request(
                f"{base}/api/settings",
                data=json.dumps({"force_idle_mode": True, "idle_threshold_s": 15}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                out = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(out["settings"]["force_idle_mode"])
                self.assertEqual(out["settings"]["idle_threshold_s"], 15.0)

            req_allow = urllib.request.Request(
                f"{base}/api/allowlist",
                data=json.dumps({"name": "bad_daemon", "allow": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_allow, timeout=3) as resp:
                out = json.loads(resp.read().decode("utf-8"))
                self.assertIn("bad_daemon", out["allowlist"])

            # 4. Inspect endpoint
            with urllib.request.urlopen(f"{base}/api/process/101/inspect", timeout=3) as resp:
                insp = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(insp["pid"], 101)
                self.assertEqual(insp["exe_path"], "/usr/bin/bad_daemon")

            # 5. Export CSV & JSON
            with urllib.request.urlopen(f"{base}/api/export?format=csv", timeout=3) as resp:
                csv_text = resp.read().decode("utf-8")
                self.assertIn("bad_daemon", csv_text)

            # 6. SSE initial frame
            with urllib.request.urlopen(f"{base}/api/events", timeout=3) as resp:
                first_line = resp.readline().decode("utf-8")
                self.assertTrue(first_line.startswith("data: "))
                frame = json.loads(first_line[6:])
                self.assertIn("summary", frame)

            # 7. Clear offenders endpoint
            req_clr = urllib.request.Request(f"{base}/api/offenders/clear", data=b"{}", method="POST")
            with urllib.request.urlopen(req_clr, timeout=3) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["cleared"])

            # 8. Shutdown endpoint
            req_shut = urllib.request.Request(f"{base}/api/shutdown", data=b"{}", method="POST")
            with urllib.request.urlopen(req_shut, timeout=3) as resp:
                shut = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(shut["shutting_down"])
        finally:
            srv.shutdown()
            srv.server_close()
            monitor.stop()


if __name__ == "__main__":
    unittest.main()
