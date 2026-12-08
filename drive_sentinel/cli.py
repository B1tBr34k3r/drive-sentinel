"""Drive Sentinel CLI entrypoint and lifecycle manager."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
import urllib.request

from .launcher import launch_ui_window
from .monitor import DriveMonitor
from .server import start_server


def _safe_print(msg: str) -> None:
    if sys.stdout is not None:
        try:
            print(msg)
        except Exception:
            pass


def _shutdown_replaced_instance(port: int, token: str) -> None:
    if port <= 0:
        return
    try:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Drive-Sentinel-Token"] = token
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/shutdown",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2):
            pass
    except Exception:
        pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="drive-sentinel",
        description="Drive Sentinel — Windows x64 / cross-platform drive write & bad-actor monitor.",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Use legacy local HTTP/browser dashboard instead of native standalone desktop UI",
    )
    parser.add_argument("--port", type=int, default=8765, help="Local HTTP port in --web mode (0 for ephemeral, default 8765)")
    parser.add_argument("--interval", type=float, default=1.0, help="Sampling interval in seconds (default 1.0)")
    parser.add_argument("--idle-threshold", type=float, default=60.0, help="User idle threshold in seconds (default 60)")
    parser.add_argument("--no-browser", action="store_true", help="Implies --web: start HTTP server without opening a browser window")
    parser.add_argument(
        "--keep-alive",
        action="store_true",
        help="Keep running after the UI window closes (default when --no-browser is set)",
    )
    parser.add_argument("--replace-port", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--replace-token", type=str, default="", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    stop_ev = threading.Event()

    monitor = DriveMonitor(
        sample_interval_s=args.interval,
        idle_threshold_s=args.idle_threshold,
    )
    monitor.start()

    use_web = bool(args.web or args.no_browser)
    if not use_web:
        _, mode_label = monitor.collector.get_telemetry_mode()
        _safe_print(f"Drive Sentinel ({monitor.collector.platform_name} / {mode_label}) starting native desktop window")
        try:
            from .gui import run_native_gui

            run_native_gui(monitor)
        except KeyboardInterrupt:
            pass
        finally:
            monitor.stop()
        return 0

    srv, port = start_server(monitor, port=args.port, on_shutdown=stop_ev.set)
    url = f"http://127.0.0.1:{port}/"
    _, mode_label = monitor.collector.get_telemetry_mode()
    _safe_print(f"Drive Sentinel ({monitor.collector.platform_name} / {mode_label}) listening on {url}")

    srv_thread = threading.Thread(target=srv.serve_forever, name="DriveSentinelHTTP", daemon=True)
    srv_thread.start()

    if not args.no_browser:
        via = launch_ui_window(url)
        _safe_print(f"Opened UI via {via}")

    if args.replace_port > 0:
        threading.Thread(
            target=_shutdown_replaced_instance,
            args=(args.replace_port, args.replace_token),
            daemon=True,
        ).start()

    def _handle_sig(_signum: int, _frame: object) -> None:
        stop_ev.set()

    try:
        signal.signal(signal.SIGINT, _handle_sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_sig)
    except ValueError:
        pass

    # When running as a windowless frozen executable, auto-exit 12s after UI closes (or 45s if UI never connected)
    auto_exit_on_close = getattr(sys, "frozen", False) and not args.no_browser and not args.keep_alive
    start_mono = time.monotonic()

    try:
        while not stop_ev.is_set():
            stop_ev.wait(0.5)
            if auto_exit_on_close:
                if srv.ever_connected and srv.active_sse_clients == 0:
                    if srv.last_disconnect_ts is not None and (time.monotonic() - srv.last_disconnect_ts) >= 12.0:
                        stop_ev.set()
                elif not srv.ever_connected and (time.monotonic() - start_mono) >= 45.0:
                    stop_ev.set()
    except KeyboardInterrupt:
        pass
    finally:
        _safe_print("\nShutting down Drive Sentinel...")
        srv.shutdown()
        srv.server_close()
        monitor.stop()

    return 0
