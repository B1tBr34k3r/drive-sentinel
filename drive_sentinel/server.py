"""Pure-stdlib local HTTP + Server-Sent Events (SSE) server for Drive Sentinel."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import json
import mimetypes
import os
import secrets
import socket
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from .monitor import DriveMonitor


def _resolve_web_dir() -> str:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = os.path.join(meipass, "drive_sentinel", "web")
        if os.path.isdir(bundled):
            return bundled
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


WEB_DIR = _resolve_web_dir()


class SentinelHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = sys.platform != "win32"
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        monitor: DriveMonitor,
        on_shutdown: Callable[[], None] | None = None,
    ) -> None:
        self.monitor = monitor
        self.on_shutdown = on_shutdown
        self.shutdown_token = secrets.token_urlsafe(16)
        self._sse_lock = threading.Lock()
        self.active_sse_clients = 0
        self.ever_connected = False
        self.last_disconnect_ts: float | None = None
        super().__init__(server_address, SentinelRequestHandler)

    def server_bind(self) -> None:
        if sys.platform == "win32":
            # Prevent SO_REUSEADDR port hijacking on Windows so duplicate launches cleanly fall back to port 0
            so_exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", -5)
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, so_exclusive, 1)
            except OSError:
                pass
        super().server_bind()

    def client_connected(self) -> None:
        with self._sse_lock:
            self.active_sse_clients += 1
            self.ever_connected = True
            self.last_disconnect_ts = None

    def client_disconnected(self) -> None:
        with self._sse_lock:
            self.active_sse_clients = max(0, self.active_sse_clients - 1)
            if self.active_sse_clients == 0:
                self.last_disconnect_ts = time.monotonic()


class SentinelRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @property
    def monitor(self) -> DriveMonitor:
        return self.server.monitor  # type: ignore[attr-defined]

    def _is_trusted_post(self) -> bool:
        srv: SentinelHTTPServer = self.server  # type: ignore[assignment]
        token_hdr = self.headers.get("X-Drive-Sentinel-Token", "")
        if token_hdr and secrets.compare_digest(token_hdr, srv.shutdown_token):
            return True
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        if fetch_site == "cross-site":
            return False
        origin = (self.headers.get("Origin") or "").lower()
        if origin:
            port = int(srv.server_address[1])
            allowed = (f"http://127.0.0.1:{port}", f"http://localhost:{port}")
            if origin not in allowed:
                return False
        return True

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        data: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _read_json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return {}
        if length <= 0 or length > 1024 * 64:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/snapshot":
            qs = parse_qs(parsed.query)
            try:
                limit = int(qs.get("limit", ["500"])[0])
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid limit"})
                return
            self._send_json(HTTPStatus.OK, self.monitor.get_snapshot(limit=max(10, min(1000, limit))))
            return

        if path == "/api/events":
            self._handle_sse()
            return

        if path.startswith("/api/process/") and path.endswith("/inspect"):
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[2].isdigit():
                pid = int(parts[2])
                result = self.monitor.inspect_process(pid)
                self._send_json(HTTPStatus.OK, result)
                return
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid PID"})
            return

        if path == "/api/export":
            qs = parse_qs(parsed.query)
            fmt = qs.get("format", ["json"])[0]
            body, ctype, fname = self.monitor.export_report(fmt)
            self._send_bytes(
                HTTPStatus.OK,
                ctype,
                body.encode("utf-8"),
                extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            return

        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        if not self._is_trusted_post():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected"})
            return

        path = urlparse(self.path).path
        body = self._read_json_body()

        if path == "/api/allowlist":
            name = str(body.get("name", ""))
            allow = body.get("allow")
            updated = self.monitor.toggle_allowlist(name, allow if isinstance(allow, bool) else None)
            self.monitor.sample_once()
            self._send_json(HTTPStatus.OK, {"allowlist": updated})
            return

        if path == "/api/settings":
            updated = self.monitor.update_settings(
                sample_interval_s=body.get("sample_interval_s"),
                idle_threshold_s=body.get("idle_threshold_s"),
                force_idle_mode=body.get("force_idle_mode"),
            )
            self.monitor.sample_once()
            self._send_json(HTTPStatus.OK, {"settings": updated})
            return

        if path == "/api/offenders/clear":
            self.monitor.clear_offenders()
            self.monitor.sample_once()
            self._send_json(HTTPStatus.OK, {"cleared": True})
            return

        if path == "/api/elevate":
            srv: SentinelHTTPServer = self.server  # type: ignore[assignment]
            port = int(srv.server_address[1])
            ok, message = self.monitor.collector.try_elevate(port, replace_token=srv.shutdown_token)
            self._send_json(HTTPStatus.OK, {"launched": ok, "message": message})
            return

        if path == "/api/shutdown":
            self._send_json(HTTPStatus.OK, {"shutting_down": True})
            cb = getattr(self.server, "on_shutdown", None)
            if cb:
                threading.Timer(0.15, cb).start()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _handle_sse(self) -> None:
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
        except OSError:
            return

        srv: SentinelHTTPServer = self.server  # type: ignore[assignment]
        srv.client_connected()
        ev = self.monitor.subscribe()
        try:
            snap = json.dumps(self.monitor.get_snapshot(limit=500), separators=(",", ":"))
            self.wfile.write(f"data: {snap}\n\n".encode("utf-8"))
            self.wfile.flush()

            last_heartbeat = time.monotonic()
            while True:
                triggered = ev.wait(timeout=2.0)
                if triggered:
                    ev.clear()
                    snap = json.dumps(self.monitor.get_snapshot(limit=500), separators=(",", ":"))
                    self.wfile.write(f"data: {snap}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    last_heartbeat = time.monotonic()
                elif time.monotonic() - last_heartbeat >= 10.0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_heartbeat = time.monotonic()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.monitor.unsubscribe(ev)
            srv.client_disconnected()

    def _read_web_asset(self, rel: str) -> bytes | None:
        full_path = os.path.join(WEB_DIR, rel)
        if os.path.isfile(full_path):
            with open(full_path, "rb") as f:
                return f.read()
        try:
            pkg_file = resources.files("drive_sentinel.web").joinpath(rel)
            if pkg_file.is_file():
                return pkg_file.read_bytes()
        except Exception:
            pass
        return None

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        if ".." in rel or "/" in rel or "\\" in rel:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return
        data = self._read_web_asset(rel)
        if data is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        ctype, _ = mimetypes.guess_type(rel)
        if rel.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif rel.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif rel.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        self._send_bytes(HTTPStatus.OK, ctype or "application/octet-stream", data)


def start_server(
    monitor: DriveMonitor,
    port: int = 8765,
    on_shutdown: Callable[[], None] | None = None,
) -> tuple[SentinelHTTPServer, int]:
    if port > 0:
        try:
            srv = SentinelHTTPServer(("127.0.0.1", port), monitor, on_shutdown=on_shutdown)
            return srv, int(srv.server_address[1])
        except OSError:
            pass
    srv = SentinelHTTPServer(("127.0.0.1", 0), monitor, on_shutdown=on_shutdown)
    return srv, int(srv.server_address[1])
