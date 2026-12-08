"""Base collector interface and shared cross-platform file inspection helpers."""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from typing import Iterable

from ..models import DriveInfo, OpenFileFinding, ProcessInspection, RawProcessIO

LOG_LIKE_EXTENSIONS = (
    ".log",
    ".nvlgstg",
    ".etl",
    ".tmp",
    ".wal",
    ".journal",
    ".sqlite-wal",
    ".ldb",
    ".trace",
    ".dmp",
    ".bak",
)

LOG_LIKE_KEYWORDS = (
    "log",
    "nvtopps",
    "uxd",
    "telemetry",
    "cache",
    "journal",
    "diag",
    "crash",
)


def is_log_like_path(path: str) -> bool:
    """Return True when a path looks like a log, cache, journal, or telemetry file."""
    lower = path.lower()
    if lower.endswith(LOG_LIKE_EXTENSIONS):
        return True
    # Check numbered rotated logs like Log.nvcontainer.exe.log1
    base = os.path.basename(lower)
    if ".log" in base:
        return True
    return any(kw in lower for kw in LOG_LIKE_KEYWORDS)


def measure_file_deltas(
    candidates: Iterable[tuple[str, str]],
    interval_s: float = 0.55,
    max_files: int = 80,
) -> list[OpenFileFinding]:
    """Compare stat metadata across a short delay to highlight actively written files."""
    deduped: dict[str, str] = {}
    for path, mode in candidates:
        if not path:
            continue
        prev = deduped.get(path)
        if prev is None or (prev in ("unknown", "read") and mode in ("write", "read_write")):
            deduped[path] = mode
        if len(deduped) >= max_files:
            break

    before: dict[str, tuple[int, int] | None] = {}
    for path in deduped:
        try:
            st = os.stat(path)
            before[path] = (st.st_size, st.st_mtime_ns)
        except OSError:
            before[path] = None

    if before and interval_s > 0:
        time.sleep(interval_s)

    findings: list[OpenFileFinding] = []
    for path, mode in deduped.items():
        b = before.get(path)
        size_now: int | None = b[0] if b else None
        delta = 0
        mtime_changed = False
        try:
            st = os.stat(path)
            size_now = st.st_size
            if b is not None:
                delta = st.st_size - b[0]
                mtime_changed = st.st_mtime_ns != b[1]
        except OSError:
            pass

        findings.append(
            OpenFileFinding(
                path=path,
                access_mode=mode,
                size_bytes=size_now,
                delta_bytes=delta,
                mtime_changed=mtime_changed,
                is_log_like=is_log_like_path(path),
            )
        )

    # Sort actively changing / writable log-like files first
    findings.sort(
        key=lambda f: (
            not (f.mtime_changed or f.delta_bytes != 0),
            f.access_mode not in ("write", "read_write"),
            not f.is_log_like,
            -abs(f.delta_bytes),
            f.path.lower(),
        )
    )
    return findings


class BaseCollector(ABC):
    """Abstract OS telemetry collector."""

    platform_name: str = "unknown"

    @abstractmethod
    def is_elevated(self) -> bool:
        """Return True when running with Administrator/root privileges."""

    @abstractmethod
    def get_user_idle_seconds(self) -> float | None:
        """Return seconds since last user keyboard/mouse input, or None if unavailable."""

    @abstractmethod
    def sample_processes(self) -> tuple[list[RawProcessIO], int]:
        """Return (list of process I/O snapshots, count of unreadable/restricted processes)."""

    @abstractmethod
    def sample_drives(self) -> list[DriveInfo]:
        """Return logical drives / mount points and throughput if available."""

    @abstractmethod
    def inspect_process(self, pid: int, name_hint: str = "") -> ProcessInspection:
        """Return deep metadata and open/active files for a target PID."""

    def get_physical_disk_summary(self) -> dict[str, float]:
        """Return optional OS physical disk totals (read_bps, write_bps, write_ops_sec, active_percent)."""
        return {}

    def get_telemetry_mode(self) -> tuple[str, str]:
        """Return (mode_id, human_label) describing active telemetry fidelity."""
        if self.is_elevated():
            return ("elevated", "Elevated")
        return ("standard", "Standard")

    def get_self_pids(self) -> set[int]:
        """Return PIDs belonging to Drive Sentinel itself (including frozen wrapper if any)."""
        return {os.getpid()}

    def close(self) -> None:
        """Release any native telemetry resources."""
        return

    def try_elevate(self, port: int, replace_token: str = "") -> tuple[bool, str]:
        """Attempt OS-native elevation relaunch or explain how to run elevated."""
        return (
            False,
            "Restart Drive Sentinel with elevated privileges (sudo/root) to inspect all system services.",
        )
