"""Core data models for Drive Sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["normal", "watch", "warning", "critical"]


@dataclass(slots=True)
class DriveInfo:
    """Logical drive / mount point storage and real throughput snapshot."""

    mount: str
    label: str
    filesystem: str
    total_bytes: int
    free_bytes: int
    used_bytes: int
    read_bps: float = 0.0
    write_bps: float = 0.0
    disk_number: int | None = None
    media_type: str = ""
    model: str = ""
    active_percent: float = 0.0
    read_ops_sec: float = 0.0
    write_ops_sec: float = 0.0
    queue_depth: float = 0.0

    @property
    def used_percent(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return round((self.used_bytes / self.total_bytes) * 100.0, 1)


@dataclass(slots=True)
class RawProcessIO:
    """Single-tick raw OS process snapshot."""

    pid: int
    ppid: int
    name: str
    create_time: int  # OS-specific monotonic/epoch identifier for PID-reuse safety
    read_bytes: int
    write_bytes: int
    read_ops: int
    write_ops: int
    threads: int = 0
    memory_bytes: int = 0
    exe_path: str = ""
    cmdline: str = ""
    is_system_kernel: bool = False
    io_source: str = "logical"  # etw_disk | logical
    logical_read_bytes: int = 0
    logical_write_bytes: int = 0
    target_drives: list[str] = field(default_factory=list)
    recent_write_files: list[str] = field(default_factory=list)


@dataclass(slots=True)
class OpenFileFinding:
    """An open or actively changing file associated with a process."""

    path: str
    access_mode: str = "unknown"  # read | write | read_write | etw_write | unknown
    size_bytes: int | None = None
    delta_bytes: int = 0
    mtime_changed: bool = False
    is_log_like: bool = False


@dataclass(slots=True)
class ProcessInspection:
    """Deep inspection result for a specific PID."""

    pid: int
    name: str
    exe_path: str
    cmdline: str
    ppid: int
    parent_name: str
    elevated: bool
    needs_elevation: bool
    message: str
    files: list[OpenFileFinding] = field(default_factory=list)


@dataclass(slots=True)
class BadActorEvent:
    """A recorded bad-actor incident or milestone in memory."""

    timestamp: float
    pid: int
    name: str
    severity: Severity
    score: int
    reasons: list[str]
    write_bps: float
    projected_gb_day: float
    exe_path: str = ""
    session_write_bytes: int = 0
    idle_write_bytes: int = 0
    high_write_seconds: float = 0.0


@dataclass(slots=True)
class SessionOffender:
    """Persistent in-memory forensic record of a bad actor or heavy writer (survives process exit)."""

    key: str
    pid: int
    name: str
    exe_path: str
    status: str  # RUNNING | EXITED
    first_seen_ts: float
    last_seen_ts: float
    exited_ts: float | None
    first_high_write_ts: float
    last_high_write_ts: float
    high_write_seconds: float
    active_write_seconds: float
    total_write_bytes: int
    idle_write_bytes: int
    total_read_bytes: int
    peak_write_bps: float
    peak_score: int
    peak_severity: Severity
    is_ssd_eater: bool
    tags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    target_drives: list[str] = field(default_factory=list)
    written_files: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ProcessView:
    """JSON-serializable per-process summary exposed to the UI."""

    key: str
    pid: int
    ppid: int
    name: str
    exe_path: str
    is_system_kernel: bool
    is_self: bool
    allowlisted: bool
    read_bps: float
    write_bps: float
    avg_write_bps_1m: float
    avg_write_bps_5m: float
    read_ops_sec: float
    write_ops_sec: float
    avg_write_op_bytes: float
    session_read_bytes: int
    session_write_bytes: int
    idle_write_bytes: int
    projected_gb_day: float
    write_duty_cycle: float
    write_read_ratio: float
    memory_bytes: int
    threads: int
    score: int
    severity: Severity
    reasons: list[str]
    tags: list[str]
    uptime_tracked_s: float
    io_source: str = "logical"
    logical_write_bps: float = 0.0
    ssd_share_pct: float = 0.0
    is_ssd_eater: bool = False
    high_write_seconds: float = 0.0
    peak_write_bps: float = 0.0
    target_drives: list[str] = field(default_factory=list)
    active_files: list[str] = field(default_factory=list)
