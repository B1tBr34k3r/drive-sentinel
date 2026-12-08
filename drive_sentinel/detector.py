"""Vendor-agnostic bad-acting process & SSD-eater detection engine."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import os

from .models import BadActorEvent, ProcessView, RawProcessIO, Severity


@dataclass(slots=True)
class TickRecord:
    """One sampling interval's delta for a single tracked process."""

    ts: float
    dt: float
    d_read: int
    d_write: int
    d_read_ops: int
    d_write_ops: int
    d_logical_write: int
    user_idle: bool


@dataclass
class ProcessTracker:
    """In-memory rolling state for a single (pid, create_time) process instance."""

    key: str
    pid: int
    ppid: int
    name: str
    create_time: int
    exe_path: str
    cmdline: str
    is_system_kernel: bool
    is_self: bool
    first_seen: float
    last_seen: float
    prev_read: int
    prev_write: int
    prev_read_ops: int
    prev_write_ops: int
    prev_logical_write: int
    io_source: str = "logical"
    threads: int = 0
    memory_bytes: int = 0
    session_read_bytes: int = 0
    session_write_bytes: int = 0
    idle_write_bytes: int = 0
    active_write_bytes: int = 0
    target_drives: list[str] = field(default_factory=list)
    recent_write_files: list[str] = field(default_factory=list)
    history: deque[TickRecord] = field(default_factory=lambda: deque(maxlen=900))
    last_event_ts: float = 0.0
    last_event_severity: Severity = "normal"

    def update(self, raw: RawProcessIO, now: float, dt: float, user_idle: bool) -> None:
        self.ppid = raw.ppid
        if raw.name:
            self.name = raw.name
        if raw.exe_path:
            self.exe_path = raw.exe_path
        if raw.cmdline:
            self.cmdline = raw.cmdline
        self.io_source = raw.io_source
        self.threads = raw.threads
        self.memory_bytes = raw.memory_bytes
        self.target_drives = list(raw.target_drives)
        self.recent_write_files = list(raw.recent_write_files)
        self.last_seen = now

        d_read = max(0, raw.read_bytes - self.prev_read)
        d_write = max(0, raw.write_bytes - self.prev_write)
        d_rops = max(0, raw.read_ops - self.prev_read_ops)
        d_wops = max(0, raw.write_ops - self.prev_write_ops)
        l_write = raw.logical_write_bytes if raw.logical_write_bytes else raw.write_bytes
        d_lwrite = max(0, l_write - self.prev_logical_write)

        self.prev_read = raw.read_bytes
        self.prev_write = raw.write_bytes
        self.prev_read_ops = raw.read_ops
        self.prev_write_ops = raw.write_ops
        self.prev_logical_write = l_write

        self.session_read_bytes += d_read
        self.session_write_bytes += d_write
        if user_idle:
            self.idle_write_bytes += d_write
        else:
            self.active_write_bytes += d_write

        self.history.append(
            TickRecord(
                ts=now,
                dt=max(0.1, dt),
                d_read=d_read,
                d_write=d_write,
                d_read_ops=d_rops,
                d_write_ops=d_wops,
                d_logical_write=d_lwrite,
                user_idle=user_idle,
            )
        )


def _window_stats(
    history: deque[TickRecord], window_s: float, now: float
) -> tuple[float, float, float, float, int, int, int, int, int]:
    """Return (read_bps, write_bps, rops_sec, wops_sec, total_r, total_w, total_wo, nonzero_w_ticks, total_ticks)."""
    cutoff = now - window_s
    tot_dt = 0.0
    tot_r = 0
    tot_w = 0
    tot_ro = 0
    tot_wo = 0
    nz_w = 0
    n_ticks = 0
    for rec in reversed(history):
        if rec.ts < cutoff:
            break
        tot_dt += rec.dt
        tot_r += rec.d_read
        tot_w += rec.d_write
        tot_ro += rec.d_read_ops
        tot_wo += rec.d_write_ops
        if rec.d_write > 0:
            nz_w += 1
        n_ticks += 1
    if tot_dt <= 0:
        return 0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0, 0
    return (
        tot_r / tot_dt,
        tot_w / tot_dt,
        tot_ro / tot_dt,
        tot_wo / tot_dt,
        tot_r,
        tot_w,
        tot_wo,
        nz_w,
        n_ticks,
    )


class BadActorDetector:
    """Evaluates tracked processes across ticks and scores SSD eaters and runaway write loops."""

    def __init__(self, self_pid: int | None = None, self_pids: set[int] | None = None) -> None:
        pids: set[int] = set(self_pids) if self_pids else set()
        if self_pid is not None:
            pids.add(self_pid)
        if not pids:
            pids.add(os.getpid())
        self._self_pids = pids
        self._trackers: dict[str, ProcessTracker] = {}
        self._last_ts: float | None = None

    @staticmethod
    def make_key(raw: RawProcessIO) -> str:
        return f"{raw.pid}:{raw.create_time}"

    def ingest(
        self,
        samples: list[RawProcessIO],
        now: float,
        user_idle: bool,
        allowlist: set[str],
        physical_write_bps: float | None = None,
    ) -> tuple[list[ProcessView], list[BadActorEvent]]:
        dt = 1.0 if self._last_ts is None else max(0.1, now - self._last_ts)
        self._last_ts = now

        seen_keys: set[str] = set()
        for raw in samples:
            key = self.make_key(raw)
            seen_keys.add(key)
            tracker = self._trackers.get(key)
            if tracker is None:
                l_write = raw.logical_write_bytes if raw.logical_write_bytes else raw.write_bytes
                self._trackers[key] = ProcessTracker(
                    key=key,
                    pid=raw.pid,
                    ppid=raw.ppid,
                    name=raw.name,
                    create_time=raw.create_time,
                    exe_path=raw.exe_path,
                    cmdline=raw.cmdline,
                    is_system_kernel=raw.is_system_kernel,
                    is_self=(raw.pid in self._self_pids),
                    first_seen=now,
                    last_seen=now,
                    prev_read=raw.read_bytes,
                    prev_write=raw.write_bytes,
                    prev_read_ops=raw.read_ops,
                    prev_write_ops=raw.write_ops,
                    prev_logical_write=l_write,
                    io_source=raw.io_source,
                    threads=raw.threads,
                    memory_bytes=raw.memory_bytes,
                    target_drives=list(raw.target_drives),
                    recent_write_files=list(raw.recent_write_files),
                )
            else:
                tracker.update(raw, now, dt, user_idle)

        # Remove exited processes
        exited = [k for k in self._trackers if k not in seen_keys]
        for k in exited:
            del self._trackers[k]

        # Compute total non-kernel current write rate to measure each process's SSD share
        total_tracked_write_bps = 0.0
        for tr in self._trackers.values():
            if not tr.is_system_kernel and tr.history:
                latest = tr.history[-1]
                total_tracked_write_bps += latest.d_write / latest.dt
        share_denom = max(total_tracked_write_bps, physical_write_bps or 0.0)

        views: list[ProcessView] = []
        new_events: list[BadActorEvent] = []
        allowlist_lower = {a.lower() for a in allowlist}

        for tracker in self._trackers.values():
            view, event = self._evaluate_tracker(
                tracker, now, user_idle, allowlist_lower, physical_write_bps, share_denom
            )
            views.append(view)
            if event is not None:
                new_events.append(event)

        return views, new_events

    def _evaluate_tracker(
        self,
        t: ProcessTracker,
        now: float,
        user_idle: bool,
        allowlist_lower: set[str],
        physical_write_bps: float | None,
        share_denom: float,
    ) -> tuple[ProcessView, BadActorEvent | None]:
        latest = t.history[-1] if t.history else None
        cur_read_bps = (latest.d_read / latest.dt) if latest else 0.0
        cur_write_bps = (latest.d_write / latest.dt) if latest else 0.0
        cur_logical_bps = (latest.d_logical_write / latest.dt) if latest else 0.0
        cur_rops = (latest.d_read_ops / latest.dt) if latest else 0.0
        cur_wops = (latest.d_write_ops / latest.dt) if latest else 0.0

        _, avg_w_1m, _, wops_1m, tot_r_1m, tot_w_1m, tot_wo_1m, nz_1m, n_1m = _window_stats(t.history, 60.0, now)
        _, avg_w_5m, _, _, tot_r_5m, tot_w_5m, _, _, n_5m = _window_stats(t.history, 300.0, now)

        # Exact average write op bytes across actual window op count (independent of sampling interval)
        if tot_wo_1m > 0:
            avg_op_bytes = tot_w_1m / float(tot_wo_1m)
            if latest and latest.d_write_ops > 0:
                avg_op_bytes = (avg_op_bytes * 0.7) + ((latest.d_write / latest.d_write_ops) * 0.3)
        else:
            avg_op_bytes = 0.0

        # Recent idle window (last 120 samples so stale idle history decays cleanly)
        recent_slice = list(t.history)[-120:]
        idle_recs = [r for r in recent_slice if r.user_idle]
        idle_dt = sum(r.dt for r in idle_recs)
        idle_w = sum(r.d_write for r in idle_recs)
        idle_nz = sum(1 for r in idle_recs if r.d_write > 0)
        idle_bps = (idle_w / idle_dt) if idle_dt > 0 else 0.0
        idle_duty = (idle_nz / len(idle_recs)) if idle_recs else 0.0
        still_writing_recently = cur_write_bps >= 4096 or avg_w_1m >= 8192

        duty_1m = (nz_1m / n_1m) if n_1m > 0 else 0.0
        recent_ratio_5m = tot_w_5m / max(1, tot_r_5m)
        recent_ratio_1m = tot_w_1m / max(1, tot_r_1m)
        session_ratio = t.session_write_bytes / max(1, t.session_read_bytes)
        write_read_ratio = max(recent_ratio_1m, recent_ratio_5m, session_ratio) if n_1m >= 5 else session_ratio

        sustained_bps = avg_w_5m if n_5m >= 45 else avg_w_1m
        projected_gb_day = (sustained_bps * 86400.0) / 1_000_000_000.0
        effective_now_or_1m = max(cur_write_bps, avg_w_1m)
        ssd_share_pct = (
            min(100.0, (cur_write_bps / share_denom) * 100.0)
            if (not t.is_system_kernel and share_denom >= 32 * 1024 and cur_write_bps > 0)
            else 0.0
        )

        # Detect pipe/cached-only logical writes in Standard mode when real physical disk writes are near 0
        pipe_or_cached_only = (
            t.io_source == "logical"
            and physical_write_bps is not None
            and n_1m >= 10
            and avg_w_1m >= 128 * 1024
            and physical_write_bps < 24 * 1024
        )

        is_allowlisted = t.name.lower() in allowlist_lower
        score = 0
        reasons: list[str] = []
        tags: list[str] = []
        is_ssd_eater = False

        if t.is_self:
            tags.append("SELF")
        if t.is_system_kernel:
            tags.append("KERNEL")
        if is_allowlisted:
            tags.append("ALLOWLISTED")
        if pipe_or_cached_only and not t.is_system_kernel and not t.is_self:
            tags.append("PIPE_OR_CACHED")

        if not t.is_system_kernel and not t.is_self and not is_allowlisted and not pipe_or_cached_only:
            # 1. Idle hammering detection (requires recent idle writes + still active)
            if (
                len(idle_recs) >= 10
                and still_writing_recently
                and (idle_bps >= 32 * 1024 or (idle_w >= 5 * 1024 * 1024 and idle_duty >= 0.45))
            ):
                if idle_bps >= 512 * 1024:
                    score += 50
                elif idle_bps >= 96 * 1024:
                    score += 40
                else:
                    score += 30
                tags.append("IDLE_HAMMER")
                reasons.append(
                    f"Writing {_fmt_rate(idle_bps)} while idle ({int(idle_duty * 100)}% of recent idle ticks)"
                )

            # 2. Continuous write-only / tiny-op log loop detection
            if n_1m >= 12 and duty_1m >= 0.70 and write_read_ratio >= 4.0 and avg_w_1m >= 24 * 1024:
                if wops_1m >= 8.0 and 0 < avg_op_bytes <= 16384:
                    score += 40
                    tags.append("LOG_LOOP")
                    reasons.append(
                        f"Tiny-op write loop ({wops_1m:.1f} writes/s, ~{_fmt_bytes(avg_op_bytes)}/op, {int(duty_1m * 100)}% active)"
                    )
                elif duty_1m >= 0.85 and write_read_ratio >= 8.0:
                    score += 32
                    tags.append("WRITE_LOOP")
                    reasons.append(
                        f"Continuous write-only pattern ({int(duty_1m * 100)}% ticks writing, {write_read_ratio:.0f}x writes vs reads)"
                    )
                else:
                    score += 22
                    tags.append("PERSISTENT_WRITER")
                    reasons.append(
                        f"Persistent background writes ({int(duty_1m * 100)}% of last {n_1m} samples)"
                    )

            # 3. High-writing SSD eater differentiation (visibly eating SSD bandwidth / TBW)
            visibly_eating_now = n_1m >= 5 and (cur_write_bps >= 4 * 1024 * 1024 or avg_w_1m >= 2 * 1024 * 1024)
            sustained_eater = n_1m >= 12 and (
                sustained_bps >= 1024 * 1024
                or (sustained_bps >= 512 * 1024 and ssd_share_pct >= 25.0)
            )
            if visibly_eating_now or sustained_eater:
                is_ssd_eater = True
                tags.append("SSD_EATER")
                if effective_now_or_1m >= 10 * 1024 * 1024:
                    score += 55
                    reasons.append(
                        f"Heavy SSD eater ({_fmt_rate(sustained_bps or cur_write_bps)} ≈ {projected_gb_day:.0f} GB/day)"
                    )
                elif effective_now_or_1m >= 2 * 1024 * 1024:
                    score += 45
                    reasons.append(
                        f"Visibly eating SSD ({_fmt_rate(sustained_bps or cur_write_bps)} ≈ {projected_gb_day:.0f} GB/day)"
                    )
                else:
                    score += 28
                    reasons.append(
                        f"Sustained SSD wear ({_fmt_rate(sustained_bps)} ≈ {projected_gb_day:.1f} GB/day)"
                    )
            elif n_1m >= 40 and sustained_bps >= 256 * 1024:
                score += 16
                tags.append("ELEVATED_WEAR")
                reasons.append(f"Elevated sustained writes ({_fmt_rate(sustained_bps)} ≈ {projected_gb_day:.1f} GB/day)")

            # 4. Session write accumulator
            if t.session_write_bytes >= 1024 * 1024 * 1024 and write_read_ratio >= 4.0:
                score += 15
            elif t.session_write_bytes >= 250 * 1024 * 1024 and write_read_ratio >= 4.0:
                score += 10

            # Informational spike tag
            if cur_write_bps >= 25 * 1024 * 1024 and n_1m < 5:
                tags.append("BURST")
                if not reasons:
                    reasons.append(f"Short write burst ({_fmt_rate(cur_write_bps)})")

        elif pipe_or_cached_only and not t.is_system_kernel and not t.is_self and not is_allowlisted:
            reasons.append(
                f"High logical I/O ({_fmt_rate(avg_w_1m)}) while physical SSD writes are near 0 — likely pipe/IPC or cached RAM"
            )

        score = min(100, score)
        if score >= 70:
            severity: Severity = "critical"
        elif score >= 45:
            severity = "warning"
        elif score >= 25 or is_ssd_eater:
            severity = "watch" if score < 45 else ("warning" if score < 70 else "critical")
        else:
            severity = "normal"

        event: BadActorEvent | None = None
        if severity in ("warning", "critical"):
            sev_rank = {"normal": 0, "watch": 1, "warning": 2, "critical": 3}
            escalated = sev_rank[severity] > sev_rank[t.last_event_severity]
            cooled_down = (now - t.last_event_ts) >= 300.0
            if t.last_event_ts == 0.0 or escalated or cooled_down:
                t.last_event_ts = now
                t.last_event_severity = severity
                event = BadActorEvent(
                    timestamp=now,
                    pid=t.pid,
                    name=t.name,
                    severity=severity,
                    score=score,
                    reasons=list(reasons),
                    write_bps=round(sustained_bps or cur_write_bps, 1),
                    projected_gb_day=round(projected_gb_day, 2),
                    exe_path=t.exe_path,
                )

        view = ProcessView(
            key=t.key,
            pid=t.pid,
            ppid=t.ppid,
            name=t.name,
            exe_path=t.exe_path,
            is_system_kernel=t.is_system_kernel,
            is_self=t.is_self,
            allowlisted=is_allowlisted,
            read_bps=round(cur_read_bps, 1),
            write_bps=round(cur_write_bps, 1),
            avg_write_bps_1m=round(avg_w_1m, 1),
            avg_write_bps_5m=round(avg_w_5m, 1),
            read_ops_sec=round(cur_rops, 1),
            write_ops_sec=round(cur_wops, 1),
            avg_write_op_bytes=round(avg_op_bytes, 1),
            session_read_bytes=t.session_read_bytes,
            session_write_bytes=t.session_write_bytes,
            idle_write_bytes=t.idle_write_bytes,
            projected_gb_day=round(projected_gb_day, 2),
            write_duty_cycle=round(duty_1m, 3),
            write_read_ratio=round(min(write_read_ratio, 9999.0), 1),
            memory_bytes=t.memory_bytes,
            threads=t.threads,
            score=score,
            severity=severity,
            reasons=reasons,
            tags=tags,
            uptime_tracked_s=round(now - t.first_seen, 1),
            io_source=t.io_source,
            logical_write_bps=round(cur_logical_bps, 1),
            ssd_share_pct=round(ssd_share_pct, 1),
            is_ssd_eater=is_ssd_eater,
            target_drives=list(t.target_drives),
            active_files=list(t.recent_write_files),
        )
        return view, event


def _fmt_bytes(b: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(b) < 1024.0:
            return f"{b:.1f} {unit}" if unit != "B" else f"{int(b)} B"
        b /= 1024.0
    return f"{b:.1f} PB"


def _fmt_rate(bps: float) -> str:
    return f"{_fmt_bytes(bps)}/s"
