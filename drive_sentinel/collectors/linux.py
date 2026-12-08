"""Pure-stdlib Linux collector using /proc and statvfs."""

from __future__ import annotations

import os
import shutil
import subprocess
import time

from ..models import DriveInfo, ProcessInspection, RawProcessIO
from .base import BaseCollector, measure_file_deltas

PSEUDO_FS_TYPES = {
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "pstore",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "overlay",
    "squashfs",
    "autofs",
    "efivarfs",
    "bpf",
    "ramfs",
    "rpc_pipefs",
    "nsfs",
}


class LinuxCollector(BaseCollector):
    """Linux collector reading /proc/<pid>/*, /proc/mounts, and /proc/diskstats."""

    platform_name = "Linux"

    def __init__(self, proc_root: str = "/proc") -> None:
        self._proc = proc_root
        self._page_size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
        self._meta_cache: dict[tuple[int, int], tuple[str, str]] = {}
        self._diskstats_prev: tuple[float, dict[str, tuple[int, int]]] | None = None
        self._xprintidle_path = shutil.which("xprintidle")
        self._loginctl_path = shutil.which("loginctl")

    def is_elevated(self) -> bool:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    def get_user_idle_seconds(self) -> float | None:
        if self._xprintidle_path:
            try:
                res = subprocess.run(
                    [self._xprintidle_path],
                    capture_output=True,
                    text=True,
                    timeout=0.5,
                    check=False,
                )
                if res.returncode == 0 and res.stdout.strip().isdigit():
                    return round(int(res.stdout.strip()) / 1000.0, 1)
            except Exception:
                pass

        if self._loginctl_path:
            try:
                res = subprocess.run(
                    [
                        self._loginctl_path,
                        "show-session",
                        "auto",
                        "-p",
                        "IdleHint",
                        "-p",
                        "IdleSinceHintMonotonic",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=0.6,
                    check=False,
                )
                if res.returncode == 0:
                    kv = dict(
                        line.split("=", 1)
                        for line in res.stdout.splitlines()
                        if "=" in line
                    )
                    if kv.get("IdleHint") == "no":
                        return 0.0
                    since_us = int(kv.get("IdleSinceHintMonotonic", "0") or "0")
                    if kv.get("IdleHint") == "yes" and since_us > 0:
                        now_us = int(time.monotonic() * 1_000_000)
                        return max(0.0, round((now_us - since_us) / 1_000_000.0, 1))
            except Exception:
                pass
        return None

    def _read_text(self, path: str) -> str | None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def _parse_stat(self, pid_dir: str) -> tuple[str, int, int, int, int] | None:
        raw = self._read_text(os.path.join(pid_dir, "stat"))
        if not raw:
            return None
        lp = raw.find("(")
        rp = raw.rfind(")")
        if lp == -1 or rp == -1 or rp <= lp:
            return None
        name = raw[lp + 1 : rp]
        rest = raw[rp + 2 :].split()
        if len(rest) < 22:
            return None
        try:
            ppid = int(rest[1])
            threads = int(rest[17])
            starttime = int(rest[19])
            rss_bytes = int(rest[21]) * self._page_size
            return name, ppid, threads, starttime, rss_bytes
        except ValueError:
            return None

    def _parse_io(self, pid_dir: str) -> tuple[int, int, int, int] | None:
        raw = self._read_text(os.path.join(pid_dir, "io"))
        if raw is None:
            return None
        vals: dict[str, int] = {}
        for line in raw.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            try:
                vals[k.strip()] = int(v.strip())
            except ValueError:
                pass
        return (
            vals.get("read_bytes", 0),
            vals.get("write_bytes", 0),
            vals.get("syscr", 0),
            vals.get("syscw", 0),
        )

    def _query_meta(self, pid: int, create_time: int, pid_dir: str) -> tuple[str, str]:
        key = (pid, create_time)
        cached = self._meta_cache.get(key)
        if cached is not None:
            return cached

        exe_path = ""
        try:
            exe_path = os.readlink(os.path.join(pid_dir, "exe"))
        except OSError:
            pass

        cmdline = ""
        try:
            with open(os.path.join(pid_dir, "cmdline"), "rb") as f:
                raw = f.read(8192)
            if raw:
                cmdline = " ".join(p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p)
        except OSError:
            pass

        self._meta_cache[key] = (exe_path, cmdline)
        return exe_path, cmdline

    def sample_processes(self) -> tuple[list[RawProcessIO], int]:
        out: list[RawProcessIO] = []
        unreadable = 0
        active_keys: set[tuple[int, int]] = set()

        try:
            entries = os.listdir(self._proc)
        except OSError:
            return [], 0

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            pid_dir = os.path.join(self._proc, entry)
            stat = self._parse_stat(pid_dir)
            if stat is None:
                continue
            name, ppid, threads, starttime, rss_bytes = stat
            io = self._parse_io(pid_dir)
            if io is None:
                unreadable += 1
                read_b = write_b = read_ops = write_ops = 0
            else:
                read_b, write_b, read_ops, write_ops = io

            active_keys.add((pid, starttime))
            exe_path, cmdline = self._query_meta(pid, starttime, pid_dir)
            is_kernel = (ppid == 2 or pid == 2) and not exe_path and not cmdline

            out.append(
                RawProcessIO(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    create_time=starttime,
                    read_bytes=read_b,
                    write_bytes=write_b,
                    read_ops=read_ops,
                    write_ops=write_ops,
                    threads=threads,
                    memory_bytes=rss_bytes,
                    exe_path=exe_path,
                    cmdline=cmdline,
                    is_system_kernel=is_kernel,
                )
            )

        if len(self._meta_cache) > len(active_keys) + 64:
            self._meta_cache = {k: v for k, v in self._meta_cache.items() if k in active_keys}

        return out, unreadable

    def _sample_diskstats_rates(self) -> dict[str, tuple[float, float]]:
        raw = self._read_text(os.path.join(self._proc, "diskstats"))
        if not raw:
            return {}
        now = time.monotonic()
        current: dict[str, tuple[int, int]] = {}
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 10:
                continue
            dev = parts[2]
            if dev.startswith(("loop", "ram", "zram")):
                continue
            try:
                sectors_read = int(parts[5])
                sectors_written = int(parts[9])
                current[dev] = (sectors_read * 512, sectors_written * 512)
            except ValueError:
                continue

        rates: dict[str, tuple[float, float]] = {}
        if self._diskstats_prev is not None:
            prev_t, prev_map = self._diskstats_prev
            dt = max(0.1, now - prev_t)
            for dev, (rb, wb) in current.items():
                if dev in prev_map:
                    prb, pwb = prev_map[dev]
                    rates[dev] = (max(0.0, (rb - prb) / dt), max(0.0, (wb - pwb) / dt))
        self._diskstats_prev = (now, current)
        return rates

    def sample_drives(self) -> list[DriveInfo]:
        raw = self._read_text(os.path.join(self._proc, "mounts"))
        if not raw:
            return []
        dev_rates = self._sample_diskstats_rates()
        drives: list[DriveInfo] = []
        seen_mounts: set[str] = set()

        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            device, mount, fstype = parts[0], parts[1], parts[2]
            if fstype in PSEUDO_FS_TYPES or mount.startswith(("/proc", "/sys", "/dev", "/run", "/snap")):
                continue
            if mount in seen_mounts:
                continue
            seen_mounts.add(mount)
            try:
                st = os.statvfs(mount)
            except OSError:
                continue
            total_b = st.f_frsize * st.f_blocks
            if total_b <= 0:
                continue
            free_b = st.f_frsize * st.f_bavail
            used_b = max(0, total_b - (st.f_frsize * st.f_bfree))
            dev_name = os.path.basename(device)
            rbps, wbps = dev_rates.get(dev_name, (0.0, 0.0))
            drives.append(
                DriveInfo(
                    mount=mount,
                    label=device,
                    filesystem=fstype,
                    total_bytes=total_b,
                    free_bytes=free_b,
                    used_bytes=used_b,
                    read_bps=rbps,
                    write_bps=wbps,
                )
            )
        return drives

    def inspect_process(self, pid: int, name_hint: str = "") -> ProcessInspection:
        pid_dir = os.path.join(self._proc, str(pid))
        elevated = self.is_elevated()
        stat = self._parse_stat(pid_dir)
        if stat is None:
            return ProcessInspection(
                pid=pid,
                name=name_hint or f"PID {pid}",
                exe_path="",
                cmdline="",
                ppid=0,
                parent_name="",
                elevated=elevated,
                needs_elevation=False,
                message="Process has already exited.",
                files=[],
            )

        name, ppid, _, starttime, _ = stat
        exe_path, cmdline = self._query_meta(pid, starttime, pid_dir)
        parent_stat = self._parse_stat(os.path.join(self._proc, str(ppid)))
        parent_name = parent_stat[0] if parent_stat else ""

        candidates: list[tuple[str, str]] = []
        needs_elevation = False
        fd_dir = os.path.join(pid_dir, "fd")
        fdinfo_dir = os.path.join(pid_dir, "fdinfo")
        try:
            fds = os.listdir(fd_dir)
        except PermissionError:
            fds = []
            needs_elevation = True
        except OSError:
            fds = []

        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if not target.startswith("/") or target.startswith(("/dev/", "/proc/", "/sys/")):
                continue
            if target.endswith(" (deleted)"):
                target = target[: -len(" (deleted)")]
            mode = "unknown"
            fdinfo_raw = self._read_text(os.path.join(fdinfo_dir, fd))
            if fdinfo_raw:
                for line in fdinfo_raw.splitlines():
                    if line.startswith("flags:"):
                        try:
                            flags = int(line.split(":", 1)[1].strip(), 8)
                            acc = flags & 3
                            if acc == 0:
                                mode = "read"
                            elif acc == 1:
                                mode = "write"
                            elif acc == 2:
                                mode = "read_write"
                        except ValueError:
                            pass
                        break
            candidates.append((target, mode))

        findings = measure_file_deltas(candidates, interval_s=0.55)
        if needs_elevation and not elevated:
            msg = "Permission denied reading /proc/<pid>/fd. Run Drive Sentinel with sudo to inspect root/daemon files."
        elif not findings:
            msg = "No open disk files detected at inspection time."
        else:
            changed = sum(1 for f in findings if f.mtime_changed or f.delta_bytes != 0)
            msg = f"Inspected {len(findings)} open disk files ({changed} actively modified during check)."

        return ProcessInspection(
            pid=pid,
            name=name,
            exe_path=exe_path,
            cmdline=cmdline,
            ppid=ppid,
            parent_name=parent_name,
            elevated=elevated,
            needs_elevation=needs_elevation,
            message=msg,
            files=findings,
        )

    def try_elevate(self, port: int) -> tuple[bool, str]:
        return (
            False,
            f"Linux elevation via browser isn't automatic. Run: sudo {os.sys.executable} {os.path.abspath(os.sys.argv[0])} --port {port}",
        )
