"""Pure-stdlib macOS collector using libproc (ctypes) and IOKit/statvfs."""

from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys

from ..models import DriveInfo, ProcessInspection, RawProcessIO
from .base import BaseCollector, measure_file_deltas

PROC_PIDTBSDINFO = 3
RUSAGE_INFO_V2 = 2
MAXCOMLEN = 16


class ProcBSDInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * MAXCOMLEN),
        ("pbi_name", ctypes.c_char * (2 * MAXCOMLEN)),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


class RUsageInfoV2(ctypes.Structure):
    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_child_instructions", ctypes.c_uint64),
        ("ri_child_cycles", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
    ]


class MacOSCollector(BaseCollector):
    """macOS collector backed by libSystem.B.dylib libproc."""

    platform_name = "macOS"

    def __init__(self) -> None:
        self._lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        self._lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._lib.proc_listallpids.restype = ctypes.c_int

        self._lib.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        self._lib.proc_pidinfo.restype = ctypes.c_int

        self._lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        self._lib.proc_pid_rusage.restype = ctypes.c_int

        self._lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        self._lib.proc_pidpath.restype = ctypes.c_int

        self._path_cache: dict[tuple[int, int], str] = {}

    def is_elevated(self) -> bool:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    def get_user_idle_seconds(self) -> float | None:
        try:
            res = subprocess.run(
                ["ioreg", "-c", "IOHIDSystem", "-r", "-d", "1"],
                capture_output=True,
                text=True,
                timeout=0.6,
                check=False,
            )
            m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', res.stdout)
            if m:
                return round(int(m.group(1)) / 1_000_000_000.0, 1)
        except Exception:
            pass
        return None

    def _list_pids(self) -> list[int]:
        count = self._lib.proc_listallpids(None, 0)
        if count <= 0:
            return []
        cap = max(count + 128, 1024)
        buf = (ctypes.c_int * cap)()
        bytes_ret = self._lib.proc_listallpids(buf, ctypes.sizeof(buf))
        if bytes_ret <= 0:
            return []
        n = bytes_ret // ctypes.sizeof(ctypes.c_int)
        return [int(buf[i]) for i in range(n) if buf[i] > 0]

    def sample_processes(self) -> tuple[list[RawProcessIO], int]:
        pids = self._list_pids()
        out: list[RawProcessIO] = []
        unreadable = 0
        active_keys: set[tuple[int, int]] = set()

        bsd = ProcBSDInfo()
        rusage = RUsageInfoV2()
        path_buf = ctypes.create_string_buffer(4096)

        for pid in pids:
            if self._lib.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), ctypes.sizeof(bsd)) <= 0:
                continue
            name_raw = bsd.pbi_name or bsd.pbi_comm
            name = name_raw.decode("utf-8", "replace").rstrip("\x00") or f"PID {pid}"
            create_time = int(bsd.pbi_start_tvsec)
            active_keys.add((pid, create_time))

            exe_path = self._path_cache.get((pid, create_time), "")
            if not exe_path:
                n = self._lib.proc_pidpath(pid, path_buf, 4096)
                if n > 0:
                    exe_path = path_buf.value.decode("utf-8", "replace")
                self._path_cache[(pid, create_time)] = exe_path

            rc = self._lib.proc_pid_rusage(pid, RUSAGE_INFO_V2, ctypes.byref(rusage))
            if rc != 0:
                unreadable += 1
                rb = wb = mem = 0
            else:
                rb = int(rusage.ri_diskio_bytesread)
                wb = int(rusage.ri_diskio_byteswritten)
                mem = int(rusage.ri_phys_footprint or rusage.ri_resident_size)

            out.append(
                RawProcessIO(
                    pid=pid,
                    ppid=int(bsd.pbi_ppid),
                    name=name,
                    create_time=create_time,
                    read_bytes=rb,
                    write_bytes=wb,
                    read_ops=0,
                    write_ops=0,
                    threads=0,
                    memory_bytes=mem,
                    exe_path=exe_path,
                    cmdline="",
                    is_system_kernel=(pid in (0, 1)),
                )
            )

        if len(self._path_cache) > len(active_keys) + 64:
            self._path_cache = {k: v for k, v in self._path_cache.items() if k in active_keys}

        return out, unreadable

    def sample_drives(self) -> list[DriveInfo]:
        drives: list[DriveInfo] = []
        try:
            res = subprocess.run(["df", "-kP"], capture_output=True, text=True, timeout=1.0, check=False)
            for line in res.stdout.splitlines()[1:]:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                fs, _, _, _, _, mount = parts
                if not fs.startswith("/dev/"):
                    continue
                try:
                    st = os.statvfs(mount)
                    total_b = st.f_frsize * st.f_blocks
                    free_b = st.f_frsize * st.f_bavail
                    used_b = max(0, total_b - (st.f_frsize * st.f_bfree))
                    drives.append(
                        DriveInfo(
                            mount=mount,
                            label=os.path.basename(fs),
                            filesystem="APFS/HFS+",
                            total_bytes=total_b,
                            free_bytes=free_b,
                            used_bytes=used_b,
                        )
                    )
                except OSError:
                    continue
        except Exception:
            pass
        return drives

    def inspect_process(self, pid: int, name_hint: str = "") -> ProcessInspection:
        elevated = self.is_elevated()
        bsd = ProcBSDInfo()
        if self._lib.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), ctypes.sizeof(bsd)) <= 0:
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
        name = (bsd.pbi_name or bsd.pbi_comm).decode("utf-8", "replace").rstrip("\x00")
        pbuf = ctypes.create_string_buffer(4096)
        n = self._lib.proc_pidpath(pid, pbuf, 4096)
        exe_path = pbuf.value.decode("utf-8", "replace") if n > 0 else ""

        candidates: list[tuple[str, str]] = []
        needs_elevation = False
        try:
            res = subprocess.run(
                ["lsof", "-n", "-P", "-p", str(pid), "-F", "fan"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if res.returncode != 0 and not res.stdout.strip() and not elevated:
                needs_elevation = True
            cur_access = "unknown"
            for line in res.stdout.splitlines():
                if line.startswith("a"):
                    code = line[1:]
                    if "w" in code:
                        cur_access = "write"
                    elif "u" in code:
                        cur_access = "read_write"
                    elif "r" in code:
                        cur_access = "read"
                elif line.startswith("n"):
                    path = line[1:]
                    if path.startswith("/") and not path.startswith("/dev/"):
                        candidates.append((path, cur_access))
        except Exception:
            pass

        findings = measure_file_deltas(candidates, interval_s=0.55)
        msg = (
            "Run with sudo to inspect system daemon files."
            if needs_elevation and not elevated
            else f"Inspected {len(findings)} open disk files."
        )
        return ProcessInspection(
            pid=pid,
            name=name,
            exe_path=exe_path,
            cmdline="",
            ppid=int(bsd.pbi_ppid),
            parent_name="",
            elevated=elevated,
            needs_elevation=needs_elevation,
            message=msg,
            files=findings,
        )

    def try_elevate(self, port: int) -> tuple[bool, str]:
        return (
            False,
            f"Run in Terminal with sudo: sudo {sys.executable} {os.path.abspath(sys.argv[0])} --port {port}",
        )
