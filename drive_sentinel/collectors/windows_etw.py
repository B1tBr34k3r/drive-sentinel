"""Pure-stdlib real-time Windows Kernel ETW consumer for DiskIo & FileIo events (x64)."""

from __future__ import annotations

from collections import OrderedDict, defaultdict
import ctypes
import ctypes.wintypes as wt
import struct
import threading
import time
import uuid

# ETW session & trace flags
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000
EVENT_TRACE_CONTROL_STOP = 1
WNODE_FLAG_TRACED_GUID = 0x00020000
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

# Kernel trace EnableFlags
EVENT_TRACE_FLAG_PROCESS = 0x00000001
EVENT_TRACE_FLAG_THREAD = 0x00000002
EVENT_TRACE_FLAG_DISK_IO = 0x00000100
EVENT_TRACE_FLAG_DISK_FILE_IO = 0x00000200
EVENT_TRACE_FLAG_DISK_IO_INIT = 0x00000400

EVENT_HEADER_FLAG_32_BIT_HEADER = 0x0020

# Classic Kernel ETW provider GUIDs (uppercase canonical UUID strings)
DISK_IO_GUID_BYTES = uuid.UUID("3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c").bytes_le
FILE_IO_GUID_BYTES = uuid.UUID("90cbdc39-4a3e-11d1-84f4-0000f80464e3").bytes_le
THREAD_GUID_BYTES = uuid.UUID("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c").bytes_le


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG),
        ("ProviderId", wt.ULONG),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("ClientContext", wt.ULONG),
        ("Flags", wt.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wt.ULONG),
        ("MinimumBuffers", wt.ULONG),
        ("MaximumBuffers", wt.ULONG),
        ("MaximumFileSize", wt.ULONG),
        ("LogFileMode", wt.ULONG),
        ("FlushTimer", wt.ULONG),
        ("EnableFlags", wt.ULONG),
        ("AgeLimit", ctypes.c_long),
        ("NumberOfBuffers", wt.ULONG),
        ("FreeBuffers", wt.ULONG),
        ("EventsLost", wt.ULONG),
        ("BuffersWritten", wt.ULONG),
        ("LogBuffersLost", wt.ULONG),
        ("RealTimeBuffersLost", wt.ULONG),
        ("LoggerThreadId", wt.HANDLE),
        ("LogFileNameOffset", wt.ULONG),
        ("LoggerNameOffset", wt.ULONG),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("LoggerId", wt.USHORT),
    ]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", wt.USHORT),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", wt.USHORT),
        ("Keyword", ctypes.c_uint64),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wt.USHORT),
        ("HeaderType", wt.USHORT),
        ("Flags", wt.USHORT),
        ("EventProperty", wt.USHORT),
        ("ThreadId", wt.ULONG),
        ("ProcessId", wt.ULONG),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_uint64),
        ("ActivityId", GUID),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", wt.USHORT),
        ("UserDataLength", wt.USHORT),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wt.USHORT),
        ("HeaderType", ctypes.c_ubyte),
        ("MarkerFlags", ctypes.c_ubyte),
        ("Type", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Version", wt.USHORT),
        ("ThreadId", wt.ULONG),
        ("ProcessId", wt.ULONG),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("KernelTime", wt.ULONG),
        ("UserTime", wt.ULONG),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER),
        ("InstanceId", wt.ULONG),
        ("ParentInstanceId", wt.ULONG),
        ("ParentGuid", GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", wt.ULONG),
        ("BufferContext", ETW_BUFFER_CONTEXT),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wt.WORD),
        ("wMonth", wt.WORD),
        ("wDayOfWeek", wt.WORD),
        ("wDay", wt.WORD),
        ("wHour", wt.WORD),
        ("wMinute", wt.WORD),
        ("wSecond", wt.WORD),
        ("wMilliseconds", wt.WORD),
    ]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", wt.LONG),
        ("StandardName", wt.WCHAR * 32),
        ("StandardDate", SYSTEMTIME),
        ("StandardBias", wt.LONG),
        ("DaylightName", wt.WCHAR * 32),
        ("DaylightDate", SYSTEMTIME),
        ("DaylightBias", wt.LONG),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wt.ULONG),
        ("Version", wt.ULONG),
        ("ProviderVersion", wt.ULONG),
        ("NumberOfProcessors", wt.ULONG),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", wt.ULONG),
        ("MaximumFileSize", wt.ULONG),
        ("LogFileMode", wt.ULONG),
        ("BuffersWritten", wt.ULONG),
        ("LogInstanceGuid", GUID),
        ("LoggerName", wt.LPWSTR),
        ("LogFileName", wt.LPWSTR),
        ("TimeZone", TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", wt.ULONG),
        ("BuffersLost", wt.ULONG),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wt.LPWSTR),
        ("LoggerName", wt.LPWSTR),
        ("CurrentTime", wt.c_int64 if hasattr(wt, "c_int64") else ctypes.c_int64),
        ("BuffersRead", wt.ULONG),
        ("ProcessTraceMode", wt.ULONG),
        ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wt.ULONG),
        ("Filled", wt.ULONG),
        ("EventsLost", wt.ULONG),
        ("EventRecordCallback", EVENT_RECORD_CALLBACK),
        ("IsKernelTrace", wt.ULONG),
        ("Context", ctypes.c_void_p),
    ]


def decode_utf16_null(buf: bytes) -> str:
    """Decode a null-terminated UTF-16LE byte slice cleanly."""
    if len(buf) < 2:
        return ""
    even_len = len(buf) & ~1
    text = buf[:even_len].decode("utf-16-le", "replace")
    nul = text.find("\x00")
    return text[:nul] if nul != -1 else text


def parse_diskio_payload(data: bytes, is_32bit: bool = False) -> tuple[int, int, int, int, int] | None:
    """Parse DiskIo_TypeGroup1 (Read=10, Write=11) into (disk_num, irp_flags, size, file_obj, irp, tid)."""
    if is_32bit:
        # 4*4 + 8 + 4 + 4 + 8 + (optional 4) = 40 or 44
        if len(data) < 40:
            return None
        disk_num, irp_flags, transfer_size, _res, _offset, file_obj, irp, _resp = struct.unpack_from(
            "<IIIIqIIQ", data, 0
        )
        tid = struct.unpack_from("<I", data, 40)[0] if len(data) >= 44 else 0
    else:
        # 4*4 + 8 + 8 + 8 + 8 + (optional 4) = 48 or 52
        if len(data) < 48:
            return None
        disk_num, irp_flags, transfer_size, _res, _offset, file_obj, irp, _resp = struct.unpack_from(
            "<IIIIqQQQ", data, 0
        )
        tid = struct.unpack_from("<I", data, 48)[0] if len(data) >= 52 else 0
    return disk_num, transfer_size, file_obj, irp, tid


def parse_diskio_init_payload(data: bytes, is_32bit: bool = False) -> tuple[int, int] | None:
    """Parse DiskIo_TypeGroup2 (ReadInit=12, WriteInit=13) into (irp, issuing_tid)."""
    if is_32bit:
        if len(data) < 8:
            return None
        return struct.unpack_from("<II", data, 0)
    if len(data) < 12:
        return None
    return struct.unpack_from("<QI", data, 0)


def parse_fileio_name_payload(data: bytes, is_32bit: bool = False) -> tuple[int, str] | None:
    """Parse FileIo_Name (0, 32, 35, 36) into (file_object, file_name)."""
    if is_32bit:
        if len(data) < 6:
            return None
        file_obj = struct.unpack_from("<I", data, 0)[0]
        return file_obj, decode_utf16_null(data[4:])
    if len(data) < 10:
        return None
    file_obj = struct.unpack_from("<Q", data, 0)[0]
    return file_obj, decode_utf16_null(data[8:])


def parse_thread_payload(data: bytes) -> tuple[int, int] | None:
    """Parse Thread_TypeGroup1 (Start=1, End=2, DCStart=3, DCEnd=4) into (pid, tid)."""
    if len(data) < 8:
        return None
    pid, tid = struct.unpack_from("<II", data, 0)
    return pid, tid


def normalize_nt_device_path(nt_path: str, volume_map: dict[str, str]) -> str:
    """Map \\Device\\HarddiskVolumeX\\... to C:\\... using cached DOS device prefixes."""
    if not nt_path:
        return ""
    lower = nt_path.lower()
    for dev_prefix, dos_drive in volume_map.items():
        if lower.startswith(dev_prefix):
            rest = nt_path[len(dev_prefix) :]
            if not rest or rest.startswith("\\"):
                return dos_drive + rest
    return nt_path


class WindowsKernelDiskETW:
    """In-memory real-time ETW DiskIo + FileIo accumulator (requires Admin privileges)."""

    SESSION_NAME = "DriveSentinelDiskETW"
    SESSION_GUID = uuid.UUID("7f3d4b82-9a51-4e6c-b123-0d9c8e7a6543")

    def __init__(self, volume_map: dict[str, str] | None = None, disk_to_drive: dict[int, str] | None = None) -> None:
        self._advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._bind_api()

        self._lock = threading.Lock()
        self._volume_map: dict[str, str] = dict(volume_map or {})
        self._disk_to_drive: dict[int, str] = dict(disk_to_drive or {})

        self._tid_to_pid: dict[int, int] = {}
        self._irp_to_tid: OrderedDict[int, int] = OrderedDict()
        self._file_names: OrderedDict[int, str] = OrderedDict()

        # Cumulative per-PID physical disk telemetry
        self._pid_stats: dict[int, list[int]] = {}  # pid -> [r_bytes, w_bytes, r_ops, w_ops]
        self._pid_disk_writes: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        # pid -> OrderedDict[path, (total_bytes, last_write_ts)]
        self._pid_files: dict[int, OrderedDict[str, list[float]]] = defaultdict(OrderedDict)

        self._session_handle = ctypes.c_uint64(0)
        self._trace_handle = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)
        self._thread: threading.Thread | None = None
        self._callback_ref = EVENT_RECORD_CALLBACK(self._on_event)
        self._props_buf: ctypes.Array[ctypes.c_ubyte] | None = None
        self._running = False
        self.active = False
        self.last_error = ""
        self.events_seen = 0
        self.disk_events_seen = 0

    def _bind_api(self) -> None:
        self._advapi.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wt.LPCWSTR, ctypes.c_void_p]
        self._advapi.StartTraceW.restype = wt.ULONG
        self._advapi.ControlTraceW.argtypes = [ctypes.c_uint64, wt.LPCWSTR, ctypes.c_void_p, wt.ULONG]
        self._advapi.ControlTraceW.restype = wt.ULONG
        self._advapi.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
        self._advapi.OpenTraceW.restype = ctypes.c_uint64
        self._advapi.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            wt.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self._advapi.ProcessTrace.restype = wt.ULONG
        self._advapi.CloseTrace.argtypes = [ctypes.c_uint64]
        self._advapi.CloseTrace.restype = wt.ULONG

        self._k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        self._k32.OpenThread.restype = wt.HANDLE
        self._k32.GetProcessIdOfThread.argtypes = [wt.HANDLE]
        self._k32.GetProcessIdOfThread.restype = wt.DWORD
        self._k32.CloseHandle.argtypes = [wt.HANDLE]
        self._k32.CloseHandle.restype = wt.BOOL

    def update_maps(
        self,
        tid_to_pid: dict[int, int] | None = None,
        volume_map: dict[str, str] | None = None,
        disk_to_drive: dict[int, str] | None = None,
        active_pids: set[int] | None = None,
    ) -> None:
        with self._lock:
            if tid_to_pid:
                self._tid_to_pid.update(tid_to_pid)
                if len(self._tid_to_pid) > 16384:
                    self._tid_to_pid = dict(tid_to_pid)
            if volume_map:
                self._volume_map = dict(volume_map)
            if disk_to_drive:
                self._disk_to_drive = dict(disk_to_drive)
            if active_pids is not None:
                dead = [p for p in self._pid_stats if p not in active_pids]
                for p in dead:
                    self._pid_stats.pop(p, None)
                    self._pid_disk_writes.pop(p, None)
                    self._pid_files.pop(p, None)

    def _build_props(self) -> ctypes.Array[ctypes.c_ubyte]:
        buf_sz = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 1024
        pbuf = (ctypes.c_ubyte * buf_sz)()
        props = EVENT_TRACE_PROPERTIES.from_buffer(pbuf)
        props.Wnode.BufferSize = buf_sz
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.Wnode.Guid = GUID.from_buffer_copy(self.SESSION_GUID.bytes_le)
        props.Wnode.ClientContext = 1  # QPC
        props.BufferSize = 64
        props.MinimumBuffers = 8
        props.MaximumBuffers = 64
        props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE
        props.FlushTimer = 1
        props.EnableFlags = (
            EVENT_TRACE_FLAG_DISK_IO
            | EVENT_TRACE_FLAG_DISK_IO_INIT
            | EVENT_TRACE_FLAG_DISK_FILE_IO
            | EVENT_TRACE_FLAG_THREAD
        )
        return pbuf

    def start(self) -> bool:
        if self._running:
            return self.active

        # Stop any leftover session from a previous crash
        stop_buf = self._build_props()
        self._advapi.ControlTraceW(0, self.SESSION_NAME, ctypes.byref(stop_buf), EVENT_TRACE_CONTROL_STOP)

        self._props_buf = self._build_props()
        th = ctypes.c_uint64(0)
        rc = self._advapi.StartTraceW(ctypes.byref(th), self.SESSION_NAME, ctypes.byref(self._props_buf))
        if rc != 0:
            self.last_error = f"StartTraceW failed ({rc})"
            self.active = False
            return False

        self._session_handle = th
        logf = EVENT_TRACE_LOGFILEW()
        logf.LoggerName = self.SESSION_NAME
        logf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logf.EventRecordCallback = self._callback_ref

        cth = self._advapi.OpenTraceW(ctypes.byref(logf))
        if cth == INVALID_PROCESSTRACE_HANDLE:
            self._advapi.ControlTraceW(th, self.SESSION_NAME, ctypes.byref(self._props_buf), EVENT_TRACE_CONTROL_STOP)
            self.last_error = f"OpenTraceW failed ({ctypes.get_last_error()})"
            self.active = False
            return False

        self._trace_handle = ctypes.c_uint64(cth)
        self._running = True
        self.active = True
        self._thread = threading.Thread(target=self._run_trace, name="DriveSentinelETW", daemon=True)
        self._thread.start()
        return True

    def _run_trace(self) -> None:
        try:
            handles = (ctypes.c_uint64 * 1)(self._trace_handle.value)
            rc = self._advapi.ProcessTrace(handles, 1, None, None)
            if rc != 0 and self._running:
                self.last_error = f"ProcessTrace ended ({rc})"
        except Exception as exc:
            self.last_error = repr(exc)
        finally:
            self.active = False

    def stop(self) -> None:
        self._running = False
        self.active = False
        if self._props_buf is not None:
            self._advapi.ControlTraceW(
                self._session_handle.value, self.SESSION_NAME, ctypes.byref(self._props_buf), EVENT_TRACE_CONTROL_STOP
            )
        if self._trace_handle.value != INVALID_PROCESSTRACE_HANDLE:
            self._advapi.CloseTrace(self._trace_handle.value)
            self._trace_handle = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _lookup_tid_os(self, tid: int) -> int | None:
        THREAD_QUERY_LIMITED_INFORMATION = 0x0800
        ht = self._k32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        if not ht:
            return None
        try:
            pid = int(self._k32.GetProcessIdOfThread(ht))
            return pid if pid > 0 else None
        finally:
            self._k32.CloseHandle(ht)

    def _on_event(self, rec_ptr: ctypes.POINTER[EVENT_RECORD]) -> None:  # type: ignore[type-arg]
        try:
            rec = rec_ptr.contents
            hdr = rec.EventHeader
            ulen = int(rec.UserDataLength)
            if not rec.UserData or ulen <= 0:
                return

            prov_bytes = ctypes.string_at(ctypes.byref(hdr.ProviderId), 16)
            opcode = int(hdr.EventDescriptor.Opcode)
            is_32bit = bool(hdr.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER)
            data = ctypes.string_at(rec.UserData, ulen)

            if prov_bytes == FILE_IO_GUID_BYTES:
                if opcode in (0, 32, 35, 36):
                    parsed = parse_fileio_name_payload(data, is_32bit=is_32bit)
                    if parsed:
                        fobj, raw_path = parsed
                        if fobj and raw_path:
                            with self._lock:
                                self.events_seen += 1
                                norm = normalize_nt_device_path(raw_path, self._volume_map)
                                self._file_names[fobj] = norm
                                self._file_names.move_to_end(fobj)
                                if len(self._file_names) > 20000:
                                    self._file_names.popitem(last=False)
                return

            if prov_bytes == THREAD_GUID_BYTES:
                if opcode in (1, 3):  # Start / DCStart
                    tp = parse_thread_payload(data)
                    if tp:
                        pid, tid = tp
                        with self._lock:
                            self.events_seen += 1
                            self._tid_to_pid[tid] = pid
                elif opcode in (2, 4):  # End / DCEnd
                    tp = parse_thread_payload(data)
                    if tp:
                        _, tid = tp
                        with self._lock:
                            self.events_seen += 1
                            self._tid_to_pid.pop(tid, None)
                return

            if prov_bytes == DISK_IO_GUID_BYTES:
                if opcode in (12, 13):  # ReadInit / WriteInit
                    init_p = parse_diskio_init_payload(data, is_32bit=is_32bit)
                    if init_p:
                        irp, tid = init_p
                        if irp and tid:
                            with self._lock:
                                self._irp_to_tid[irp] = tid
                                self._irp_to_tid.move_to_end(irp)
                                if len(self._irp_to_tid) > 8192:
                                    self._irp_to_tid.popitem(last=False)
                    return

                if opcode not in (10, 11):  # 10=Read, 11=Write
                    return

                parsed_dio = parse_diskio_payload(data, is_32bit=is_32bit)
                if not parsed_dio:
                    return
                disk_num, size, file_obj, irp, issuing_tid = parsed_dio
                if size <= 0:
                    return

                if not issuing_tid and irp:
                    with self._lock:
                        issuing_tid = self._irp_to_tid.pop(irp, 0)
                elif irp:
                    with self._lock:
                        self._irp_to_tid.pop(irp, None)

                pid: int | None = None
                if issuing_tid:
                    with self._lock:
                        pid = self._tid_to_pid.get(issuing_tid)
                    if pid is None:
                        pid = self._lookup_tid_os(issuing_tid)
                        if pid is not None:
                            with self._lock:
                                self._tid_to_pid[issuing_tid] = pid

                if pid is None:
                    hdr_pid = int(hdr.ProcessId)
                    if hdr_pid != 0xFFFFFFFF:
                        pid = hdr_pid
                    else:
                        # System / kernel background flush without issuing thread (e.g. Modified Page Writer)
                        pid = 4

                now = time.time()
                with self._lock:
                    self.events_seen += 1
                    self.disk_events_seen += 1
                    stats = self._pid_stats.get(pid)
                    if stats is None:
                        stats = [0, 0, 0, 0]
                        self._pid_stats[pid] = stats
                    if opcode == 10:
                        stats[0] += size
                        stats[2] += 1
                    else:
                        stats[1] += size
                        stats[3] += 1
                        self._pid_disk_writes[pid][disk_num] += size
                        fpath = self._file_names.get(file_obj, "")
                        if fpath:
                            pfiles = self._pid_files[pid]
                            entry = pfiles.get(fpath)
                            if entry is None:
                                pfiles[fpath] = [float(size), now]
                            else:
                                entry[0] += float(size)
                                entry[1] = now
                            pfiles.move_to_end(fpath)
                            if len(pfiles) > 24:
                                pfiles.popitem(last=False)
        except Exception:
            # Never raise inside native ETW callback
            pass

    def snapshot_counters(self) -> tuple[dict[int, tuple[int, int, int, int]], dict[int, list[str]], dict[int, list[str]]]:
        """Return (pid -> (r_b, w_b, r_ops, w_ops), pid -> top_drives, pid -> recent_write_files)."""
        now = time.time()
        with self._lock:
            counters = {pid: (s[0], s[1], s[2], s[3]) for pid, s in self._pid_stats.items()}
            drives_out: dict[int, list[str]] = {}
            for pid, dmap in self._pid_disk_writes.items():
                ordered = sorted(dmap.items(), key=lambda kv: -kv[1])[:3]
                drives_out[pid] = [self._disk_to_drive.get(dn, f"Disk {dn}") for dn, _ in ordered]
            files_out: dict[int, list[str]] = {}
            for pid, fmap in self._pid_files.items():
                recent = [
                    (path, meta[0], meta[1])
                    for path, meta in fmap.items()
                    if (now - meta[1]) <= 120.0
                ]
                recent.sort(key=lambda item: (-item[2], -item[1]))
                files_out[pid] = [item[0] for item in recent[:6]]
        return counters, drives_out, files_out

    def get_pid_recent_files(self, pid: int) -> list[tuple[str, int, float]]:
        """Return [(path, bytes_written, last_ts)] for a specific PID."""
        with self._lock:
            fmap = self._pid_files.get(pid)
            if not fmap:
                return []
            items = [(path, int(meta[0]), float(meta[1])) for path, meta in fmap.items()]
        items.sort(key=lambda x: (-x[2], -x[1]))
        return items
