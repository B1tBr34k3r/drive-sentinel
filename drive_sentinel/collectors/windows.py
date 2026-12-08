"""Pure-stdlib x64 Windows collector: NtQuerySystemInformation, PDH PhysicalDisk, Storage IOCTLs & Kernel ETW."""

from __future__ import annotations

import concurrent.futures
import ctypes
import ctypes.wintypes as wt
import os
import sys
import time

from ..models import DriveInfo, OpenFileFinding, ProcessInspection, RawProcessIO
from .base import BaseCollector, is_log_like_path, measure_file_deltas
from .windows_etw import WindowsKernelDiskETW

STATUS_SUCCESS = 0
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_BUFFER_TOO_SMALL = 0xC0000023
STATUS_ACCESS_DENIED = 0xC0000022

SYSTEM_PROCESS_INFORMATION_CLASS = 5
SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS = 64
PROCESS_HANDLE_INFORMATION_CLASS = 51
PROCESS_COMMAND_LINE_INFORMATION_CLASS = 60

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_DUP_HANDLE = 0x0040
DUPLICATE_SAME_ACCESS = 0x0002
FILE_TYPE_DISK = 1
ERROR_ACCESS_DENIED = 5
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

DRIVE_FIXED = 3
DRIVE_REMOVABLE = 2
DRIVE_RAMDISK = 6

IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
PDH_FMT_DOUBLE = 0x00000200

FILE_WRITE_ACCESS_MASK = 0x0002 | 0x0004 | 0x40000000 | 0x10000000
FILE_READ_ACCESS_MASK = 0x0001 | 0x80000000

BUS_TYPES = {
    1: "SCSI",
    2: "ATAPI",
    3: "ATA",
    7: "USB",
    8: "RAID",
    10: "SAS",
    11: "SATA",
    14: "Virtual",
    17: "NVMe",
    18: "SCM",
}


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wt.USHORT),
        ("MaximumLength", wt.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class CLIENT_ID(ctypes.Structure):
    _fields_ = [
        ("UniqueProcess", ctypes.c_size_t),
        ("UniqueThread", ctypes.c_size_t),
    ]


class SYSTEM_THREAD_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("KernelTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("CreateTime", ctypes.c_int64),
        ("WaitTime", wt.ULONG),
        ("StartAddress", ctypes.c_void_p),
        ("ClientId", CLIENT_ID),
        ("Priority", ctypes.c_long),
        ("BasePriority", ctypes.c_long),
        ("ContextSwitches", wt.ULONG),
        ("ThreadState", wt.ULONG),
        ("WaitReason", wt.ULONG),
    ]


class SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wt.ULONG),
        ("NumberOfThreads", wt.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_int64),
        ("HardFaultCount", wt.ULONG),
        ("NumberOfThreadsHighWatermark", wt.ULONG),
        ("CycleTime", ctypes.c_uint64),
        ("CreateTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("KernelTime", ctypes.c_int64),
        ("ImageName", UNICODE_STRING),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_size_t),
        ("InheritedFromUniqueProcessId", ctypes.c_size_t),
        ("HandleCount", wt.ULONG),
        ("SessionId", wt.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wt.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_int64),
        ("WriteOperationCount", ctypes.c_int64),
        ("OtherOperationCount", ctypes.c_int64),
        ("ReadTransferCount", ctypes.c_int64),
        ("WriteTransferCount", ctypes.c_int64),
        ("OtherTransferCount", ctypes.c_int64),
    ]


class PROCESS_HANDLE_TABLE_ENTRY_INFO(ctypes.Structure):
    _fields_ = [
        ("HandleValue", ctypes.c_void_p),
        ("HandleCount", ctypes.c_size_t),
        ("PointerCount", ctypes.c_size_t),
        ("GrantedAccess", wt.ULONG),
        ("ObjectTypeIndex", wt.ULONG),
        ("HandleAttributes", wt.ULONG),
        ("Reserved", wt.ULONG),
    ]


class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_size_t),
        ("HandleValue", ctypes.c_size_t),
        ("GrantedAccess", wt.ULONG),
        ("CreatorBackTraceIndex", wt.USHORT),
        ("ObjectTypeIndex", wt.USHORT),
        ("HandleAttributes", wt.ULONG),
        ("Reserved", wt.ULONG),
    ]


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.UINT), ("dwTime", wt.DWORD)]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wt.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wt.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wt.DWORD), ("doubleValue", ctypes.c_double)]


class STORAGE_DEVICE_NUMBER(ctypes.Structure):
    _fields_ = [("DeviceType", wt.DWORD), ("DeviceNumber", wt.DWORD), ("PartitionNumber", wt.DWORD)]


class STORAGE_PROPERTY_QUERY(ctypes.Structure):
    _fields_ = [("PropertyId", wt.DWORD), ("QueryType", wt.DWORD), ("AdditionalParameters", ctypes.c_ubyte * 1)]


class DEVICE_SEEK_PENALTY_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Version", wt.DWORD), ("Size", wt.DWORD), ("IncursSeekPenalty", ctypes.c_ubyte)]


class STORAGE_DEVICE_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Version", wt.DWORD),
        ("Size", wt.DWORD),
        ("DeviceType", ctypes.c_ubyte),
        ("DeviceTypeModifier", ctypes.c_ubyte),
        ("RemovableMedia", ctypes.c_ubyte),
        ("CommandQueueing", ctypes.c_ubyte),
        ("VendorIdOffset", wt.DWORD),
        ("ProductIdOffset", wt.DWORD),
        ("ProductRevisionOffset", wt.DWORD),
        ("SerialNumberOffset", wt.DWORD),
        ("BusType", wt.DWORD),
        ("RawPropertiesLength", wt.ULONG),
        ("RawDeviceProperties", ctypes.c_ubyte * 1),
    ]


def _normalize_dos_path(raw: str) -> str:
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def _access_mode(mask: int) -> str:
    w = bool(mask & FILE_WRITE_ACCESS_MASK)
    r = bool(mask & FILE_READ_ACCESS_MASK)
    if r and w:
        return "read_write"
    if w:
        return "write"
    if r:
        return "read"
    return "unknown"


class _PdhDiskSampler:
    """Queries Windows kernel LogicalDisk & PhysicalDisk counters via pdh.dll without Admin."""

    def __init__(self) -> None:
        self._pdh = None
        self._query = ctypes.c_void_p(0)
        self._total_counters: dict[str, ctypes.c_void_p] = {}
        self._drive_counters: dict[str, dict[str, ctypes.c_void_p]] = {}
        self._primed = False
        self._last_totals: dict[str, float] = {}
        self._last_drives: dict[str, dict[str, float]] = {}

        try:
            self._pdh = ctypes.WinDLL("pdh", use_last_error=True)
            self._pdh.PdhOpenQueryW.argtypes = [wt.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            self._pdh.PdhOpenQueryW.restype = wt.LONG
            self._pdh.PdhAddEnglishCounterW.argtypes = [
                ctypes.c_void_p,
                wt.LPCWSTR,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            self._pdh.PdhAddEnglishCounterW.restype = wt.LONG
            self._pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            self._pdh.PdhCollectQueryData.restype = wt.LONG
            self._pdh.PdhGetFormattedCounterValue.argtypes = [
                ctypes.c_void_p,
                wt.DWORD,
                ctypes.POINTER(wt.DWORD),
                ctypes.POINTER(PDH_FMT_COUNTERVALUE),
            ]
            self._pdh.PdhGetFormattedCounterValue.restype = wt.LONG
            self._pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
            self._pdh.PdhCloseQuery.restype = wt.LONG

            q = ctypes.c_void_p(0)
            if self._pdh.PdhOpenQueryW(None, None, ctypes.byref(q)) == 0:
                self._query = q
                for key, path in (
                    ("read_bps", r"\PhysicalDisk(_Total)\Disk Read Bytes/sec"),
                    ("write_bps", r"\PhysicalDisk(_Total)\Disk Write Bytes/sec"),
                    ("read_ops_sec", r"\PhysicalDisk(_Total)\Disk Reads/sec"),
                    ("write_ops_sec", r"\PhysicalDisk(_Total)\Disk Writes/sec"),
                    ("active_percent", r"\PhysicalDisk(_Total)\% Disk Time"),
                    ("queue_depth", r"\PhysicalDisk(_Total)\Current Disk Queue Length"),
                ):
                    hc = ctypes.c_void_p(0)
                    if self._pdh.PdhAddEnglishCounterW(self._query, path, None, ctypes.byref(hc)) == 0:
                        self._total_counters[key] = hc
        except Exception:
            self._pdh = None

    def ensure_drives(self, mounts: list[str]) -> None:
        if not self._pdh or not self._query:
            return
        added = False
        for mount in mounts:
            if mount in self._drive_counters:
                continue
            cmap: dict[str, ctypes.c_void_p] = {}
            for key, metric in (
                ("read_bps", "Disk Read Bytes/sec"),
                ("write_bps", "Disk Write Bytes/sec"),
                ("read_ops_sec", "Disk Reads/sec"),
                ("write_ops_sec", "Disk Writes/sec"),
                ("active_percent", "% Disk Time"),
                ("queue_depth", "Current Disk Queue Length"),
            ):
                hc = ctypes.c_void_p(0)
                path = f"\\LogicalDisk({mount})\\{metric}"
                if self._pdh.PdhAddEnglishCounterW(self._query, path, None, ctypes.byref(hc)) == 0:
                    cmap[key] = hc
                    added = True
            self._drive_counters[mount] = cmap
        if added:
            self._primed = False

    def collect(self, mounts: list[str] | None = None) -> tuple[dict[str, float], dict[str, dict[str, float]]]:
        if not self._pdh or not self._query:
            return {}, {}
        if mounts:
            self.ensure_drives(mounts)
        rc = self._pdh.PdhCollectQueryData(self._query)
        if rc != 0:
            return self._last_totals, self._last_drives
        if not self._primed:
            self._primed = True
            return self._last_totals, self._last_drives

        totals: dict[str, float] = {}
        for k, hc in self._total_counters.items():
            val = self._read_counter(hc)
            if val is not None:
                if k == "active_percent":
                    val = min(100.0, max(0.0, val))
                totals[k] = round(max(0.0, val), 1)

        per_drive: dict[str, dict[str, float]] = {}
        for mount, cmap in self._drive_counters.items():
            dvals: dict[str, float] = {}
            for k, hc in cmap.items():
                val = self._read_counter(hc)
                if val is not None:
                    if k == "active_percent":
                        val = min(100.0, max(0.0, val))
                    dvals[k] = round(max(0.0, val), 1)
            per_drive[mount] = dvals

        self._last_totals = totals
        self._last_drives = per_drive
        return totals, per_drive

    def _read_counter(self, hc: ctypes.c_void_p) -> float | None:
        if not self._pdh or not hc:
            return None
        val = PDH_FMT_COUNTERVALUE()
        ctype = wt.DWORD()
        rc = self._pdh.PdhGetFormattedCounterValue(hc, PDH_FMT_DOUBLE, ctypes.byref(ctype), ctypes.byref(val))
        if rc == 0 and val.CStatus in (0, 1):
            return float(val.doubleValue)
        return None

    def close(self) -> None:
        if self._pdh and self._query:
            try:
                self._pdh.PdhCloseQuery(self._query)
            except Exception:
                pass
            self._query = ctypes.c_void_p(0)


class WindowsCollector(BaseCollector):
    """x64 Windows collector using kernel ETW (when Admin), PDH PhysicalDisk, Storage IOCTLs & NtQuerySystemInformation."""

    platform_name = "Windows"

    def __init__(self, enable_etw: bool = True) -> None:
        self._ntdll = ctypes.WinDLL("ntdll")
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._u32 = ctypes.WinDLL("user32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._shell32 = ctypes.WinDLL("shell32", use_last_error=True)

        self._bind_prototypes()
        self._meta_cache: dict[tuple[int, int], tuple[str, str]] = {}
        self._drive_hw_cache: dict[str, tuple[int | None, str, str]] = {}
        self._volume_map: dict[str, str] = {}
        self._disk_to_drive: dict[int, str] = {}
        self._file_type_index: int | None = None
        self._pdh = _PdhDiskSampler()
        self._last_physical_totals: dict[str, float] = {}
        self._last_drive_rates: dict[str, dict[str, float]] = {}

        if self.is_elevated():
            self._enable_se_debug_privilege()

        self._file_type_index = self._discover_file_type_index()
        self._refresh_volume_maps()

        self._etw: WindowsKernelDiskETW | None = None
        self._etw_error = ""
        if enable_etw and self.is_elevated() and ctypes.sizeof(ctypes.c_void_p) == 8:
            etw = WindowsKernelDiskETW(volume_map=self._volume_map, disk_to_drive=self._disk_to_drive)
            if etw.start():
                self._etw = etw
            else:
                self._etw_error = etw.last_error

    def _bind_prototypes(self) -> None:
        self._ntdll.NtQuerySystemInformation.argtypes = [
            wt.ULONG,
            ctypes.c_void_p,
            wt.ULONG,
            ctypes.POINTER(wt.ULONG),
        ]
        self._ntdll.NtQuerySystemInformation.restype = ctypes.c_long

        self._ntdll.NtQueryInformationProcess.argtypes = [
            wt.HANDLE,
            wt.ULONG,
            ctypes.c_void_p,
            wt.ULONG,
            ctypes.POINTER(wt.ULONG),
        ]
        self._ntdll.NtQueryInformationProcess.restype = ctypes.c_long

        self._k32.GetCurrentProcess.restype = wt.HANDLE
        self._k32.GetTickCount64.restype = ctypes.c_uint64
        self._k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        self._k32.OpenProcess.restype = wt.HANDLE
        self._k32.CloseHandle.argtypes = [wt.HANDLE]
        self._k32.CloseHandle.restype = wt.BOOL
        self._k32.CreateFileW.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        self._k32.CreateFileW.restype = wt.HANDLE
        self._k32.DeviceIoControl.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.c_void_p,
        ]
        self._k32.DeviceIoControl.restype = wt.BOOL
        self._k32.QueryDosDeviceW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
        self._k32.QueryDosDeviceW.restype = wt.DWORD
        self._k32.QueryFullProcessImageNameW.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            wt.LPWSTR,
            ctypes.POINTER(wt.DWORD),
        ]
        self._k32.QueryFullProcessImageNameW.restype = wt.BOOL
        self._k32.DuplicateHandle.argtypes = [
            wt.HANDLE,
            wt.HANDLE,
            wt.HANDLE,
            ctypes.POINTER(wt.HANDLE),
            wt.DWORD,
            wt.BOOL,
            wt.DWORD,
        ]
        self._k32.DuplicateHandle.restype = wt.BOOL
        self._k32.GetFileType.argtypes = [wt.HANDLE]
        self._k32.GetFileType.restype = wt.DWORD
        self._k32.GetFinalPathNameByHandleW.argtypes = [
            wt.HANDLE,
            wt.LPWSTR,
            wt.DWORD,
            wt.DWORD,
        ]
        self._k32.GetFinalPathNameByHandleW.restype = wt.DWORD

        self._k32.GetLogicalDriveStringsW.argtypes = [wt.DWORD, wt.LPWSTR]
        self._k32.GetLogicalDriveStringsW.restype = wt.DWORD
        self._k32.GetDriveTypeW.argtypes = [wt.LPCWSTR]
        self._k32.GetDriveTypeW.restype = wt.UINT
        self._k32.GetDiskFreeSpaceExW.argtypes = [
            wt.LPCWSTR,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        ]
        self._k32.GetDiskFreeSpaceExW.restype = wt.BOOL
        self._k32.GetVolumeInformationW.argtypes = [
            wt.LPCWSTR,
            wt.LPWSTR,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
            wt.LPWSTR,
            wt.DWORD,
        ]
        self._k32.GetVolumeInformationW.restype = wt.BOOL

        self._u32.GetLastInputInfo.argtypes = [ctypes.POINTER(LASTINPUTINFO)]
        self._u32.GetLastInputInfo.restype = wt.BOOL

        self._shell32.IsUserAnAdmin.restype = wt.BOOL
        self._shell32.ShellExecuteW.argtypes = [
            wt.HWND,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.LPCWSTR,
            ctypes.c_int,
        ]
        self._shell32.ShellExecuteW.restype = wt.HINSTANCE

        self._advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        self._advapi32.OpenProcessToken.restype = wt.BOOL
        self._advapi32.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(LUID)]
        self._advapi32.LookupPrivilegeValueW.restype = wt.BOOL
        self._advapi32.AdjustTokenPrivileges.argtypes = [
            wt.HANDLE,
            wt.BOOL,
            ctypes.POINTER(TOKEN_PRIVILEGES),
            wt.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self._advapi32.AdjustTokenPrivileges.restype = wt.BOOL

    def is_elevated(self) -> bool:
        try:
            return bool(self._shell32.IsUserAnAdmin())
        except Exception:
            return False

    def get_telemetry_mode(self) -> tuple[str, str]:
        if self._etw and self._etw.active:
            return ("etw_disk", "Kernel ETW Disk (Resmon Accuracy)")
        if self.is_elevated():
            suffix = f" [{self._etw_error}]" if self._etw_error else ""
            return ("elevated_logical", f"Admin Mode (Logical I/O + PDH Disk){suffix}")
        return ("standard", "Standard Mode (PDH Disk + Logical I/O)")

    def get_self_pids(self) -> set[int]:
        pids = {os.getpid()}
        if getattr(sys, "frozen", False):
            ppid = os.getppid()
            if ppid > 4:
                pids.add(ppid)
        return pids

    def close(self) -> None:
        if self._etw:
            self._etw.stop()
            self._etw = None
        self._pdh.close()

    def _enable_se_debug_privilege(self) -> bool:
        TOKEN_ADJUST_PRIVILEGES = 0x0020
        TOKEN_QUERY = 0x0008
        SE_PRIVILEGE_ENABLED = 0x00000002
        token = wt.HANDLE()
        if not self._advapi32.OpenProcessToken(
            self._k32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(token)
        ):
            return False
        try:
            luid = LUID()
            if not self._advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES(
                PrivilegeCount=1,
                Privileges=(LUID_AND_ATTRIBUTES(Luid=luid, Attributes=SE_PRIVILEGE_ENABLED),),
            )
            return bool(self._advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None))
        finally:
            self._k32.CloseHandle(token)

    def _discover_file_type_index(self) -> int | None:
        """Find the kernel ObjectTypeIndex for File handles dynamically via self handle table."""
        hfile = self._k32.CreateFileW(r"\\.\NUL", 0x80000000, 3, None, 3, 0, None)
        if not hfile or hfile == INVALID_HANDLE_VALUE:
            return None
        try:
            me = self._k32.GetCurrentProcess()
            buf_size = 65536
            while True:
                buf = (ctypes.c_ubyte * buf_size)()
                ret_len = wt.ULONG()
                status = self._ntdll.NtQueryInformationProcess(
                    me, PROCESS_HANDLE_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
                )
                code = status & 0xFFFFFFFF
                if status == STATUS_SUCCESS:
                    base = ctypes.addressof(buf)
                    num = ctypes.c_size_t.from_address(base).value
                    entry_base = base + 2 * ctypes.sizeof(ctypes.c_size_t)
                    entry_size = ctypes.sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO)
                    for i in range(num):
                        e = PROCESS_HANDLE_TABLE_ENTRY_INFO.from_address(entry_base + i * entry_size)
                        if e.HandleValue == hfile:
                            return int(e.ObjectTypeIndex)
                    return None
                if code in (STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL):
                    buf_size = max(buf_size * 2, ret_len.value + 4096)
                    continue
                return None
        finally:
            self._k32.CloseHandle(hfile)

    def _query_drive_hardware(self, mount: str) -> tuple[int | None, str, str]:
        """Return (disk_number, media_type, model) for a mount like 'C:'."""
        cached = self._drive_hw_cache.get(mount)
        if cached is not None:
            return cached

        disk_num: int | None = None
        media_type = ""
        model = ""
        h = self._k32.CreateFileW(f"\\\\.\\{mount}", 0, 3, None, 3, 0, None)
        if h and h != INVALID_HANDLE_VALUE:
            try:
                sdn = STORAGE_DEVICE_NUMBER()
                br = wt.DWORD()
                if self._k32.DeviceIoControl(
                    h, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, 0, ctypes.byref(sdn), ctypes.sizeof(sdn), ctypes.byref(br), None
                ):
                    disk_num = int(sdn.DeviceNumber)

                q_seek = STORAGE_PROPERTY_QUERY(PropertyId=7, QueryType=0)
                d_seek = DEVICE_SEEK_PENALTY_DESCRIPTOR()
                is_ssd: bool | None = None
                if self._k32.DeviceIoControl(
                    h, IOCTL_STORAGE_QUERY_PROPERTY, ctypes.byref(q_seek), ctypes.sizeof(q_seek),
                    ctypes.byref(d_seek), ctypes.sizeof(d_seek), ctypes.byref(br), None,
                ):
                    is_ssd = not bool(d_seek.IncursSeekPenalty)

                q_dev = STORAGE_PROPERTY_QUERY(PropertyId=0, QueryType=0)
                dbuf = (ctypes.c_ubyte * 1024)()
                bus = ""
                if self._k32.DeviceIoControl(
                    h, IOCTL_STORAGE_QUERY_PROPERTY, ctypes.byref(q_dev), ctypes.sizeof(q_dev),
                    dbuf, 1024, ctypes.byref(br), None,
                ):
                    desc = STORAGE_DEVICE_DESCRIPTOR.from_buffer(dbuf)
                    bus = BUS_TYPES.get(desc.BusType, "")
                    raw = bytes(dbuf)
                    parts = []
                    for off in (desc.VendorIdOffset, desc.ProductIdOffset):
                        if 0 < off < len(raw):
                            s = raw[off:].split(b"\x00", 1)[0].decode("ascii", "replace").strip()
                            if s:
                                parts.append(s)
                    model = " ".join(parts)

                if bus == "NVMe":
                    media_type = "NVMe SSD"
                elif is_ssd is True:
                    media_type = f"{bus} SSD" if bus else "SSD"
                elif is_ssd is False:
                    media_type = f"{bus} HDD" if bus else "HDD"
                elif bus:
                    media_type = bus
            finally:
                self._k32.CloseHandle(h)

        res = (disk_num, media_type, model)
        self._drive_hw_cache[mount] = res
        return res

    def _refresh_volume_maps(self) -> list[str]:
        buf = ctypes.create_unicode_buffer(512)
        n = self._k32.GetLogicalDriveStringsW(512, buf)
        raw_drives = [d for d in buf.value[:n].split("\x00") if d]
        mounts: list[str] = []
        vol_map: dict[str, str] = {}
        disk_map: dict[int, str] = {}
        for root in raw_drives:
            dtype = self._k32.GetDriveTypeW(root)
            if dtype not in (DRIVE_FIXED, DRIVE_REMOVABLE, DRIVE_RAMDISK):
                continue
            mount = root.rstrip("\\")
            mounts.append(mount)

            dbuf = ctypes.create_unicode_buffer(512)
            if self._k32.QueryDosDeviceW(mount, dbuf, 512):
                nt_dev = dbuf.value.lower()
                if nt_dev:
                    vol_map[nt_dev] = mount

            disk_num, _, _ = self._query_drive_hardware(mount)
            if disk_num is not None:
                if disk_num in disk_map:
                    if mount not in disk_map[disk_num]:
                        disk_map[disk_num] = f"{disk_map[disk_num]},{mount}"
                else:
                    disk_map[disk_num] = mount

        self._volume_map = vol_map
        self._disk_to_drive = disk_map
        return mounts

    def get_user_idle_seconds(self) -> float | None:
        lii = LASTINPUTINFO(cbSize=ctypes.sizeof(LASTINPUTINFO))
        if not self._u32.GetLastInputInfo(ctypes.byref(lii)):
            return None
        tick32 = self._k32.GetTickCount64() & 0xFFFFFFFF
        delta_ms = tick32 - lii.dwTime
        if delta_ms < 0:
            delta_ms += 0x100000000
        return round(delta_ms / 1000.0, 1)

    def _query_process_meta(self, pid: int, create_time: int) -> tuple[str, str]:
        if pid in (0, 4):
            return ("", "")
        key = (pid, create_time)
        cached = self._meta_cache.get(key)
        if cached is not None:
            return cached

        exe_path = ""
        cmdline = ""
        h = self._k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h:
            try:
                pbuf = ctypes.create_unicode_buffer(1024)
                sz = wt.DWORD(1024)
                if self._k32.QueryFullProcessImageNameW(h, 0, pbuf, ctypes.byref(sz)):
                    exe_path = pbuf.value
                cbuf = (ctypes.c_ubyte * 8192)()
                ret_len = wt.ULONG()
                status = self._ntdll.NtQueryInformationProcess(
                    h, PROCESS_COMMAND_LINE_INFORMATION_CLASS, cbuf, 8192, ctypes.byref(ret_len)
                )
                if status == STATUS_SUCCESS:
                    us = UNICODE_STRING.from_buffer(cbuf)
                    if us.Buffer and us.Length:
                        cmdline = ctypes.wstring_at(us.Buffer, us.Length // 2)
            finally:
                self._k32.CloseHandle(h)

        self._meta_cache[key] = (exe_path, cmdline)
        return (exe_path, cmdline)

    def get_physical_disk_summary(self) -> dict[str, float]:
        return dict(self._last_physical_totals)

    def sample_processes(self) -> tuple[list[RawProcessIO], int]:
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            return [], 0

        buf_size = 512 * 1024
        while True:
            buf = (ctypes.c_ubyte * buf_size)()
            ret_len = wt.ULONG()
            status = self._ntdll.NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
            )
            code = status & 0xFFFFFFFF
            if status == STATUS_SUCCESS:
                break
            if code in (STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL):
                buf_size = max(buf_size * 2, ret_len.value + 65536)
                continue
            return [], 0

        base = ctypes.addressof(buf)
        max_end = base + min(buf_size, int(ret_len.value) or buf_size)
        spi_sz = ctypes.sizeof(SYSTEM_PROCESS_INFORMATION)
        sti_sz = ctypes.sizeof(SYSTEM_THREAD_INFORMATION)

        offset = 0
        parsed_rows: list[tuple[int, int, str, int, int, int, int, int, int, int, str, str, bool]] = []
        active_keys: set[tuple[int, int]] = set()
        tid_to_pid: dict[int, int] = {}

        while True:
            spi = SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
            pid = int(spi.UniqueProcessId)
            ppid = int(spi.InheritedFromUniqueProcessId)
            if pid == 0:
                name = "System Idle Process"
            elif spi.ImageName.Buffer and spi.ImageName.Length:
                name = ctypes.wstring_at(spi.ImageName.Buffer, spi.ImageName.Length // 2)
            else:
                name = "System" if pid == 4 else f"PID {pid}"

            # Collect thread->PID mappings for Kernel ETW DiskIo attribution
            n_threads = int(spi.NumberOfThreads)
            tbase = base + offset + spi_sz
            if pid > 0 and n_threads > 0 and (tbase + n_threads * sti_sz) <= max_end:
                for i in range(n_threads):
                    sti = SYSTEM_THREAD_INFORMATION.from_address(tbase + i * sti_sz)
                    tid = int(sti.ClientId.UniqueThread)
                    if tid:
                        tid_to_pid[tid] = pid

            create_time = int(spi.CreateTime)
            active_keys.add((pid, create_time))
            exe_path, cmdline = self._query_process_meta(pid, create_time)

            parsed_rows.append(
                (
                    pid,
                    ppid,
                    name,
                    create_time,
                    max(0, int(spi.ReadTransferCount)),
                    max(0, int(spi.WriteTransferCount)),
                    max(0, int(spi.ReadOperationCount)),
                    max(0, int(spi.WriteOperationCount)),
                    n_threads,
                    max(0, int(spi.WorkingSetPrivateSize or spi.WorkingSetSize)),
                    exe_path,
                    cmdline,
                    (pid in (0, 4)),
                )
            )
            if spi.NextEntryOffset == 0:
                break
            offset += spi.NextEntryOffset

        if len(self._meta_cache) > len(active_keys) + 64:
            self._meta_cache = {k: v for k, v in self._meta_cache.items() if k in active_keys}

        etw_active = bool(self._etw and self._etw.active)
        etw_counters: dict[int, tuple[int, int, int, int]] = {}
        etw_drives: dict[int, list[str]] = {}
        etw_files: dict[int, list[str]] = {}
        if etw_active and self._etw is not None:
            self._etw.update_maps(
                tid_to_pid=tid_to_pid,
                volume_map=self._volume_map,
                disk_to_drive=self._disk_to_drive,
                active_pids={p for p, _ in active_keys},
            )
            etw_counters, etw_drives, etw_files = self._etw.snapshot_counters()

        out: list[RawProcessIO] = []
        for (
            pid,
            ppid,
            name,
            create_time,
            l_read_b,
            l_write_b,
            l_read_ops,
            l_write_ops,
            n_threads,
            mem_b,
            exe_path,
            cmdline,
            is_kernel,
        ) in parsed_rows:
            if etw_active:
                rb, wb, ro, wo = etw_counters.get(pid, (0, 0, 0, 0))
                io_src = "etw_disk"
                tdrives = etw_drives.get(pid, [])
                rfiles = etw_files.get(pid, [])
            else:
                rb, wb, ro, wo = l_read_b, l_write_b, l_read_ops, l_write_ops
                io_src = "logical"
                tdrives = []
                rfiles = []

            out.append(
                RawProcessIO(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    create_time=create_time,
                    read_bytes=rb,
                    write_bytes=wb,
                    read_ops=ro,
                    write_ops=wo,
                    threads=n_threads,
                    memory_bytes=mem_b,
                    exe_path=exe_path,
                    cmdline=cmdline,
                    is_system_kernel=is_kernel,
                    io_source=io_src,
                    logical_read_bytes=l_read_b,
                    logical_write_bytes=l_write_b,
                    target_drives=tdrives,
                    recent_write_files=rfiles,
                )
            )

        return out, 0

    def sample_drives(self) -> list[DriveInfo]:
        mounts = self._refresh_volume_maps()
        totals, per_drive = self._pdh.collect(mounts)
        if totals:
            self._last_physical_totals = totals
        if per_drive:
            self._last_drive_rates = per_drive

        drives: list[DriveInfo] = []
        for mount in mounts:
            root = mount + "\\"
            dtype = self._k32.GetDriveTypeW(root)
            if dtype not in (DRIVE_FIXED, DRIVE_REMOVABLE, DRIVE_RAMDISK):
                continue
            free_avail = ctypes.c_uint64()
            total = ctypes.c_uint64()
            total_free = ctypes.c_uint64()
            if not self._k32.GetDiskFreeSpaceExW(
                root, ctypes.byref(free_avail), ctypes.byref(total), ctypes.byref(total_free)
            ):
                continue
            vol_name = ctypes.create_unicode_buffer(256)
            fs_name = ctypes.create_unicode_buffer(64)
            self._k32.GetVolumeInformationW(root, vol_name, 256, None, None, None, fs_name, 64)
            total_b = int(total.value)
            free_b = int(total_free.value)
            disk_num, media_type, model = self._query_drive_hardware(mount)
            rates = self._last_drive_rates.get(mount, {})
            drives.append(
                DriveInfo(
                    mount=mount,
                    label=vol_name.value or ("Local Disk" if dtype == DRIVE_FIXED else "Removable"),
                    filesystem=fs_name.value or "NTFS",
                    total_bytes=total_b,
                    free_bytes=free_b,
                    used_bytes=max(0, total_b - free_b),
                    read_bps=rates.get("read_bps", 0.0),
                    write_bps=rates.get("write_bps", 0.0),
                    disk_number=disk_num,
                    media_type=media_type,
                    model=model,
                    active_percent=rates.get("active_percent", 0.0),
                    read_ops_sec=rates.get("read_ops_sec", 0.0),
                    write_ops_sec=rates.get("write_ops_sec", 0.0),
                    queue_depth=rates.get("queue_depth", 0.0),
                )
            )
        return drives

    def _collect_pid_disk_handles(self, pid: int) -> tuple[list[tuple[str, str]], bool, bool]:
        """Collect (path, access_mode) for open File handles. Returns (paths, needs_elevation, ppl_blocked)."""
        hproc = self._k32.OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not hproc:
            hproc = self._k32.OpenProcess(PROCESS_DUP_HANDLE, False, pid)
        if not hproc:
            err = ctypes.get_last_error()
            elevated = self.is_elevated()
            return [], (not elevated), (elevated and err == ERROR_ACCESS_DENIED)

        try:
            me = self._k32.GetCurrentProcess()
            buf_size = 65536
            handle_pairs: list[tuple[int, int]] = []

            while True:
                buf = (ctypes.c_ubyte * buf_size)()
                ret_len = wt.ULONG()
                status = self._ntdll.NtQueryInformationProcess(
                    hproc, PROCESS_HANDLE_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
                )
                code = status & 0xFFFFFFFF
                if status == STATUS_SUCCESS:
                    base = ctypes.addressof(buf)
                    num = ctypes.c_size_t.from_address(base).value
                    entry_base = base + 2 * ctypes.sizeof(ctypes.c_size_t)
                    entry_size = ctypes.sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO)
                    for i in range(num):
                        e = PROCESS_HANDLE_TABLE_ENTRY_INFO.from_address(entry_base + i * entry_size)
                        if not e.HandleValue:
                            continue
                        if self._file_type_index is not None and int(e.ObjectTypeIndex) != self._file_type_index:
                            continue
                        handle_pairs.append((int(e.HandleValue), int(e.GrantedAccess)))
                    break
                if code in (STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL):
                    buf_size = max(buf_size * 2, ret_len.value + 4096)
                    continue
                if code == STATUS_ACCESS_DENIED:
                    paths, need_el = self._collect_via_system_handles(pid, hproc, me)
                    return paths, need_el, False
                return [], False, False

            return self._resolve_handle_paths(hproc, me, handle_pairs), False, False
        finally:
            self._k32.CloseHandle(hproc)

    def _collect_via_system_handles(
        self, pid: int, hproc: wt.HANDLE, me: wt.HANDLE
    ) -> tuple[list[tuple[str, str]], bool]:
        buf_size = 2 * 1024 * 1024
        while True:
            buf = (ctypes.c_ubyte * buf_size)()
            ret_len = wt.ULONG()
            status = self._ntdll.NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
            )
            code = status & 0xFFFFFFFF
            if status == STATUS_SUCCESS:
                break
            if code in (STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL):
                buf_size = max(buf_size * 2, ret_len.value + 65536)
                continue
            return [], (code == STATUS_ACCESS_DENIED)

        base = ctypes.addressof(buf)
        num = ctypes.c_size_t.from_address(base).value
        entry_base = base + 2 * ctypes.sizeof(ctypes.c_size_t)
        entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)
        pairs: list[tuple[int, int]] = []
        for i in range(num):
            e = SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.from_address(entry_base + i * entry_size)
            if e.UniqueProcessId != pid:
                continue
            if self._file_type_index is not None and int(e.ObjectTypeIndex) != self._file_type_index:
                continue
            pairs.append((int(e.HandleValue), int(e.GrantedAccess)))
        return self._resolve_handle_paths(hproc, me, pairs), False

    def _resolve_handle_paths(
        self, hproc: wt.HANDLE, me: wt.HANDLE, handle_pairs: list[tuple[int, int]]
    ) -> list[tuple[str, str]]:
        ordered = sorted(
            handle_pairs,
            key=lambda p: (0 if (p[1] & FILE_WRITE_ACCESS_MASK) else 1),
        )
        results: list[tuple[str, str]] = []
        seen: set[str] = set()

        def _probe_handle(hval: int, access: int) -> tuple[str, str] | None:
            dup = wt.HANDLE()
            if not self._k32.DuplicateHandle(
                hproc, wt.HANDLE(hval), me, ctypes.byref(dup), 0, False, DUPLICATE_SAME_ACCESS
            ):
                return None
            try:
                if self._k32.GetFileType(dup) != FILE_TYPE_DISK:
                    return None
                pbuf = ctypes.create_unicode_buffer(1024)
                n = self._k32.GetFinalPathNameByHandleW(dup, pbuf, 1024, 0)
                if not n:
                    return None
                path = _normalize_dos_path(pbuf.value)
                return (path, _access_mode(access))
            finally:
                self._k32.CloseHandle(dup)

        # Multiple workers ensure one slow/stalled file driver handle doesn't block all remaining probes
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        try:
            deadline = time.monotonic() + 1.8
            batch = ordered[:400]
            futs = [executor.submit(_probe_handle, hval, access) for hval, access in batch]
            for fut in futs:
                rem = deadline - time.monotonic()
                if rem <= 0 or len(results) >= 60:
                    break
                try:
                    item = fut.result(timeout=min(0.08, rem))
                except concurrent.futures.TimeoutError:
                    continue
                if item and item[0] not in seen:
                    seen.add(item[0])
                    results.append(item)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        return results

    def inspect_process(self, pid: int, name_hint: str = "") -> ProcessInspection:
        procs, _ = self.sample_processes()
        by_pid = {p.pid: p for p in procs}
        target = by_pid.get(pid)
        elevated = self.is_elevated()

        if target is None:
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

        parent = by_pid.get(target.ppid)
        parent_name = parent.name if parent else ""
        exe_path = target.exe_path
        cmdline = target.cmdline
        if not exe_path and pid not in (0, 4):
            exe_path, cmdline = self._query_process_meta(pid, target.create_time)

        raw_files, needs_elevation, ppl_blocked = self._collect_pid_disk_handles(pid)
        findings = measure_file_deltas(raw_files, interval_s=0.55)

        # Merge live ETW DiskIo+FileIo findings (captures short-lived open/write/close loops & PPL files)
        if self._etw and self._etw.active:
            etw_files = self._etw.get_pid_recent_files(pid)
            by_path = {f.path.lower(): f for f in findings}
            now = time.time()
            for fpath, wbytes, last_ts in etw_files[:20]:
                recent = (now - last_ts) <= 15.0
                existing = by_path.get(fpath.lower())
                if existing is not None:
                    if existing.delta_bytes == 0 and recent and wbytes > 0:
                        existing.delta_bytes = wbytes
                        existing.mtime_changed = True
                else:
                    size_now = None
                    try:
                        size_now = os.stat(fpath).st_size
                    except OSError:
                        pass
                    findings.append(
                        OpenFileFinding(
                            path=fpath,
                            access_mode="etw_write",
                            size_bytes=size_now,
                            delta_bytes=wbytes if recent else 0,
                            mtime_changed=recent,
                            is_log_like=is_log_like_path(fpath),
                        )
                    )
            findings.sort(
                key=lambda f: (
                    not (f.mtime_changed or f.delta_bytes != 0),
                    f.access_mode not in ("etw_write", "write", "read_write"),
                    not f.is_log_like,
                    -abs(f.delta_bytes),
                    f.path.lower(),
                )
            )

        if target.is_system_kernel:
            msg = "Windows Kernel / System process aggregates OS-level cached, paging, and filesystem metadata writes."
        elif ppl_blocked and not findings:
            msg = (
                "Protected Process (Windows PPL) blocks open handle duplication even as Admin. "
                "Live ETW Kernel Disk events above still capture any files hitting disk."
            )
        elif needs_elevation and not elevated:
            msg = (
                "Standard mode cannot inspect open file handles for protected or SYSTEM-owned services. "
                "Use 'Enable Kernel Mode (Admin)' for Resmon-grade disk ETW + handle inspection."
            )
        elif not findings:
            msg = (
                "No open or recently written disk files matched right now (process may only be doing pipe/IPC I/O, "
                "or hasn't flushed to disk yet)."
            )
        else:
            changed = sum(1 for f in findings if f.mtime_changed or f.delta_bytes != 0)
            msg = f"Inspected {len(findings)} disk files ({changed} actively written)."

        return ProcessInspection(
            pid=pid,
            name=target.name,
            exe_path=exe_path,
            cmdline=cmdline,
            ppid=target.ppid,
            parent_name=parent_name,
            elevated=elevated,
            needs_elevation=needs_elevation,
            message=msg,
            files=findings,
        )

    def try_elevate(self, port: int, replace_token: str = "") -> tuple[bool, str]:
        if self.is_elevated():
            return False, "Already running with Administrator privileges."
        if port > 0:
            replace_args = f"--web --port 0 --replace-port {int(port)}"
            if replace_token:
                replace_args += f' --replace-token "{replace_token}"'
        else:
            replace_args = ""

        if getattr(sys, "frozen", False):
            target = sys.executable
            params = replace_args
        else:
            target = sys.executable
            script_path = os.path.abspath(sys.argv[0])
            if os.path.basename(script_path) == "__main__.py":
                params = f"-m drive_sentinel {replace_args}".strip()
            else:
                params = f'"{script_path}" {replace_args}'.strip()
        ret = self._shell32.ShellExecuteW(None, "runas", target, params, None, 1)
        if int(ret) > 32:
            return True, "Kernel ETW Admin window launching — this Standard window will close automatically."
        return False, "Elevation was cancelled or blocked by UAC."
