# Drive Sentinel

> **Vibecoded Project Notice:** Drive Sentinel was **vibecoded** — designed, debugged, benchmarked, and iteratively built through interactive AI-assisted engineering (`Antigravity` / `Gemini`). Every core telemetry module, scoring heuristic, and UI layer is documented below along with what is live-verified and where OS-level boundaries exist.

<p align="center">
  <img src="drive_sentinel/web/icon.png" alt="Drive Sentinel Icon" width="128" />
</p>

**Drive Sentinel** is a **zero-dependency, zero-self-write** disk monitor and bad-acting process detector built to catch any background process quietly hammering or wearing down your SSD — whether it's an NVIDIA container log loop (`nvlog.nvlgstg` / `Log.nvcontainer.exe.log`), runaway telemetry, aggressive debug logging, or heavy writers visibly eating SSD bandwidth and TBW.

---

## Why This Exists (The Backstory)

In late 2026, NVIDIA GeForce drivers in the `621.xx` branch (including `621.14`, `621.24`, hotfix `621.35`, `621.40`, and `621.47`) drew heavy community attention after `NVDisplay.Container.exe` (`_nvtopps` plugin writing `nvlog.nvlgstg`) and the NVIDIA App's `nvcontainer.exe` (`Log.nvcontainer.exe.log` / `backend.log`) got caught in runaway idle disk-write loops — chewing through gigabytes per hour on NVMe/SSDs.

Rather than writing a one-off NVIDIA script, **Drive Sentinel** was built to monitor **every process on your system**, vendor-agnostically, using native OS kernel telemetry with **zero external runtime dependencies** and **zero disk writes of its own**.

---

## Download & Quick Start (Windows x64 — v1.2)

1. Go to the [**Releases**](https://github.com/B1tBr34k3r/drive-sentinel/releases) page and download **`DriveSentinel.exe`** (latest release).
2. Double-click **`DriveSentinel.exe`** (no Python install, `pip` packages, **Microsoft Edge**, **WebView2**, or external browser required).
3. It opens directly as its own native Windows dark-mode desktop window (Tk 9.0 + Windows 11 dark titlebar).
4. *(Recommended)* Click **`Enable Kernel Mode (Admin)`** in the top bar and approve UAC to unlock **Resource Monitor (`resmon`)–grade Kernel ETW Disk I/O** and full file-path attribution across protected services.
5. Close the window or click **`Quit`** in the top-right bar to stop monitoring cleanly (optional legacy browser UI remains available via `--web`).

---

## How Everything Works (Under the Hood)

### 1. Two-Layer Windows x64 Telemetry

Drive Sentinel works cleanly in **Standard Mode** and unlocks **Kernel ETW Mode** when elevated:

| Mode | What It Uses | Accuracy & Capabilities |
| :--- | :--- | :--- |
| **Standard Mode** *(No UAC needed)* | `pdh.dll` (`\PhysicalDisk` & `\LogicalDisk`), `IOCTL_STORAGE_QUERY_PROPERTY`, `NtQuerySystemInformation(5)`, `GetLastInputInfo`, `NtQueryInformationProcess(51)` | **Drive Cards & KPIs:** Exact hardware physical SSD Read/Write MB/s, IOPS, `% Disk Time`, drive model, and media type (`NVMe SSD`, `SATA SSD`, `HDD`).<br>**Per-Process:** Logical `WriteTransferCount` + `WriteOperationCount` across processes (reconciled against real physical SSD writes to tag `PIPE_OR_CACHED` noise).<br>**Handle Inspection:** Dynamically resolves Windows' kernel `File` `ObjectTypeIndex` to inspect open files without wasting slots on Registry/Event handles. |
| **Kernel ETW Mode** *(Click `Enable Kernel Mode (Admin)`)* | Private real-time `EVENT_TRACE_SYSTEM_LOGGER_MODE` kernel session (`DriveSentinelDiskETW`) consuming `DiskIo`, `DiskIoInit`, `FileIo`, and `Thread` kernel events + `SYSTEM_THREAD_INFORMATION` (`TID → PID`) + `QueryDosDeviceW` (`\Device\HarddiskVolumeX → C:`) | **Resource Monitor–Grade Accuracy:** Measures real physical `DiskIo` IRPs (`TransferSize`) hitting the storage stack — **100% immune to pipe/IPC/RAM-cache inflation**, maps writes per drive letter (`C:\`, `D:\`), captures live written file paths even for fast `open → write → close` loops, and attributes I/O even for Windows Protected Processes (PPL). |

### 2. Vendor-Agnostic Bad-Actor & SSD-Eater Scoring (`detector.py`)

Each process is tracked safely by `(pid, create_time)` (surviving PID reuse) in a **RAM-only** rolling window (`maxlen=900` ticks) and scored `0–100`:

- **`SSD_EATER` (High-Writing SSD Burners):** Explicitly differentiates processes visibly eating physical SSD bandwidth and TBW (`>= 4 MB/s` burst or `>= 1 MB/s` sustained, or `>= 512 KB/s` with `>= 25%` SSD write share), displaying **SSD Share %**, **Est. GB/Day**, target drives (`C:`), and live written file paths.
- **`LOG_LOOP` / `WRITE_LOOP`:** Catches stealthy tiny-op write churn (`ops/s >= 8`, small average bytes/op `<= 16 KB`, high write duty cycle, write-dominant ratio over recent 1m/5m windows so earlier startup reads don't blind detection).
- **`IDLE_HAMMER`:** Flags processes that continue writing while keyboard/mouse input is idle (`GetLastInputInfo`), evaluated over the recent 120-sample idle window so stale scores decay cleanly once writes stop.
- **`PIPE_OR_CACHED`:** In Standard mode, if a process shows high logical I/O while real `PhysicalDisk(_Total)` writes are `< 24 KB/s`, Drive Sentinel tags it `PIPE_OR_CACHED` instead of falsely alarming on pipe/IPC or RAM-cached activity.
- **`SELF` & `KERNEL` Exclusions:** Both the PyInstaller bootloader parent PID and worker PID are tagged `SELF` and excluded from alerts; kernel placeholders (`PID 0` / `PID 4`) are tagged `KERNEL`.

### 3. Away-for-Hours Forensics & Sustained Wear Baseline (v1.1 / v1.2)

- **Sustained SSD Wear & TBW Baseline Panel:** Uses rolling 5-minute and session averages (not instantaneous bursts) to compare your system against clear thresholds (**OK** `< 256 KB/s` ≈ `< 22 GB/day`, **Watch** `256 KB/s – 1 MB/s`, **Harmful** `> 1 MB/s` ≈ `> 86 GB/day`), projecting daily/monthly/yearly TBW consumption and years to consume a 600 TBW SSD rating.
- **Session Offenders & Heavy Writers Ledger (`SessionOffender`):** Retains every flagged bad actor or heavy writer (`>= 50 MB` total) in RAM for the whole session — even after it stops writing or **`EXITED`** hours earlier — tracking **Total Written**, **Idle Written**, **High-Write Duration** (exact active time spent writing heavily), **Peak Rate**, and written file paths.
- **Multi-Hour Chart Toggle:** Switch seamlessly between **`5m Live (1s)`** and **`6h History (30s avg)`** without leaving the dashboard.
- **Zero Browser Dependency (v1.2):** Runs natively as a standalone Tk 9.0 Windows dark-mode desktop GUI (`gui.py`) with zero `msedge.exe` / WebView2 processes, while preserving the local HTTP/SSE web UI behind `--web`.

### 3. Zero Self-Harm RAM-Only Design

- All rolling metrics, 300-point throughput history, and 250-incident logs stay **strictly in RAM**.
- Drive Sentinel writes **0 bytes** to your SSD during monitoring unless you explicitly click **Export JSON** or **Export CSV** (and note that running the `--onefile` `.exe` does a one-time PyInstaller extraction into `%TEMP%` on launch; running `python run.py` avoids even that).

### 4. Security & Lifecycle

- Binds strictly to `127.0.0.1` using `SO_EXCLUSIVEADDRUSE` on Windows so duplicate launches cleanly fall back to an ephemeral port instead of hijacking `8765`.
- Rejects cross-origin `POST` requests (`Origin` / `Sec-Fetch-Site`) and authenticates Admin handoff shutdowns with a per-session random `X-Drive-Sentinel-Token`.
- Seamless UAC elevation handoff (`--replace-port` / `--replace-token`) closes the old Standard window once the elevated Admin window takes over.

---

## Project Layout

```text
Drive Sentinel/
├── run.py                          # Main script entrypoint
├── drive-sentinel                  # POSIX executable launcher
├── pyproject.toml                  # Package metadata & console script (`drive-sentinel`)
├── scripts/
│   └── build_executable.py         # Builds dist/DriveSentinel.exe (PyInstaller) & dist/drive-sentinel.pyz
├── drive_sentinel/
│   ├── cli.py                      # CLI flags, native GUI vs `--web` entrypoint & Admin handoff
│   ├── gui.py                      # Standalone native Tk 9.0 dark-mode desktop GUI (no Edge/browser)
│   ├── models.py                   # DriveInfo, RawProcessIO, ProcessView, ProcessInspection, BadActorEvent
│   ├── detector.py                 # BadActorDetector scoring (SSD_EATER, LOG_LOOP, IDLE_HAMMER, PIPE_OR_CACHED)
│   ├── monitor.py                  # 1 Hz RAM-only sampling loop, SSE push & JSON/CSV export
│   ├── server.py                   # Optional `--web` HTTP + SSE server with SO_EXCLUSIVEADDRUSE & CSRF checks
│   ├── launcher.py                 # Optional `--web` browser app window launcher
│   ├── collectors/
│   │   ├── base.py                 # BaseCollector + file delta stat checker (`measure_file_deltas`)
│   │   ├── windows.py              # Windows x64 PDH, Storage IOCTLs, NtQuerySystemInformation & handle probe
│   │   ├── windows_etw.py          # Windows Kernel ETW DiskIo + FileIo + Thread consumer
│   │   ├── linux.py                # Linux /proc & /proc/diskstats collector
│   │   └── macos.py                # macOS libSystem.B.dylib (`libproc`) collector
│   └── web/
│       ├── index.html              # Dashboard UI
│       ├── app.js                  # SSE client, Canvas timeline chart, suspect cards & process inspector
│       ├── styles.css              # Dark-mode styles
│       ├── icon.png                # App icon / favicon
│       └── icon.ico                # Multi-size Windows icon embedded in DriveSentinel.exe
└── tests/
    ├── test_detector.py            # Scoring, SSD_EATER vs PIPE_OR_CACHED, decay & interval accuracy tests
    ├── test_windows_collector.py   # Live Windows API & x64 ETW binary decoder tests
    ├── test_linux_collector.py     # /proc fixture parser tests
    └── test_server.py              # HTTP/SSE integration, port fallback & CSRF rejection tests
```

---

## Running From Source & Building Yourself

### Run from Source (Python 3.10+, zero dependencies)

```powershell
git clone https://github.com/B1tBr34k3r/drive-sentinel.git
cd drive-sentinel
python run.py
```

#### Useful CLI Flags

```powershell
python run.py                              # Launch native standalone desktop window (zero browser)
python run.py --interval 1.0 --idle-threshold 60
python run.py --web --port 8765            # Optional browser dashboard mode
python run.py --web --no-browser           # Headless HTTP/SSE server only
python run.py --web --keep-alive           # Keep HTTP server running after browser closes
```

### Build Executables

```powershell
pip install pyinstaller
python scripts/build_executable.py
```

Outputs:
- `dist/DriveSentinel.exe` — Standalone single-file Windows x64 executable (no Python required on target Windows PCs)
- `dist/drive-sentinel.pyz` — Universal compressed Python zipapp

### Run Tests

```powershell
python -m unittest discover -s tests -v
```

---

## Cross-Platform Notes & Honest Caveats

- **Windows 10/11 (x64):** Primary tested platform. Both `DriveSentinel.exe` and `run.py` are verified live. Standard mode uses `NtQuerySystemInformation(5)` + `pdh.dll` PhysicalDisk; **Enable Kernel Mode (Admin)** activates `WindowsKernelDiskETW`.
- **Linux (`run.py` / `drive-sentinel.pyz`):** Core `/proc` parser is verified against synthetic fixtures, not yet executed on a live Linux desktop. Root daemons require `sudo` for `/proc/<pid>/io`, and Wayland desktops may report `OS idle timer unavailable`.
- **macOS (`run.py` / `drive-sentinel.pyz`):** Written against `libproc` (`libSystem.B.dylib`), **not executed on a macOS host**. `RUsageInfoV2` does not expose write op counts (`write_ops = 0`), so `LOG_LOOP` cannot trigger on macOS (`WRITE_LOOP`, `IDLE_HAMMER`, and `SSD_EATER` still apply).
- **32-bit Windows / Mobile:** Not supported (`DriveSentinel.exe` is an x64 Windows binary).
