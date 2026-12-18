"""
Advanced capture sensors — catch sneaky screen capture without obvious names.

Layers:
  1. ETW Microsoft-Windows-DxgKrnl OutputDuplication* (who is duplicating the desktop)
  2. ETW Microsoft-Windows-Graphics-Capture-Server (Windows.Graphics.Capture sessions)
  3. Loaded-module scan for Graphics Capture DLLs in unexpected processes
  4. Clipboard CF_DIB / CF_BITMAP listener (PrintScreen / tool → clipboard)
  5. Window class-name matching (ScreenClipping*, etc.)
  6. Fast pulse for Win+Shift+S (ScreenClippingHost) + Screenshots folder watcher
"""

from __future__ import annotations

import ctypes
import logging
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import psutil

LOG = logging.getLogger("capture-detector.advanced")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32
ole32 = ctypes.windll.ole32

# --- Win32 / ETW constants -----------------------------------------------------

EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
TRACE_LEVEL_INFORMATION = 4
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
ERROR_ALREADY_EXISTS = 183
ERROR_ACCESS_DENIED = 5
ERROR_WMI_INSTANCE_NOT_FOUND = 4201

# TRACEHANDLE is 64-bit on modern Windows
TRACEHANDLE = ctypes.c_uint64

# Pointer-sized types for window procs
LRESULT = ctypes.c_ssize_t
WPARAM_T = ctypes.c_size_t
LPARAM_T = ctypes.c_ssize_t

WM_CLIPBOARDUPDATE = 0x031D
WM_QUIT = 0x0012
CF_BITMAP = 2
CF_DIB = 8
CF_DIBV5 = 17
HWND_MESSAGE = ctypes.c_void_p(-3)

# Provider GUIDs
DXGKRNL_GUID = "{802EC45A-1E99-4B83-9920-87C98277BA9D}"
GRAPHICS_CAPTURE_SERVER_GUID = "{7D0CBD25-390E-524D-8C1E-2A8E846055C0}"

# DxgKrnl Output Duplication event IDs
EVT_OUTDUPL_CONNECT = 192
EVT_OUTDUPL_DESTROY_DIAG = 193
EVT_OUTDUPL_GET_FRAME = 199
EVT_OUTDUPL_CREATE = 1073
EVT_OUTDUPL_GET_FRAME_INFO = 1074
EVT_OUTDUPL_DESTROY = 1078

OUTDUPL_START_IDS = {EVT_OUTDUPL_CONNECT, EVT_OUTDUPL_CREATE}
OUTDUPL_STOP_IDS = {EVT_OUTDUPL_DESTROY_DIAG, EVT_OUTDUPL_DESTROY}
OUTDUPL_ACTIVE_IDS = {EVT_OUTDUPL_GET_FRAME, EVT_OUTDUPL_GET_FRAME_INFO}

DEFAULT_CAPTURE_DLLS = (
    "graphicscapture.dll",
    "windows.graphics.capture.dll",
)

DEFAULT_WINDOW_CLASSES = (
    "screenclipping",
    "snippingtool",
    "snipoverlay",
    "windows.fullscreencapture",
)

DEFAULT_ALLOWLIST = (
    "dwm.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "systemsettings.exe",
    "applicationframehost.exe",
    "explorer.exe",
)


def normalize_proc(name: str) -> str:
    n = (name or "").strip().lower()
    if n and not n.endswith(".exe"):
        n += ".exe"
    return n


def pid_info(pid: int) -> tuple[str, str]:
    try:
        p = psutil.Process(pid)
        return normalize_proc(p.name()), p.exe()
    except (psutil.Error, OSError):
        return "unknown.exe", ""


def is_self_detector(pid: int) -> bool:
    try:
        p = psutil.Process(pid)
        if normalize_proc(p.name()) != "python.exe":
            return False
        cl = " ".join(p.cmdline()).lower()
        return (
            "watchdog.py" in cl
            or "advanced.py" in cl
            or "keylogger_detect" in cl
        )
    except (psutil.Error, OSError):
        return False


# --- ctypes structures ---------------------------------------------------------

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, s: str) -> "GUID":
        g = cls()
        if ole32.CLSIDFromString(ctypes.c_wchar_p(s), ctypes.byref(g)):
            raise ValueError(f"Bad GUID: {s}")
        return g


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", wintypes.LARGE_INTEGER),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", ctypes.c_ushort),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", ctypes.c_ushort),
        ("Keyword", ctypes.c_uint64),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_ushort),
        ("HeaderType", ctypes.c_ushort),
        ("Flags", ctypes.c_ushort),
        ("EventProperty", ctypes.c_ushort),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", wintypes.LARGE_INTEGER),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_uint64),
        ("ActivityId", GUID),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("LoggerId", ctypes.c_ushort),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", ctypes.c_ushort),
        ("UserDataLength", ctypes.c_ushort),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_ushort),
        ("FieldTypeFlags", ctypes.c_ushort),
        ("Version", wintypes.ULONG),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", wintypes.LARGE_INTEGER),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER),
        ("InstanceId", wintypes.ULONG),
        ("ParentInstanceId", wintypes.ULONG),
        ("ParentGuid", GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", wintypes.ULONG),
        ("ClientContext", wintypes.ULONG),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("Version", wintypes.ULONG),
        ("ProviderVersion", wintypes.ULONG),
        ("NumberOfProcessors", wintypes.ULONG),
        ("EndTime", wintypes.LARGE_INTEGER),
        ("TimerResolution", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("StartBuffers", wintypes.ULONG),
        ("PointerSize", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("CpuSpeedInMHz", wintypes.ULONG),
        ("LoggerName", ctypes.c_void_p),
        ("LogFileName", ctypes.c_void_p),
        ("TimeZone", ctypes.c_byte * 176),
        ("BootTime", wintypes.LARGE_INTEGER),
        ("PerfFreq", wintypes.LARGE_INTEGER),
        ("StartTime", wintypes.LARGE_INTEGER),
        ("ReservedFlags", wintypes.ULONG),
        ("BuffersLost", wintypes.ULONG),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))
EVENT_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_TRACE))


class EVENT_TRACE_LOGFILE(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wintypes.LPWSTR),
        ("LoggerName", wintypes.LPWSTR),
        ("CurrentTime", ctypes.c_longlong),
        ("BuffersRead", wintypes.ULONG),
        ("ProcessTraceMode", wintypes.ULONG),
        ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", ctypes.c_void_p),
        ("BufferSize", wintypes.ULONG),
        ("Filled", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("EventCallback", ctypes.c_void_p),
        ("IsKernelTrace", wintypes.ULONG),
        ("Context", ctypes.c_void_p),
    ]


class ENABLE_TRACE_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("Version", wintypes.ULONG),
        ("EnableProperty", wintypes.ULONG),
        ("ControlFlags", wintypes.ULONG),
        ("SourceId", GUID),
        ("EnableFilterDesc", ctypes.c_void_p),
        ("FilterDescCount", wintypes.ULONG),
    ]


def _make_properties(session_name: str) -> ctypes.Array:
    """EVENT_TRACE_PROPERTIES + room for logger name."""
    name_bytes = (session_name + "\0").encode("utf-16-le")
    extra = max(256, len(name_bytes) + 2)
    total = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + extra
    buf = (ctypes.c_char * total)()
    props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES)).contents
    props.Wnode.BufferSize = total
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1  # QPC clock
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    ctypes.memmove(
        ctypes.addressof(buf) + props.LoggerNameOffset,
        name_bytes,
        len(name_bytes),
    )
    return buf


@dataclass(frozen=True)
class AdvancedHit:
    key: str
    kind: str
    pid: int
    name: str
    exe: str
    reason: str
    extra: str = ""


DEFAULT_WIN_SHOT_PROCS = (
    "screenclippinghost.exe",
    "snippingtool.exe",
    "snipoverlay.exe",
    "screensketch.exe",
)


def default_screenshot_dirs() -> list[Path]:
    home = Path.home()
    dirs = [
        home / "Pictures" / "Screenshots",
        home / "OneDrive" / "Pictures" / "Screenshots",
        home / "OneDrive" / "Desktop" / "Screenshots",
    ]
    # Also common localized / OneDrive consumer paths
    for p in home.glob("OneDrive*/Pictures/Screenshots"):
        dirs.append(p)
    # Unique existing + non-existing (create watch when folder appears)
    seen: set[str] = set()
    out: list[Path] = []
    for d in dirs:
        key = str(d).lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(d)
    return out


@dataclass
class AdvancedConfig:
    enabled: bool = True
    etw: bool = True
    module_scan: bool = True
    clipboard: bool = True
    window_classes: bool = True
    screenshots_folder: bool = True
    fast_win_shot: bool = True
    session_name: str = "CaptureDetectorETW"
    activity_timeout_sec: float = 4.0
    capture_dlls: tuple[str, ...] = DEFAULT_CAPTURE_DLLS
    class_patterns: tuple[str, ...] = DEFAULT_WINDOW_CLASSES
    allowlist: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWLIST))
    # Don't alert clipboard if image is smaller than this (bytes, raw DIB estimate)
    clipboard_min_bytes: int = 20_000
    win_shot_procs: tuple[str, ...] = DEFAULT_WIN_SHOT_PROCS
    screenshot_dirs: tuple[str, ...] = field(default_factory=tuple)
    screenshot_sticky_sec: float = 6.0
    fast_poll_sec: float = 0.1


# --- ETW monitor ---------------------------------------------------------------

class EtwCaptureMonitor:
    """Real-time ETW consumer for desktop duplication / graphics capture."""

    def __init__(
        self,
        cfg: AdvancedConfig,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.on_change = on_change
        self._lock = threading.Lock()
        # pid -> (reason, last_seen_monotonic, name, exe)
        self._active: dict[int, tuple[str, float, str, str]] = {}
        self._session_handle = TRACEHANDLE(0)
        self._trace_handle = TRACEHANDLE(0)
        self._running = False
        self._thread: threading.Thread | None = None
        self._ok = False
        self._error = ""
        self._callback_ref = None  # keep alive
        self._logfile_ref = None
        self._props_buf = None

    @property
    def available(self) -> bool:
        return self._ok

    @property
    def error(self) -> str:
        return self._error

    def start(self) -> bool:
        if not self.cfg.etw:
            self._error = "etw disabled in config"
            return False
        self._stop_stale_session()
        buf = _make_properties(self.cfg.session_name)
        self._props_buf = buf
        props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
        session_handle = TRACEHANDLE(0)
        advapi32.StartTraceW.argtypes = [
            ctypes.POINTER(TRACEHANDLE),
            wintypes.LPCWSTR,
            ctypes.POINTER(EVENT_TRACE_PROPERTIES),
        ]
        advapi32.StartTraceW.restype = wintypes.ULONG
        status = advapi32.StartTraceW(
            ctypes.byref(session_handle),
            self.cfg.session_name,
            props,
        )
        if status == ERROR_ALREADY_EXISTS:
            self._stop_stale_session()
            status = advapi32.StartTraceW(
                ctypes.byref(session_handle),
                self.cfg.session_name,
                props,
            )
        if status != 0:
            self._error = (
                f"StartTrace failed (winerr={status}). "
                "Run as Administrator for DXGI Desktop Duplication ETW."
            )
            LOG.warning(self._error)
            return False

        self._session_handle = session_handle
        providers = [
            (DXGKRNL_GUID, 0xFFFFFFFFFFFFFFFF),
            (GRAPHICS_CAPTURE_SERVER_GUID, 0xFFFFFFFFFFFFFFFF),
        ]
        advapi32.EnableTraceEx2.argtypes = [
            TRACEHANDLE,
            ctypes.POINTER(GUID),
            wintypes.ULONG,
            ctypes.c_ubyte,
            ctypes.c_uint64,
            ctypes.c_uint64,
            wintypes.ULONG,
            ctypes.c_void_p,
        ]
        advapi32.EnableTraceEx2.restype = wintypes.ULONG
        for guid_s, keywords in providers:
            guid = GUID.from_str(guid_s)
            params = ENABLE_TRACE_PARAMETERS()
            params.Version = 2
            rc = advapi32.EnableTraceEx2(
                session_handle,
                ctypes.byref(guid),
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                keywords,
                0,
                0,
                ctypes.byref(params),
            )
            if rc != 0:
                LOG.warning("EnableTraceEx2 %s failed winerr=%s", guid_s, rc)

        self._callback_ref = EVENT_RECORD_CALLBACK(self._on_event)
        logfile = EVENT_TRACE_LOGFILE()
        logfile.LoggerName = self.cfg.session_name
        logfile.ProcessTraceMode = (
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        )
        logfile.EventCallback = ctypes.cast(self._callback_ref, ctypes.c_void_p)
        self._logfile_ref = logfile

        advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILE)]
        advapi32.OpenTraceW.restype = TRACEHANDLE
        handle = advapi32.OpenTraceW(ctypes.byref(logfile))
        if handle == INVALID_PROCESSTRACE_HANDLE or handle == 0:
            err = kernel32.GetLastError()
            self._error = f"OpenTrace failed (handle={handle}, last_error={err})"
            LOG.error(self._error)
            self._control_stop()
            return False

        self._trace_handle = TRACEHANDLE(handle)
        self._running = True
        self._ok = True
        self._thread = threading.Thread(
            target=self._process_loop, name="etw-capture", daemon=True
        )
        self._thread.start()
        LOG.info(
            "ETW advanced sensors online (DxgKrnl OutputDuplication + Graphics-Capture-Server)"
        )
        return True

    def _process_loop(self) -> None:
        handles = (TRACEHANDLE * 1)(self._trace_handle)
        advapi32.ProcessTrace.argtypes = [
            ctypes.POINTER(TRACEHANDLE),
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.ProcessTrace.restype = wintypes.ULONG
        advapi32.ProcessTrace(handles, 1, None, None)
        LOG.debug("ETW ProcessTrace exited")

    def _on_event(self, record_ptr: ctypes._Pointer) -> None:
        if not record_ptr:
            return
        rec = record_ptr.contents
        hdr = rec.EventHeader
        pid = int(hdr.ProcessId)
        if pid == 0 or pid == 4:
            return
        eid = int(hdr.EventDescriptor.Id)
        provider = hdr.ProviderId
        # Identify provider roughly by first Data1 dword
        is_dxg = provider.Data1 == 0x802EC45A
        is_gcs = provider.Data1 == 0x7D0CBD25

        reason = ""
        action = ""
        if is_dxg:
            if eid in OUTDUPL_START_IDS:
                reason, action = "etw_dxgi_output_duplication_start", "start"
            elif eid in OUTDUPL_STOP_IDS:
                reason, action = "etw_dxgi_output_duplication_stop", "stop"
            elif eid in OUTDUPL_ACTIVE_IDS:
                reason, action = "etw_dxgi_output_duplication_active", "pulse"
            else:
                return
        elif is_gcs:
            reason, action = f"etw_graphics_capture_server_event_{eid}", "pulse"
        else:
            return

        name, exe = pid_info(pid)
        if name in self.cfg.allowlist or is_self_detector(pid):
            return

        now = time.monotonic()
        changed = False
        with self._lock:
            if action == "stop":
                if pid in self._active:
                    del self._active[pid]
                    changed = True
            else:
                prev = self._active.get(pid)
                self._active[pid] = (reason, now, name, exe)
                if prev is None:
                    changed = True

        if changed and self.on_change:
            try:
                self.on_change()
            except Exception:
                LOG.exception("on_change failed")

    def snapshot_hits(self) -> list[AdvancedHit]:
        now = time.monotonic()
        timeout = self.cfg.activity_timeout_sec
        hits: list[AdvancedHit] = []
        expired: list[int] = []
        with self._lock:
            for pid, (reason, last, name, exe) in list(self._active.items()):
                if now - last > timeout and "start" not in reason:
                    # pulse-only entries expire; keep explicit start until stop/timeout*2
                    if now - last > timeout:
                        expired.append(pid)
                        continue
                if now - last > timeout * 3:
                    expired.append(pid)
                    continue
                hits.append(
                    AdvancedHit(
                        key=f"etw:{pid}:{name}",
                        kind="etw",
                        pid=pid,
                        name=name,
                        exe=exe,
                        reason=reason,
                        extra="DXGI/Graphics Capture ETW",
                    )
                )
            for pid in expired:
                self._active.pop(pid, None)
        return hits

    def stop(self) -> None:
        self._running = False
        if self._trace_handle:
            try:
                advapi32.CloseTrace.argtypes = [TRACEHANDLE]
                advapi32.CloseTrace(self._trace_handle)
            except Exception:
                pass
            self._trace_handle = TRACEHANDLE(0)
        self._control_stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        self._ok = False

    def _control_stop(self) -> None:
        try:
            buf = _make_properties(self.cfg.session_name)
            props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
            advapi32.ControlTraceW.argtypes = [
                TRACEHANDLE,
                wintypes.LPCWSTR,
                ctypes.POINTER(EVENT_TRACE_PROPERTIES),
                wintypes.ULONG,
            ]
            advapi32.ControlTraceW.restype = wintypes.ULONG
            advapi32.ControlTraceW(
                self._session_handle if self._session_handle else 0,
                self.cfg.session_name,
                props,
                EVENT_TRACE_CONTROL_STOP,
            )
        except Exception:
            pass
        self._session_handle = TRACEHANDLE(0)

    def _stop_stale_session(self) -> None:
        buf = _make_properties(self.cfg.session_name)
        props = ctypes.cast(buf, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
        advapi32.ControlTraceW.argtypes = [
            TRACEHANDLE,
            wintypes.LPCWSTR,
            ctypes.POINTER(EVENT_TRACE_PROPERTIES),
            wintypes.ULONG,
        ]
        advapi32.ControlTraceW.restype = wintypes.ULONG
        advapi32.ControlTraceW(0, self.cfg.session_name, props, EVENT_TRACE_CONTROL_STOP)


# --- Module scan ---------------------------------------------------------------

def scan_capture_modules(cfg: AdvancedConfig) -> list[AdvancedHit]:
    if not cfg.module_scan:
        return []
    wanted = {d.lower() for d in cfg.capture_dlls}
    hits: list[AdvancedHit] = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = normalize_proc(proc.info.get("name") or "")
            if not name or name in cfg.allowlist:
                continue
            pid = int(proc.info["pid"])
            if is_self_detector(pid):
                continue
            exe = proc.info.get("exe") or ""
            matched: list[str] = []
            try:
                for mmap in proc.memory_maps(grouped=True):
                    path = (mmap.path or "").lower().replace("/", "\\")
                    base = path.rsplit("\\", 1)[-1]
                    if base in wanted:
                        matched.append(base)
            except (psutil.Error, OSError):
                continue
            if not matched:
                continue
            dlls = ",".join(sorted(set(matched)))
            hits.append(
                AdvancedHit(
                    key=f"mod:{pid}:{name}",
                    kind="module",
                    pid=pid,
                    name=name,
                    exe=exe,
                    reason=f"capture_dll_loaded:{dlls}",
                    extra=dlls,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return hits


# --- Window class scan ---------------------------------------------------------

EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)


def scan_window_classes(cfg: AdvancedConfig) -> list[AdvancedHit]:
    if not cfg.window_classes:
        return []
    patterns = tuple(p.lower() for p in cfg.class_patterns)
    hits: list[AdvancedHit] = []
    seen: set[int] = set()

    @EnumWindowsProc
    def _cb(hwnd: int, _lp: int) -> bool:
        buf = ctypes.create_unicode_buffer(256)
        if not user32.GetClassNameW(hwnd, buf, 256):
            return True
        cls = (buf.value or "").lower()
        if not any(p in cls for p in patterns):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in seen:
            return True
        seen.add(pid.value)
        name, exe = pid_info(pid.value)
        if name in cfg.allowlist:
            return True
        hits.append(
            AdvancedHit(
                key=f"wclass:{pid.value}:{name}",
                kind="window_class",
                pid=int(pid.value),
                name=name,
                exe=exe,
                reason=f"window_class:{buf.value}",
                extra=buf.value,
            )
        )
        return True

    user32.EnumWindows(_cb, 0)
    return hits


# --- Clipboard screenshot listener ---------------------------------------------

class ClipboardCaptureMonitor:
    """Detects screenshot-to-clipboard (PrintScreen / many tools)."""

    def __init__(
        self,
        cfg: AdvancedConfig,
        on_hit: Callable[[AdvancedHit], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.on_hit = on_hit
        self._thread: threading.Thread | None = None
        self._hwnd = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last_hit: AdvancedHit | None = None
        self._last_hit_at = 0.0
        self._wndproc_ref = None
        self._last_seq = 0

    def start(self) -> bool:
        if not self.cfg.clipboard:
            return False
        self._last_seq = int(user32.GetClipboardSequenceNumber())
        self._thread = threading.Thread(
            target=self._message_loop, name="clipboard-monitor", daemon=True
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._hwnd:
            user32.PostMessageW(self._hwnd, WM_QUIT, 0, 0)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)

    def snapshot_hits(self) -> list[AdvancedHit]:
        # Polling fallback (works even if message window failed)
        seq = int(user32.GetClipboardSequenceNumber())
        if seq != self._last_seq:
            self._last_seq = seq
            self._check_clipboard()
        with self._lock:
            if not self._last_hit:
                return []
            if time.monotonic() - self._last_hit_at > 8.0:
                return []
            return [self._last_hit]

    def _message_loop(self) -> None:
        wc = WNDCLASS()
        wc.lpfnWndProc = WNDPROC(self._wndproc)
        self._wndproc_ref = wc.lpfnWndProc
        wc.lpszClassName = "CaptureDetectorClipboardSink"
        wc.hInstance = kernel32.GetModuleHandleW(None)
        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom:
            # Class may already exist from prior run
            pass
        hwnd = user32.CreateWindowExW(
            0,
            wc.lpszClassName,
            "CaptureDetectorClipboardSink",
            0,
            0,
            0,
            0,
            0,
            wintypes.HWND(-3),  # HWND_MESSAGE
            None,
            wc.hInstance,
            None,
        )
        if not hwnd:
            LOG.info(
                "Clipboard listener window unavailable; using sequence-number polling"
            )
            while not self._stop.wait(0.5):
                pass
            return
        self._hwnd = hwnd
        if not user32.AddClipboardFormatListener(hwnd):
            LOG.warning("AddClipboardFormatListener failed")
        msg = wintypes.MSG()
        while not self._stop.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        if hwnd:
            user32.RemoveClipboardFormatListener(hwnd)
            user32.DestroyWindow(hwnd)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_CLIPBOARDUPDATE:
            self._check_clipboard()
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _check_clipboard(self) -> None:
        has_img = (
            user32.IsClipboardFormatAvailable(CF_DIB)
            or user32.IsClipboardFormatAvailable(CF_DIBV5)
            or user32.IsClipboardFormatAvailable(CF_BITMAP)
        )
        if not has_img:
            return
        owner = user32.GetClipboardOwner()
        pid = 0
        name, exe = "unknown.exe", ""
        if owner:
            pid_dw = wintypes.DWORD()
            user32.GetWindowThreadProcessId(owner, ctypes.byref(pid_dw))
            pid = int(pid_dw.value)
            name, exe = pid_info(pid)
        opener = user32.GetOpenClipboardWindow()
        if opener:
            pid_dw = wintypes.DWORD()
            user32.GetWindowThreadProcessId(opener, ctypes.byref(pid_dw))
            if pid_dw.value:
                pid = int(pid_dw.value)
                name, exe = pid_info(pid)

        if name in self.cfg.allowlist:
            return

        size_note = ""
        sz = 0
        if user32.OpenClipboard(None):
            try:
                h = user32.GetClipboardData(CF_DIB) or user32.GetClipboardData(CF_DIBV5)
                if h:
                    sz = int(kernel32.GlobalSize(h))
                    size_note = f"dib_bytes={sz}"
            finally:
                user32.CloseClipboard()

        # Ignore tiny clipboard images only when we know the size
        if sz and sz < self.cfg.clipboard_min_bytes:
            return

        # PrintScreen often has no clipboard owner (pid=0) — still alert
        if pid == 0:
            name, exe = "win32_printscreen_or_unknown.exe", ""

        hit = AdvancedHit(
            key=f"clip:{pid}:{name}:{int(time.time())}",
            kind="clipboard",
            pid=pid,
            name=name,
            exe=exe,
            reason="clipboard_image_screenshot",
            extra=size_note or "CF_DIB/CF_BITMAP present (Windows screenshot / tool)",
        )
        with self._lock:
            self._last_hit = hit
            self._last_hit_at = time.monotonic()
        LOG.warning(
            "Clipboard image capture suspected: %s pid=%s %s", name, pid, size_note
        )
        if self.on_hit:
            try:
                self.on_hit(hit)
            except Exception:
                LOG.exception("clipboard on_hit failed")


WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM_T, LPARAM_T)


class WNDCLASS(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HANDLE),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HANDLE),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM_T, LPARAM_T]
user32.DefWindowProcW.restype = LRESULT
user32.CreateWindowExW.restype = wintypes.HWND
kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalSize.restype = ctypes.c_size_t


# --- Windows built-in screenshot sensors ---------------------------------------

class WindowsScreenshotMonitor:
    """Catch Win+Shift+S / Win+PrtScn that the slow poll loop misses.

    - Fast 100ms process pulse for ScreenClippingHost / SnippingTool
    - Watch Pictures\\Screenshots for new PNG files (Win+PrtScn)
    """

    def __init__(self, cfg: AdvancedConfig) -> None:
        self.cfg = cfg
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hits: dict[str, tuple[AdvancedHit, float]] = {}
        self._known_files: set[str] = set()
        self._dirs: list[Path] = []

    def start(self) -> bool:
        if not (self.cfg.screenshots_folder or self.cfg.fast_win_shot):
            return False
        if self.cfg.screenshot_dirs:
            self._dirs = [Path(p) for p in self.cfg.screenshot_dirs]
        else:
            self._dirs = default_screenshot_dirs()
        # Seed existing files so we only alert on NEW ones
        for d in self._dirs:
            if not d.is_dir():
                continue
            for p in d.glob("*"):
                if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".bmp"}:
                    self._known_files.add(str(p.resolve()).lower())
        self._thread = threading.Thread(
            target=self._loop, name="win-screenshot-monitor", daemon=True
        )
        self._thread.start()
        LOG.info(
            "Windows screenshot monitor online (fast_proc=%s folder=%s dirs=%s)",
            self.cfg.fast_win_shot,
            self.cfg.screenshots_folder,
            [str(d) for d in self._dirs if d.is_dir()] or [str(d) for d in self._dirs[:2]],
        )
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def snapshot_hits(self) -> list[AdvancedHit]:
        now = time.monotonic()
        sticky = self.cfg.screenshot_sticky_sec
        out: list[AdvancedHit] = []
        with self._lock:
            expired = [k for k, (_, t) in self._hits.items() if now - t > sticky]
            for k in expired:
                del self._hits[k]
            for hit, _ in self._hits.values():
                out.append(hit)
        return out

    def _remember(self, hit: AdvancedHit) -> None:
        with self._lock:
            is_new = hit.key not in self._hits
            self._hits[hit.key] = (hit, time.monotonic())
        if is_new:
            LOG.warning("Windows screenshot: %s (%s)", hit.reason, hit.extra or hit.name)

    def _loop(self) -> None:
        targets = {normalize_proc(n) for n in self.cfg.win_shot_procs}
        interval = max(0.05, self.cfg.fast_poll_sec)
        folder_tick = 0.0
        while not self._stop.wait(interval):
            if self.cfg.fast_win_shot:
                self._pulse_procs(targets)
            now = time.monotonic()
            if self.cfg.screenshots_folder and (now - folder_tick) >= 0.4:
                folder_tick = now
                self._pulse_folders()

    def _pulse_procs(self, targets: set[str]) -> None:
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                name = normalize_proc(proc.info.get("name") or "")
                if name not in targets:
                    continue
                pid = int(proc.info["pid"])
                exe = proc.info.get("exe") or ""
                hit = AdvancedHit(
                    key=f"winshot:{name}",
                    kind="win_screenshot",
                    pid=pid,
                    name=name,
                    exe=exe,
                    reason="windows_snipping_process",
                    extra="Win+Shift+S / Snipping Tool overlay",
                )
                self._remember(hit)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _pulse_folders(self) -> None:
        for d in self._dirs:
            try:
                if not d.is_dir():
                    continue
                for p in d.iterdir():
                    if not p.is_file():
                        continue
                    if p.suffix.lower() not in {".png", ".jpg", ".jpeg", ".bmp"}:
                        continue
                    key = str(p.resolve()).lower()
                    if key in self._known_files:
                        continue
                    # Only treat as capture if file is recent (avoid old copies moved in)
                    try:
                        age = time.time() - p.stat().st_mtime
                    except OSError:
                        continue
                    self._known_files.add(key)
                    if age > 30:
                        continue
                    hit = AdvancedHit(
                        key=f"shotfile:{p.name}",
                        kind="win_screenshot",
                        pid=0,
                        name="win32_screenshot_file.exe",
                        exe="",
                        reason="windows_screenshots_folder_new_file",
                        extra=str(p),
                    )
                    self._remember(hit)
            except OSError:
                continue


# --- Facade --------------------------------------------------------------------

class AdvancedSensors:
    def __init__(self, cfg: AdvancedConfig) -> None:
        self.cfg = cfg
        self.etw = EtwCaptureMonitor(cfg)
        self.clipboard = ClipboardCaptureMonitor(cfg)
        self.win_shot = WindowsScreenshotMonitor(cfg)
        self._started = False

    def start(self) -> None:
        if not self.cfg.enabled:
            LOG.info("Advanced sensors disabled in config")
            return
        etw_ok = self.etw.start()
        clip_ok = self.clipboard.start()
        win_ok = self.win_shot.start()
        self._started = True
        LOG.info(
            "Advanced sensors: etw=%s clipboard=%s win_screenshot=%s module_scan=%s window_classes=%s",
            "on" if etw_ok else f"off ({self.etw.error or 'failed'})",
            "on" if clip_ok else "off",
            "on" if win_ok else "off",
            "on" if self.cfg.module_scan else "off",
            "on" if self.cfg.window_classes else "off",
        )

    def stop(self) -> None:
        self.etw.stop()
        self.clipboard.stop()
        self.win_shot.stop()
        self._started = False

    def collect(self) -> list[AdvancedHit]:
        if not self.cfg.enabled:
            return []
        hits: list[AdvancedHit] = []
        hits.extend(self.etw.snapshot_hits())
        hits.extend(self.clipboard.snapshot_hits())
        hits.extend(self.win_shot.snapshot_hits())
        hits.extend(scan_capture_modules(self.cfg))
        hits.extend(scan_window_classes(self.cfg))
        by_key: dict[str, AdvancedHit] = {}
        for h in hits:
            key = h.key
            if h.kind == "clipboard":
                key = f"clip:{h.pid}:{h.name}"
                h = AdvancedHit(
                    key=key,
                    kind=h.kind,
                    pid=h.pid,
                    name=h.name,
                    exe=h.exe,
                    reason=h.reason,
                    extra=h.extra,
                )
            by_key[key] = h
        return list(by_key.values())


def advanced_config_from_dict(raw: dict | None) -> AdvancedConfig:
    raw = raw or {}
    allow = raw.get("allowlist")
    dlls = raw.get("capture_dlls")
    classes = raw.get("window_class_patterns")
    win_procs = raw.get("win_shot_procs")
    shot_dirs = raw.get("screenshot_dirs")
    return AdvancedConfig(
        enabled=bool(raw.get("enabled", True)),
        etw=bool(raw.get("etw", True)),
        module_scan=bool(raw.get("module_scan", True)),
        clipboard=bool(raw.get("clipboard", True)),
        window_classes=bool(raw.get("window_classes", True)),
        screenshots_folder=bool(raw.get("screenshots_folder", True)),
        fast_win_shot=bool(raw.get("fast_win_shot", True)),
        session_name=str(raw.get("session_name", "CaptureDetectorETW")),
        activity_timeout_sec=float(raw.get("activity_timeout_sec", 4.0)),
        capture_dlls=tuple(dlls) if dlls else DEFAULT_CAPTURE_DLLS,
        class_patterns=tuple(classes) if classes else DEFAULT_WINDOW_CLASSES,
        allowlist={normalize_proc(x) for x in (allow or DEFAULT_ALLOWLIST)},
        clipboard_min_bytes=int(raw.get("clipboard_min_bytes", 20_000)),
        win_shot_procs=tuple(win_procs) if win_procs else DEFAULT_WIN_SHOT_PROCS,
        screenshot_dirs=tuple(shot_dirs) if shot_dirs else tuple(),
        screenshot_sticky_sec=float(raw.get("screenshot_sticky_sec", 6.0)),
        fast_poll_sec=float(raw.get("fast_poll_sec", 0.1)),
    )
