"""
Keylogger detection sensors.

Layers:
  1. Known keylogger / monitoring tool process names
  2. Path + command-line heuristics (keylog, pynput, keyboard.hook, …)
  3. Suspicious hook DLLs loaded into a process
  4. (Optional) processes with open \\Device\\KeyboardClass* handles
"""

from __future__ import annotations

import ctypes
import logging
import os
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Iterable

import psutil

from advanced import AdvancedHit, is_self_detector, normalize_proc, pid_info

LOG = logging.getLogger("capture-detector.keylogger")

ntdll = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32

SystemExtendedHandleInformation = 64
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_DUP_HANDLE = 0x0040
DUPLICATE_SAME_ACCESS = 0x2

DEFAULT_KEYLOGGER_PROCS = (
    "keylogger.exe",
    "keylog.exe",
    "refog.exe",
    "actualkeylogger.exe",
    "kidlogger.exe",
    "revealerkeylogger.exe",
    "spyrix.exe",
    "ardamax.exe",
    "perfectkeylogger.exe",
    "bestfrekeylogger.exe",
    "staffcop.exe",
    "softactivity.exe",
    "hoverwatch.exe",
    "mspy.exe",
    "theef.exe",
    "ghostkeylogger.exe",
    "keycapture.exe",
    "keycapturer.exe",
    "keystroke.exe",
    "keystrokes.exe",
    "inputlogger.exe",
    "kbhook.exe",
    "keyboardhook.exe",
)

DEFAULT_CMDLINE_PATTERNS = (
    "keylogger",
    "key-logger",
    "key_logger",
    "keystroke log",
    "keystroke_log",
    "pynput",
    "from keyboard import",
    "import keyboard",
    "keyboard.hook",
    "keyboard.on_press",
    "getasynckeystate",
    "setwindowshookex",
    "wh_keyboard_ll",
    "wh_keyboard",
    "installkeybdhook",
    "keyhistory",
    "pyxhook",
    "\\keylog.exe",
    "/keylog.exe",
    " keylog.exe",
    "keylog.py",
)

DEFAULT_PATH_PATTERNS = (
    "keylog",
    "keylogger",
    "key-logger",
    "key_logger",
    "keystroke",
    "kbdlog",
    "inputlogger",
)

DEFAULT_HOOK_DLLS = (
    "interception.dll",
    "keyboardhook.dll",
    "kbdhook.dll",
    "keyhook.dll",
    "keylog.dll",
    "keylogger.dll",
    "hkhook.dll",
)

DEFAULT_KEYLOG_ALLOWLIST = (
    "textinputhost.exe",
    "ctfmon.exe",
    "tabtip.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "explorer.exe",
    "dwm.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "powertoys.exe",
    "powertoys.keyboardmanagerengine.exe",
    "powertoys.settings.exe",
    "autohotkey.exe",
    "autohotkey64.exe",
    "autohotkey32.exe",
    "autohotkeyux64.exe",
    "phraseexpress.exe",
    "espanso.exe",
)


@dataclass
class KeyloggerConfig:
    enabled: bool = True
    known_processes: tuple[str, ...] = DEFAULT_KEYLOGGER_PROCS
    cmdline_patterns: tuple[str, ...] = DEFAULT_CMDLINE_PATTERNS
    path_patterns: tuple[str, ...] = DEFAULT_PATH_PATTERNS
    hook_dlls: tuple[str, ...] = DEFAULT_HOOK_DLLS
    allowlist: set[str] = field(default_factory=lambda: set(DEFAULT_KEYLOG_ALLOWLIST))
    scan_modules: bool = True
    scan_keyboard_handles: bool = True
    sticky_sec: float = 8.0
    poll_sec: float = 1.0


def keylogger_config_from_dict(raw: dict | None) -> KeyloggerConfig:
    raw = raw or {}
    allow = raw.get("allowlist")
    return KeyloggerConfig(
        enabled=bool(raw.get("enabled", True)),
        known_processes=tuple(
            normalize_proc(p)
            for p in (raw.get("known_processes") or DEFAULT_KEYLOGGER_PROCS)
        ),
        cmdline_patterns=tuple(
            str(p).lower()
            for p in (raw.get("cmdline_patterns") or DEFAULT_CMDLINE_PATTERNS)
        ),
        path_patterns=tuple(
            str(p).lower()
            for p in (raw.get("path_patterns") or DEFAULT_PATH_PATTERNS)
        ),
        hook_dlls=tuple(
            str(p).lower() for p in (raw.get("hook_dlls") or DEFAULT_HOOK_DLLS)
        ),
        allowlist={normalize_proc(x) for x in (allow or DEFAULT_KEYLOG_ALLOWLIST)},
        scan_modules=bool(raw.get("scan_modules", True)),
        scan_keyboard_handles=bool(raw.get("scan_keyboard_handles", True)),
        sticky_sec=float(raw.get("sticky_sec", 8.0)),
        poll_sec=float(raw.get("poll_sec", 1.0)),
    )


def _match_any(text: str, patterns: Iterable[str]) -> str | None:
    low = (text or "").lower()
    for pat in patterns:
        if pat in low:
            return pat
    return None


def scan_keylogger_heuristics(cfg: KeyloggerConfig) -> list[AdvancedHit]:
    if not cfg.enabled:
        return []
    known = set(cfg.known_processes)
    hits: list[AdvancedHit] = []
    seen: set[int] = set()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pid = int(proc.info["pid"])
            name = normalize_proc(proc.info.get("name") or "")
            exe = proc.info.get("exe") or ""
            if not name or pid in seen:
                continue
            if name in cfg.allowlist or is_self_detector(pid):
                continue

            reasons: list[str] = []
            extra_bits: list[str] = []

            if name in known:
                reasons.append("known_keylogger_process")

            path_hit = _match_any(exe, cfg.path_patterns)
            if path_hit:
                reasons.append(f"path_pattern:{path_hit}")

            name_hit = _match_any(name, cfg.path_patterns)
            if name_hit:
                reasons.append(f"name_pattern:{name_hit}")

            cmdline = ""
            try:
                cmdline = " ".join(proc.cmdline() or [])
            except (psutil.Error, OSError):
                cmdline = ""
            cmd_hit = _match_any(cmdline, cfg.cmdline_patterns)
            if cmd_hit:
                reasons.append(f"cmdline_pattern:{cmd_hit}")
                extra_bits.append(cmdline[:240])

            if cfg.scan_modules:
                try:
                    wanted = set(cfg.hook_dlls)
                    matched = []
                    for mmap in proc.memory_maps(grouped=True):
                        base = (mmap.path or "").lower().replace("/", "\\").rsplit(
                            "\\", 1
                        )[-1]
                        if base in wanted:
                            matched.append(base)
                    if matched:
                        reasons.append(
                            "hook_dll_loaded:" + ",".join(sorted(set(matched)))
                        )
                except (psutil.Error, OSError):
                    pass

            if (cmd_hit or path_hit) and any(
                x in exe.lower()
                for x in ("\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\")
            ):
                reasons.append("suspicious_temp_path")

            if not reasons:
                continue
            seen.add(pid)
            hits.append(
                AdvancedHit(
                    key=f"keylog:{pid}:{name}",
                    kind="keylogger",
                    pid=pid,
                    name=name,
                    exe=exe,
                    reason="+".join(dict.fromkeys(reasons)),
                    extra=" | ".join(extra_bits) if extra_bits else exe,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return hits


class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_size_t),
        ("HandleValue", ctypes.c_size_t),
        ("GrantedAccess", wintypes.ULONG),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectTypeIndex", wintypes.USHORT),
        ("HandleAttributes", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]


def _object_name(handle: int) -> str:
    """Return NT object name for a handle, or ''."""
    size = 1024
    while size <= 16384:
        buf = ctypes.create_string_buffer(size)
        ret = wintypes.ULONG(0)
        st = ctypes.c_long(
            ntdll.NtQueryObject(handle, 1, buf, size, ctypes.byref(ret))
        ).value
        if st == ctypes.c_long(0xC0000004).value:  # length mismatch
            size = max(size * 2, ret.value + 64)
            continue
        if st != 0:
            return ""
        length = int.from_bytes(buf.raw[0:2], "little")
        if length < 2:
            return ""
        # UNICODE_STRING: Length, MaximumLength, Buffer (pointer at offset 8 on x64)
        ptr = int.from_bytes(buf.raw[8:16], "little")
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr, length // 2)
        except (ValueError, OSError):
            return ""
    return ""


def scan_keyboard_device_handles(cfg: KeyloggerConfig) -> list[AdvancedHit]:
    """Best-effort scan for processes holding KeyboardClass device handles."""
    if not cfg.enabled or not cfg.scan_keyboard_handles:
        return []

    size = 0x200000
    buf = ctypes.create_string_buffer(size)
    ret_len = wintypes.ULONG(0)
    for _ in range(6):
        st = ctypes.c_long(
            ntdll.NtQuerySystemInformation(
                SystemExtendedHandleInformation,
                buf,
                size,
                ctypes.byref(ret_len),
            )
        ).value
        if st == 0:
            break
        if st == ctypes.c_long(0xC0000004).value:
            size = max(size * 2, ret_len.value + 0x10000)
            buf = ctypes.create_string_buffer(size)
            continue
        LOG.debug("Keyboard handle scan unavailable (NTSTATUS=0x%08X)", st & 0xFFFFFFFF)
        return []
    else:
        return []

    number = ctypes.cast(buf, ctypes.POINTER(ctypes.c_size_t))[0]
    offset = ctypes.sizeof(ctypes.c_size_t) * 2
    entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)

    candidates: set[int] = set()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = normalize_proc(proc.info.get("name") or "")
            pid = int(proc.info["pid"])
            if name in cfg.allowlist or is_self_detector(pid) or pid <= 4:
                continue
            candidates.add(pid)
        except (psutil.Error, OSError):
            continue

    hits_by_pid: dict[int, str] = {}
    budget = 2000
    resolved = 0
    my_pid = os.getpid()

    for i in range(min(int(number), 1_000_000)):
        if resolved >= budget:
            break
        entry = SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.from_address(
            ctypes.addressof(buf) + offset + i * entry_size
        )
        pid = int(entry.UniqueProcessId)
        if pid not in candidates or pid == my_pid:
            continue

        h_proc = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE, False, pid
        )
        if not h_proc:
            continue
        try:
            dup = wintypes.HANDLE()
            if not kernel32.DuplicateHandle(
                h_proc,
                ctypes.c_void_p(entry.HandleValue),
                kernel32.GetCurrentProcess(),
                ctypes.byref(dup),
                0,
                False,
                DUPLICATE_SAME_ACCESS,
            ):
                continue
            try:
                resolved += 1
                raw = _object_name(int(dup.value))
                low = raw.lower()
                if "keyboardclass" in low or "kbdclass" in low:
                    hits_by_pid[pid] = raw
            finally:
                kernel32.CloseHandle(dup)
        finally:
            kernel32.CloseHandle(h_proc)

    hits: list[AdvancedHit] = []
    for pid, obj_name in hits_by_pid.items():
        name, exe = pid_info(pid)
        if name in cfg.allowlist:
            continue
        hits.append(
            AdvancedHit(
                key=f"keydev:{pid}:{name}",
                kind="keylogger",
                pid=pid,
                name=name,
                exe=exe,
                reason="keyboard_device_handle",
                extra=obj_name,
            )
        )
    return hits


class KeyloggerMonitor:
    """Background poller for keylogger indicators."""

    def __init__(self, cfg: KeyloggerConfig) -> None:
        self.cfg = cfg
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hits: dict[str, tuple[AdvancedHit, float]] = {}

    def start(self) -> bool:
        if not self.cfg.enabled:
            return False
        self._thread = threading.Thread(
            target=self._loop, name="keylogger-monitor", daemon=True
        )
        self._thread.start()
        LOG.info(
            "Keylogger monitor online (handles=%s modules=%s)",
            self.cfg.scan_keyboard_handles,
            self.cfg.scan_modules,
        )
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)

    def snapshot_hits(self) -> list[AdvancedHit]:
        now = time.monotonic()
        sticky = self.cfg.sticky_sec
        with self._lock:
            expired = [k for k, (_, t) in self._hits.items() if now - t > sticky]
            for k in expired:
                del self._hits[k]
            return [h for h, _ in self._hits.values()]

    def _remember(self, hit: AdvancedHit) -> None:
        with self._lock:
            is_new = hit.key not in self._hits
            self._hits[hit.key] = (hit, time.monotonic())
        if is_new:
            LOG.warning(
                "KEYLOGGER INDICATOR: %s pid=%s (%s)", hit.name, hit.pid, hit.reason
            )

    def _loop(self) -> None:
        handle_tick = 0.0
        while not self._stop.wait(self.cfg.poll_sec):
            for hit in scan_keylogger_heuristics(self.cfg):
                self._remember(hit)
            now = time.monotonic()
            if self.cfg.scan_keyboard_handles and (now - handle_tick) >= 5.0:
                handle_tick = now
                try:
                    for hit in scan_keyboard_device_handles(self.cfg):
                        self._remember(hit)
                except Exception:
                    LOG.debug("keyboard handle scan error", exc_info=True)


def scan_keyloggers_once(cfg: KeyloggerConfig) -> list[AdvancedHit]:
    hits = scan_keylogger_heuristics(cfg)
    try:
        hits.extend(scan_keyboard_device_handles(cfg))
    except Exception:
        LOG.debug("keyboard handle scan error", exc_info=True)
    return list({h.key: h for h in hits}.values())
