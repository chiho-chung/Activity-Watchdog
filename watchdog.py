"""
Capture Detector — watch for processes that screenshot or record the screen.

Detects (basic):
  1. Known capture / recording process names
  2. Capture-related command-line flags (ffmpeg gdigrab, etc.)
  3. Capture-related window titles (Snipping Tool, OBS, screen share UIs)

Detects (advanced — see advanced.py):
  4. ETW DXGI Desktop Duplication + Graphics Capture Server
  5. Graphics Capture DLLs loaded in unexpected processes
  6. Clipboard image (PrintScreen / tool → clipboard)
  7. Capture-related window class names
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import logging
import re
import signal
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import mss
import psutil
import yaml
from PIL import Image

from advanced import AdvancedConfig, AdvancedSensors, advanced_config_from_dict
from keylogger_detect import (
    KeyloggerConfig,
    KeyloggerMonitor,
    keylogger_config_from_dict,
    scan_keyloggers_once,
)

LOG = logging.getLogger("capture-detector")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


@dataclass
class Config:
    output_dir: Path = Path("alerts")
    poll_interval: float = 1.0
    evidence_snapshot: bool = True
    scan_command_lines: bool = True
    known_capture_processes: list[str] = field(default_factory=list)
    cmdline_only_processes: set[str] = field(default_factory=set)
    cmdline_patterns: list[str] = field(default_factory=list)
    window_title_patterns: list[str] = field(default_factory=list)
    advanced: AdvancedConfig = field(default_factory=AdvancedConfig)
    keylogger: KeyloggerConfig = field(default_factory=KeyloggerConfig)

    @classmethod
    def from_yaml(cls, path: Path) -> "Config":
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        cfg = cls()
        cfg.output_dir = Path(raw.get("output_dir", cfg.output_dir))
        cfg.poll_interval = float(raw.get("poll_interval", cfg.poll_interval))
        cfg.evidence_snapshot = bool(
            raw.get("evidence_snapshot", cfg.evidence_snapshot)
        )
        cfg.scan_command_lines = bool(
            raw.get("scan_command_lines", cfg.scan_command_lines)
        )
        cfg.known_capture_processes = [
            normalize_proc(p) for p in (raw.get("known_capture_processes") or [])
        ]
        cfg.cmdline_only_processes = {
            normalize_proc(p) for p in (raw.get("cmdline_only_processes") or [])
        }
        cfg.cmdline_patterns = [
            str(p).lower() for p in (raw.get("cmdline_patterns") or [])
        ]
        cfg.window_title_patterns = [
            str(p).lower() for p in (raw.get("window_title_patterns") or [])
        ]
        cfg.advanced = advanced_config_from_dict(raw.get("advanced") or {})
        cfg.keylogger = keylogger_config_from_dict(raw.get("keylogger") or {})
        return cfg


def normalize_proc(name: str) -> str:
    n = name.strip().lower()
    if n and not n.endswith(".exe"):
        n += ".exe"
    return n


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def safe_name(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._+-]+", "_", text)[:80]


# --- Window enumeration (capture UI detection) ---------------------------------

EnumWindowsProc = ctypes.WINFUNCTYPE(
    ctypes.c_bool, wintypes.HWND, wintypes.LPARAM
)


@dataclass(frozen=True)
class WindowHit:
    hwnd: int
    title: str
    pid: int
    process_name: str
    exe: str


def _pid_to_name(pid: int) -> tuple[str, str]:
    try:
        p = psutil.Process(pid)
        return normalize_proc(p.name()), p.exe()
    except (psutil.Error, OSError):
        return "unknown.exe", ""


def enumerate_capture_windows(patterns: list[str]) -> list[WindowHit]:
    if not patterns:
        return []
    hits: list[WindowHit] = []

    @EnumWindowsProc
    def _callback(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value or ""
        low = title.lower()
        if not any(pat in low for pat in patterns):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        name, exe = _pid_to_name(pid.value)
        hits.append(
            WindowHit(
                hwnd=int(hwnd),
                title=title,
                pid=int(pid.value),
                process_name=name,
                exe=exe,
            )
        )
        return True

    user32.EnumWindows(_callback, 0)
    return hits


# --- Process scanning ----------------------------------------------------------

@dataclass(frozen=True)
class ProcessHit:
    pid: int
    name: str
    exe: str
    cmdline: str
    reason: str
    parent_name: str
    parent_pid: int


def _cmdline_of(proc: psutil.Process) -> str:
    try:
        parts = proc.cmdline()
        return " ".join(parts) if parts else ""
    except (psutil.Error, OSError):
        return ""


def _parent_info(proc: psutil.Process) -> tuple[str, int]:
    try:
        parent = proc.parent()
        if parent:
            return normalize_proc(parent.name()), parent.pid
    except (psutil.Error, OSError):
        pass
    return "", 0


def scan_processes(cfg: Config) -> list[ProcessHit]:
    known = set(cfg.known_capture_processes)
    cmdline_only = cfg.cmdline_only_processes
    patterns = [p.lower() for p in cfg.cmdline_patterns]
    hits: list[ProcessHit] = []
    seen: set[int] = set()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            name = normalize_proc(info.get("name") or "")
            exe = info.get("exe") or ""
            if not name:
                continue

            # Never flag this detector itself
            if name == "python.exe":
                try:
                    cl = " ".join(proc.cmdline()).lower()
                except (psutil.Error, OSError):
                    cl = ""
                if "watchdog.py" in cl:
                    continue

            cmdline = ""
            if cfg.scan_command_lines:
                cmdline = _cmdline_of(proc)
            low_cmd = cmdline.lower()

            reason = ""
            name_match = name in known
            cmd_match = bool(patterns) and any(p in low_cmd for p in patterns)

            if name_match and name in cmdline_only:
                # Browsers / chat: only when cmdline looks like capture
                if cmd_match:
                    matched = next(p for p in patterns if p in low_cmd)
                    reason = f"cmdline_only+pattern:{matched}"
            elif name_match and name not in cmdline_only:
                reason = "known_capture_process"
                if cmd_match:
                    matched = next(p for p in patterns if p in low_cmd)
                    reason += f"+cmdline:{matched}"
            elif cmd_match and name not in cmdline_only:
                # Unknown tool but cmdline screams capture
                matched = next(p for p in patterns if p in low_cmd)
                reason = f"cmdline_pattern:{matched}"

            if not reason:
                continue
            if pid in seen:
                continue
            seen.add(pid)
            parent_name, parent_pid = _parent_info(proc)
            hits.append(
                ProcessHit(
                    pid=pid,
                    name=name,
                    exe=exe,
                    cmdline=cmdline,
                    reason=reason,
                    parent_name=parent_name,
                    parent_pid=parent_pid,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return hits


# --- Alerting ------------------------------------------------------------------

@dataclass(frozen=True)
class Alert:
    kind: str  # process | window
    key: str
    summary: str
    detail: dict


class CaptureDetector:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._stop = threading.Event()
        self._active_keys: set[str] = set()
        self._log_path = cfg.output_dir / "alerts.csv"
        self._csv_ready = False
        self._advanced = AdvancedSensors(cfg.advanced)
        self._keylogger = KeyloggerMonitor(cfg.keylogger)

    def stop(self) -> None:
        self._stop.set()
        self._advanced.stop()
        self._keylogger.stop()

    def _ensure_csv(self) -> None:
        if self._csv_ready:
            return
        self.cfg.output_dir.mkdir(parents=True, exist_ok=True)
        new_file = not self._log_path.exists()
        if new_file:
            with self._log_path.open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(
                    [
                        "timestamp",
                        "event",
                        "kind",
                        "pid",
                        "name",
                        "exe",
                        "reason",
                        "parent",
                        "cmdline_or_title",
                        "evidence",
                    ]
                )
        self._csv_ready = True

    def _write_row(self, row: list[str]) -> None:
        self._ensure_csv()
        with self._log_path.open("a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(row)

    def _snapshot(self, tag: str) -> str:
        if not self.cfg.evidence_snapshot:
            return ""
        try:
            self.cfg.output_dir.mkdir(parents=True, exist_ok=True)
            path = self.cfg.output_dir / f"evidence_{stamp()}_{safe_name(tag)}.jpg"
            with mss.mss() as sct:
                mon = sct.monitors[1]
                shot = sct.grab(mon)
                img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
                img.save(path, quality=85)
            return str(path)
        except Exception:
            LOG.exception("Evidence snapshot failed")
            return ""

    def _alert_start(self, alert: Alert) -> None:
        LOG.warning("CAPTURE DETECTED [%s] %s", alert.kind, alert.summary)
        evidence = self._snapshot(alert.key)
        d = alert.detail
        self._write_row(
            [
                datetime.now().isoformat(timespec="seconds"),
                "START",
                alert.kind,
                str(d.get("pid", "")),
                str(d.get("name", "")),
                str(d.get("exe", "")),
                str(d.get("reason", "")),
                str(d.get("parent", "")),
                str(d.get("extra", ""))[:500],
                evidence,
            ]
        )
        print(
            f"\n*** CAPTURE DETECTED ***\n"
            f"  type     : {alert.kind}\n"
            f"  process  : {d.get('name')} (pid {d.get('pid')})\n"
            f"  path     : {d.get('exe')}\n"
            f"  reason   : {d.get('reason')}\n"
            f"  parent   : {d.get('parent')}\n"
            f"  detail   : {d.get('extra')}\n"
            f"  evidence : {evidence or '(disabled)'}\n"
        )

    def _alert_stop(self, alert: Alert) -> None:
        LOG.info("Capture activity ended [%s] %s", alert.kind, alert.summary)
        d = alert.detail
        self._write_row(
            [
                datetime.now().isoformat(timespec="seconds"),
                "STOP",
                alert.kind,
                str(d.get("pid", "")),
                str(d.get("name", "")),
                str(d.get("exe", "")),
                str(d.get("reason", "")),
                str(d.get("parent", "")),
                str(d.get("extra", ""))[:500],
                "",
            ]
        )

    def _collect(self) -> dict[str, Alert]:
        found: dict[str, Alert] = {}
        pids_flagged: set[int] = set()

        for hit in scan_processes(self.cfg):
            key = f"proc:{hit.pid}:{hit.name}"
            pids_flagged.add(hit.pid)
            found[key] = Alert(
                kind="process",
                key=key,
                summary=f"{hit.name} pid={hit.pid} ({hit.reason})",
                detail={
                    "pid": hit.pid,
                    "name": hit.name,
                    "exe": hit.exe,
                    "reason": hit.reason,
                    "parent": f"{hit.parent_name} ({hit.parent_pid})"
                    if hit.parent_pid
                    else "",
                    "extra": hit.cmdline,
                },
            )

        for win in enumerate_capture_windows(self.cfg.window_title_patterns):
            key = f"win:{win.pid}:{win.hwnd}"
            proc_key = f"proc:{win.pid}:{win.process_name}"
            if proc_key in found:
                continue
            pids_flagged.add(win.pid)
            found[key] = Alert(
                kind="window",
                key=key,
                summary=f'{win.process_name} window="{win.title}"',
                detail={
                    "pid": win.pid,
                    "name": win.process_name,
                    "exe": win.exe,
                    "reason": "window_title_match",
                    "parent": "",
                    "extra": win.title,
                },
            )

        for adv in self._advanced.collect():
            if adv.pid in pids_flagged and adv.kind == "module":
                continue
            found[adv.key] = Alert(
                kind=adv.kind,
                key=adv.key,
                summary=f"{adv.name} pid={adv.pid} ({adv.reason})",
                detail={
                    "pid": adv.pid,
                    "name": adv.name,
                    "exe": adv.exe,
                    "reason": adv.reason,
                    "parent": "",
                    "extra": adv.extra,
                },
            )
            if adv.pid:
                pids_flagged.add(adv.pid)

        for kl in self._keylogger.snapshot_hits():
            found[kl.key] = Alert(
                kind=kl.kind,
                key=kl.key,
                summary=f"{kl.name} pid={kl.pid} ({kl.reason})",
                detail={
                    "pid": kl.pid,
                    "name": kl.name,
                    "exe": kl.exe,
                    "reason": kl.reason,
                    "parent": "",
                    "extra": kl.extra,
                },
            )
        return found

    def run(self) -> None:
        self.cfg.output_dir.mkdir(parents=True, exist_ok=True)
        self._ensure_csv()
        self._advanced.start()
        self._keylogger.start()
        LOG.info(
            "Watching for screen capture / recording / keyloggers | alerts → %s",
            self.cfg.output_dir.resolve(),
        )
        LOG.info(
            "Basic: %d known names | cmdline=%s | titles=%d | advanced=%s | keylogger=%s",
            len(self.cfg.known_capture_processes),
            self.cfg.scan_command_lines,
            len(self.cfg.window_title_patterns),
            self.cfg.advanced.enabled,
            self.cfg.keylogger.enabled,
        )

        current = self._collect()
        for key, alert in current.items():
            self._alert_start(alert)
        self._active_keys = set(current)

        while not self._stop.is_set():
            current = self._collect()
            cur_keys = set(current)

            for key in cur_keys - self._active_keys:
                self._alert_start(current[key])

            for key in self._active_keys - cur_keys:
                parts = key.split(":")
                kind = parts[0] if parts else "unknown"
                self._alert_stop(
                    Alert(
                        kind=kind,
                        key=key,
                        summary=key,
                        detail={
                            "pid": parts[1] if len(parts) > 1 else "",
                            "name": parts[2] if len(parts) > 2 else "",
                            "exe": "",
                            "reason": "ended",
                            "parent": "",
                            "extra": "",
                        },
                    )
                )

            self._active_keys = cur_keys
            self._stop.wait(self.cfg.poll_interval)

        self._advanced.stop()
        self._keylogger.stop()
        LOG.info("Detector stopped. Log: %s", self._log_path.resolve())


def scan_once(cfg: Config) -> int:
    """Print a one-shot report of current capture-related activity."""
    sensors = AdvancedSensors(cfg.advanced)
    etw_ok = False
    etw_error = ""
    if cfg.advanced.enabled and cfg.advanced.etw:
        etw_ok = sensors.etw.start()
        etw_error = sensors.etw.error
        if etw_ok:
            # Give ETW a moment to deliver any already-active duplication events
            time.sleep(1.2)
    try:
        procs = scan_processes(cfg)
        wins = enumerate_capture_windows(cfg.window_title_patterns)
        adv = sensors.collect()
        keylogs = scan_keyloggers_once(cfg.keylogger)
    finally:
        sensors.stop()

    if not procs and not wins and not adv and not keylogs:
        print("No screen-capture / keylogger activity found right now.")
        if cfg.advanced.etw and not etw_ok:
            print(f"Note: ETW advanced sensor off - {etw_error or 'start failed'}")
            print("      Run as Administrator for DXGI Desktop Duplication detection.")
        elif etw_ok:
            print("ETW was online for this scan (no active DXGI/Graphics Capture events).")
        print("Tip: use  python watchdog.py run  for continuous watching.")
        return 0

    if procs:
        print("Processes (basic):")
        for h in procs:
            print(f"  pid {h.pid:>6}  {h.name:<28}  {h.reason}")
            if h.exe:
                print(f"           path: {h.exe}")
            if h.cmdline:
                print(f"           cmd : {h.cmdline[:200]}")
            if h.parent_pid:
                print(f"           parent: {h.parent_name} ({h.parent_pid})")
    if wins:
        print("Windows (title):")
        for w in wins:
            print(f"  pid {w.pid:>6}  {w.process_name:<28}  \"{w.title}\"")
    if adv:
        print("Advanced:")
        for a in adv:
            print(f"  pid {a.pid:>6}  {a.name:<28}  [{a.kind}] {a.reason}")
            if a.exe:
                print(f"           path: {a.exe}")
            if a.extra:
                print(f"           detail: {a.extra}")
    if keylogs:
        print("Keylogger indicators:")
        for a in keylogs:
            print(f"  pid {a.pid:>6}  {a.name:<28}  [{a.kind}] {a.reason}")
            if a.exe:
                print(f"           path: {a.exe}")
            if a.extra:
                print(f"           detail: {a.extra}")
    if cfg.advanced.etw:
        if etw_ok:
            print("\nETW: online for this scan (DxgKrnl + Graphics-Capture-Server).")
        else:
            print(
                f"\nNote: ETW off - {etw_error or 'start failed'} "
                "(elevate for full DXGI duplication coverage)"
            )
    print("Tip: use  python watchdog.py run  for continuous watching (Ctrl+C to stop).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Detect which processes are taking screenshots or recording the screen."
        )
    )
    p.add_argument(
        "-c",
        "--config",
        type=Path,
        default=Path("config.yaml"),
        help="Path to config.yaml",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("run", help="Watch continuously and alert (default)")
    sub.add_parser("scan", help="One-shot scan — print matches and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    if not args.config.exists():
        LOG.error("Config not found: %s", args.config)
        return 1

    cfg = Config.from_yaml(args.config)
    cmd = args.cmd or "run"

    if cmd == "scan":
        return scan_once(cfg)

    detector = CaptureDetector(cfg)

    def _handle(sig: int, _frame: object) -> None:
        LOG.info("Signal %s — shutting down…", sig)
        detector.stop()

    signal.signal(signal.SIGINT, _handle)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle)

    detector.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
