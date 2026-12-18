# Capture Detector

Finds **which processes are taking screenshots or recording your screen**.

## Detection layers

| Layer | What it catches | Needs Admin? |
|-------|-----------------|--------------|
| Process names | OBS, ShareX, Snipping Tool, Game Bar, … | No |
| Command lines | `ffmpeg gdigrab`, capture flags | No |
| Window titles | “snipping”, “you are sharing”, … | No |
| **ETW DXGI Output Duplication** | Renamed / custom tools using Desktop Duplication | **Yes** |
| **ETW Graphics Capture Server** | Windows.Graphics.Capture sessions | **Yes** |
| **Module scan** | Processes that loaded `graphicscapture.dll` | No* |
| **Clipboard** | PrintScreen / tool → clipboard image | No |
| **Window classes** | `ScreenClipping*`, snip overlays | No |
| **Fast Win+Shift+S pulse** | `ScreenClippingHost` (100ms) | No |
| **Screenshots folder** | Win+PrtScn → `Pictures\Screenshots` | No |
| **Keylogger names/cmdline** | Known tools, `pynput` / `keyboard.hook`, hook DLLs | No |
| **Keyboard device handles** | Process holding `\Device\KeyboardClass*` | Better elevated |

\*Some protected processes deny module enumeration without elevation.

## Setup

```powershell
python -m pip install -r requirements.txt
```

Edit `config.yaml` for tools, allowlists, and advanced toggles.

## Usage

```powershell
# One-shot scan
python watchdog.py scan

# Continuous watch (basic + advanced modules/clipboard; ETW if elevated)
python watchdog.py run

# Full ETW coverage (recommended)
.\run_watchdog_admin.bat
```

## Try advanced detection

1. Run elevated: `.\run_watchdog_admin.bat`
2. Start a recorder (even a renamed OBS), or press **Win+Shift+S** / **PrintScreen**
3. Look for `*** CAPTURE DETECTED ***` with reasons like:
   - `etw_dxgi_output_duplication_*`
   - `etw_graphics_capture_server_event_*`
   - `capture_dll_loaded:graphicscapture.dll`
   - `clipboard_image_screenshot`

Alerts: console + `alerts/alerts.csv` (+ optional evidence JPG).

## Config (`advanced` section)

- `etw` — kernel Graphics ETW (elevate)
- `module_scan` / `clipboard` / `window_classes` — user-mode sensors
- `allowlist` — skip noisy system processes
- `capture_dlls` — DLL basenames that imply Graphics Capture

## Limits that remain

Kernel-mode or fully custom BitBlt hooks with no DXGI/WGC/clipboard footprint can still hide. ETW + module + clipboard closes the common “rename the exe” gap.
