@echo off
:: Elevate and run the capture detector (needed for full ETW / DXGI coverage)
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator for ETW Desktop Duplication sensors...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
conda activate
python watchdog.py run %*
pause
