@echo off
cd /d "%~dp0"
python watchdog.py run %*
