@echo off
rem Latency watch. Start this WHILE STILL on the hotspot, then connect to campus WiFi.
cd /d "%~dp0"
set PY=python
"%PY%" campus_test.py watch
echo.
pause
