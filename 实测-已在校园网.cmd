@echo off
rem Campus egress status check. Run while on campus WiFi.
rem Optional arg 1: campus portal URL.
cd /d "%~dp0"
set PY=python
"%PY%" campus_test.py verify --campus-url "%1"
echo.
pause
