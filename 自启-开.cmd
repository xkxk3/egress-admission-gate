@echo off
python "%~dp0autostart.py" on
if errorlevel 1 (pause & exit /b 1)
pause
