@echo off
python "%~dp0autostart.py" off
if errorlevel 1 (pause & exit /b 1)
pause
