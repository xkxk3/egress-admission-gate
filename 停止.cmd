@echo off
python "%~dp0stop_service.py"
if errorlevel 1 (pause & exit /b 1)
pause
