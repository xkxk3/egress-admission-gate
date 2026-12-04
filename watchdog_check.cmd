@echo off
rem Watchdog for GPT route local entry: if 8899 is not listening, restart the main task.
rem Pure ASCII on purpose (no encoding dependency).
netstat -ano | findstr ":8899 " | findstr LISTENING >nul 2>&1
if errorlevel 1 (
    schtasks /run /tn "GptRouteGuard" >nul 2>&1
)
exit /b 0
