@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -X utf8 tunnel_admission.py state
netsh wlan show filters
pause