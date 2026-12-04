# Offline WLAN filter rollback. Requires admin; self-elevates on double-click.
# ASCII-only body (PS 5.1 decodes BOM-less UTF-8 as GBK).
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$py = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Host 'Requesting elevation...'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit
}

Set-Location -LiteralPath $root
& $py -X utf8 .\wlan_rollback.py
Read-Host 'Press Enter to exit'