$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$pyw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $pyw) { Write-Output "REGISTER_FAILED: pythonw.exe not found in PATH"; exit 1 }
$guard = Join-Path $root "route_guard.pyw"
$name = "GptRoute"

$action = New-ScheduledTaskAction -Execute $pyw -Argument ('"' + $guard + '"') -WorkingDirectory $root
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew

try {
    Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Description "GPT outbound route watchdog (SOCKS tunnel)" -Force | Out-Null
    Write-Output "REGISTERED"
} catch {
    Write-Output ("REGISTER_FAILED: " + $_.Exception.Message)
}

try {
    Start-ScheduledTask -TaskName $name
    Write-Output "STARTED"
} catch {
    Write-Output ("START_FAILED: " + $_.Exception.Message)
}