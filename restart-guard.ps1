# 重启出站闸门的守护链（需要管理员，双击运行会自动弹 UAC）。
# 只重启 net-guard、看门狗与出口服务，不重建规则、不动防火墙策略。
# 用途：改完守护/服务代码后让它们加载新代码；让 logs\net-guard.alive 心跳开始更新。
# 2026-12-04：一并重启 route_service（统一准入闸门在 start_xray 里，旧服务
# 进程不重启就仍在用旧代码创建隧道）。8899 会中断约 10-30 秒。
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$root = $PSScriptRoot
$taskName = 'NetEgressGuard'
$alive = Join-Path $root 'logs\net-guard.alive'
$pyw = "$env:LOCALAPPDATA\Programs\Python\Python312\pythonw.exe"

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Host '需要管理员权限，正在请求提权……'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit
}

Write-Host '== 1/3 停掉旧守护与旧服务 ==' -ForegroundColor Cyan
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | ForEach-Object {
    if ($_.CommandLine -like '*net-guard.pyw*' -or $_.CommandLine -like '*route_guard.pyw*' -or $_.CommandLine -like '*route_service.pyw*') {
        Write-Host ("  结束 PID " + $_.ProcessId)
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
}
Start-Sleep -Seconds 2

Write-Host '== 2/3 拉起守护链与出口服务 ==' -ForegroundColor Cyan
Start-ScheduledTask -TaskName $taskName
Start-Process -FilePath $pyw -ArgumentList "`"$root\route_service.pyw`"" -WorkingDirectory $root -WindowStyle Hidden
Start-Sleep -Seconds 8

Write-Host '== 3/3 校验 ==' -ForegroundColor Cyan
$guard = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*net-guard.pyw*' })
Write-Host ("  net-guard 进程：{0} 个" -f $guard.Count)
if (Test-Path $alive) {
    $age = (Get-Date) - (Get-Item $alive).LastWriteTime
    Write-Host ("  心跳：{0:N0} 秒前 -> {1}" -f $age.TotalSeconds, (Get-Content $alive -TotalCount 1))
    if ($age.TotalSeconds -lt 30) { Write-Host '  心跳正常' -ForegroundColor Green }
    else { Write-Host '  心跳超 30 秒，稍等再看或检查 logs\net-guard.log' -ForegroundColor Yellow }
} else {
    Write-Host '  心跳文件还没出现，检查 logs\net-guard.log' -ForegroundColor Yellow
}
$log = Join-Path $root 'logs\net-guard.log'
if (Test-Path $log) {
    Write-Host '  net-guard 最近日志：'
    Get-Content $log -Tail 4 -Encoding UTF8 | ForEach-Object { Write-Host "    $_" }
}
try {
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect('127.0.0.1', 8899)
    $c.Close()
    Write-Host '  8899 已监听' -ForegroundColor Green
} catch {
    Write-Host '  8899 未监听，看门狗会在 60 秒内补拉' -ForegroundColor Yellow
}
Read-Host "按回车退出"
