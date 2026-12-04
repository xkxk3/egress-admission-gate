# 迁移：退役本项目对整机出站防火墙的控制（白板 2026-12-04 第 11 条）。
# 顺序硬性要求：先部署新代码（重启守护.cmd，旧组件不再写防火墙），再跑本脚本。
# 只恢复能确认由本项目改过的值；查不清的保留并说明；默认仍是 Block 时不删放行规则。
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$logDir = Join-Path $root 'logs'
if (!(Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $logDir "migrate-firewall-$stamp.log"

function Say($text) {
    $line = (Get-Date -Format 'HH:mm:ss') + ' ' + $text
    $line | Out-File -FilePath $log -Append -Encoding UTF8
    Write-Host $line
}

# 自提权（与 restart-guard.ps1 同一模式）。
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (!$isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    exit
}

Say '=== 防火墙退役迁移开始 ==='

# 0) 前置：新代码必须已部署。net-guard 心跳要在 30 秒内（进程活着），
#    且由人工确认已双击过 重启守护.cmd（提权进程命令行不可读，无法自动认版本）。
$alive = Join-Path $logDir 'net-guard.alive'
$beatOk = $false
if (Test-Path $alive) {
    $beat = (Get-Date) - (Get-Item $alive).LastWriteTime
    $beatOk = ($beat.TotalSeconds -lt 30)
    Say ("net-guard 心跳：{0:N0} 秒前" -f $beat.TotalSeconds)
} else {
    Say 'net-guard 心跳文件不存在'
}
if (!$beatOk) {
    Say '中止：net-guard 心跳不新鲜。先双击 重启守护.cmd 部署新代码再来。'
    Read-Host '按回车退出'
    exit 1
}
Say '前置确认：必须已经双击过 重启守护.cmd（新代码不再写防火墙）。'
$answer = Read-Host '已部署新代码？输入 yes 继续，其它任意键中止'
if ($answer -ne 'yes') { Say '用户未确认，中止。'; exit 1 }

# 1) 读三个 profile 的当前默认出站动作。
$before = @(Get-NetFirewallProfile | Select-Object Name, DefaultOutboundAction, Enabled)
foreach ($p in $before) { Say ("读回 {0}：DefaultOutboundAction={1} Enabled={2}" -f $p.Name, $p.DefaultOutboundAction, $p.Enabled) }

# 2) 本项目写入证据：net-guard.log 里的「防火墙默认出站 -> Block/Allow」。
$guardLog = Join-Path $logDir 'net-guard.log'
$blockEvidence = $false
$allowEvidence = $false
if (Test-Path $guardLog) {
    $tail = @(Get-Content -LiteralPath $guardLog -Encoding UTF8 -Tail 2000)
    $blockEvidence = @($tail -match '防火墙默认出站 -> Block').Count -gt 0
    $allowEvidence = @($tail -match '防火墙默认出站 -> Allow').Count -gt 0
}
Say ("项目写入证据：Block={0} Allow={1}（net-guard.log 最近 2000 行）" -f $blockEvidence, $allowEvidence)

# 3) 逐项处理。Windows 出厂默认出站＝Allow；Block 只能来自本项目（有日志证据才认）。
#    Allow/NotConfigured 与出厂默认一致，不动。查不清的 Block 保留并说明。
$kept = @()
foreach ($p in $before) {
    $action = [string]$p.DefaultOutboundAction
    if ($action -eq 'Block') {
        if ($blockEvidence) {
            Say ("{0}=Block：有本项目写入证据，恢复出厂默认 Allow" -f $p.Name)
            Set-NetFirewallProfile -Profile $p.Name -DefaultOutboundAction Allow
        } else {
            Say ("{0}=Block：找不到本项目写入证据，原值查不清——保留不动" -f $p.Name)
            $kept += $p.Name
        }
    } else {
        Say ("{0}={1}：与出厂默认 Allow 一致（或 NotConfigured），无需恢复" -f $p.Name, $action)
    }
}

# 4) 回读。仍有 Block（保留项）时不得删放行规则——那会把国内一起堵死。
$after = @(Get-NetFirewallProfile | Select-Object Name, DefaultOutboundAction, Enabled)
foreach ($p in $after) { Say ("恢复后 {0}：DefaultOutboundAction={1} Enabled={2}" -f $p.Name, $p.DefaultOutboundAction, $p.Enabled) }
$stillBlocked = @($after | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' })
if ($stillBlocked.Count -gt 0) {
    Say ("中止规则撤销：{0} 仍为 Block（保留项）。先人工查清这些值的来历。" -f (($stillBlocked | ForEach-Object Name) -join '、'))
    Read-Host '按回车退出'
    exit 2
}

# 5) 撤本项目创建的 DSH-ALLOW-* 规则（此时默认已全 Allow，撤规则无副作用）。
$rules = @(Get-NetFirewallRule -DisplayName 'DSH-ALLOW-*' -ErrorAction SilentlyContinue)
Say ("DSH-ALLOW-* 规则：{0} 条" -f $rules.Count)
if ($rules.Count -gt 0) {
    $rules | Remove-NetFirewallRule
    $left = @(Get-NetFirewallRule -DisplayName 'DSH-ALLOW-*' -ErrorAction SilentlyContinue).Count
    Say ("撤销后剩余：{0} 条" -f $left)
    if ($left -ne 0) {
        Say '异常：规则未撤干净。'
        Read-Host '按回车退出'
        exit 3
    }
}

Say '=== 迁移完成：三 profile 默认出站已核对，DSH-ALLOW-* 已清零 ==='
Say ("留档：{0}" -f $log)
Read-Host '按回车退出'
exit 0