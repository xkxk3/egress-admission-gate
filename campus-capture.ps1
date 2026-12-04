# 校园接口被动抓包：给「校园网期间没有隧道流量」补直接证据（评审修复第 3 条）。
# 需要管理员，双击「抓包-校园无隧道流量.cmd」会自动弹 UAC。
#
# 前提（脚本会逐项硬检查，不满足直接退出，不动任何系统状态）：
#   1. 已关联校园网（SSID 命中 net-deny.txt 条目）；
#   2. 隧道已全关（1080 无监听）——抓包期间不要点开代理开关；
#   3. pktmon 没有别的过滤器、没有正在进行的会话（filter remove 只能全删，
#      有别人的过滤器时不碰，退出让人工处理）。
#
# 动作：只加一个过滤器（TCP，源或目的 = 出口服务器地址，从 xray-client.json 读取），被动抓 60 秒，
# 停止后删除过滤器并转成 pcapng。不发包、不改代理、不动 WLAN。
# 判定：事后解析 pcapng 数包——0 包 = 无隧道流量的直接证据；>0 包立即停下报告。
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$root = $PSScriptRoot
$cfgPath = Join-Path $root 'xray-client.json'
if (-not (Test-Path $cfgPath)) { Write-Host '缺少 xray-client.json，无法确定出口服务器地址。' -ForegroundColor Red; Read-Host '按回车退出'; exit 1 }
$vmIp = (Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json).outbounds[0].settings.vnext[0].address
$seconds = 60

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

Write-Host '== 0/4 前提检查 ==' -ForegroundColor Cyan

# 1. 当前关联 SSID 必须命中黑名单（校园网）
$deny = @()
$denyFile = Join-Path $root 'net-deny.txt'
if (Test-Path $denyFile) {
    $deny = Get-Content $denyFile -Encoding UTF8 |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') }
}
$ifOut = (netsh wlan show interfaces) -join "`n"
$ssid = $null
if ($ifOut -match '(?m)^\s*SSID\s*:\s*(.+?)\s*$') { $ssid = $Matches[1] }
if (-not $ssid) { Write-Host '当前没有 WLAN 关联，先连上校园网再跑。' -ForegroundColor Red; Read-Host '按回车退出'; exit 1 }
$onCampus = $false
foreach ($d in $deny) { if ($ssid -eq $d) { $onCampus = $true } }
if (-not $onCampus) {
    Write-Host ("当前 SSID「{0}」不在 net-deny.txt（{1}）里，这不是校园网窗口。" -f $ssid, ($deny -join ', ')) -ForegroundColor Red
    Read-Host '按回车退出'; exit 1
}
Write-Host ("  已关联校园网：{0}" -f $ssid) -ForegroundColor Green

# 2. 隧道必须全关（1080 无监听）
$tunnelUp = $false
try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 1080); $c.Close(); $tunnelUp = $true } catch { }
if ($tunnelUp) {
    Write-Host '1080 还在监听：隧道没关。先点一次代理开关全关，再来抓包。' -ForegroundColor Red
    Read-Host '按回车退出'; exit 1
}
Write-Host '  1080 无监听（隧道已关）' -ForegroundColor Green

# 3. pktmon 必须干净（remove 只能全删，不能动别人的过滤器/会话）。
#    空列表/空闲状态的提示措辞随系统语言版本变化，未在本机提权实测过，
#    所以不做措辞匹配：把两份输出原样给人看，由运行者确认干净后按回车。
Write-Host '  当前 pktmon 过滤器列表：'
pktmon filter list
Write-Host '  当前 pktmon 状态：'
pktmon status
$go = Read-Host '确认上面「无过滤器、无进行中会话」后输入 yes 开始；有任何内容就 Ctrl+C 退出'
if ($go -ne 'yes') { Write-Host '未确认，退出（未动任何状态）。'; exit 1 }
Write-Host '  运行者已确认 pktmon 干净' -ForegroundColor Green

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$etl = Join-Path $root ("logs\campus-notunnel-{0}.etl" -f $stamp)
$pcap = Join-Path $root ("logs\campus-notunnel-{0}.pcapng" -f $stamp)

Write-Host ("== 1/4 加过滤器：TCP 源或目的 {0} ==" -f $vmIp) -ForegroundColor Cyan
pktmon filter add TunnelVM -t TCP -i $vmIp
if ($LASTEXITCODE -ne 0) { Write-Host '过滤器添加失败，退出。' -ForegroundColor Red; Read-Host '按回车退出'; exit 1 }

Write-Host ("== 2/4 被动抓包 {0} 秒（期间不要开代理开关）==" -f $seconds) -ForegroundColor Cyan
pktmon start --capture --file-name $etl
if ($LASTEXITCODE -ne 0) {
    Write-Host '抓包启动失败，清掉过滤器后退出。' -ForegroundColor Red
    pktmon filter remove | Out-Null
    Read-Host '按回车退出'; exit 1
}
Start-Sleep -Seconds $seconds

Write-Host '== 3/4 停止并清理过滤器 ==' -ForegroundColor Cyan
pktmon stop
pktmon filter remove | Out-Null

Write-Host '== 4/4 转换 pcapng ==' -ForegroundColor Cyan
pktmon etl2pcap $etl -o $pcap
if (Test-Path $pcap) {
    Write-Host ("完成：{0}" -f $pcap) -ForegroundColor Green
    Write-Host '判定交给助手解析 pcapng 数包：0 包＝校园网期间无隧道流量（直接证据）；>0 包立即报告。'
} else {
    Write-Host '转换失败，etl 保留在原位，交助手排查。' -ForegroundColor Yellow
}
Read-Host '按回车退出'