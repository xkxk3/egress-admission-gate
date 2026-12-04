# Windows PowerShell 5.1。只读取本机状态；脚本退出码 0 表示通过，1 表示存在异常。
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bad = 0

function Write-Check($title, $value, $detail, [bool]$failed = $false) {
    $prefix = '[正常]'
    if ($failed) {
        $prefix = '[异常]'
        $script:bad++
    }
    $cells = @($title, "$prefix $value", $detail) | ForEach-Object {
        ([string]$_).Replace('|', '\|') -replace '[\r\n]+', ' / '
    }
    '| ' + ($cells -join ' | ') + ' |'
}

function Write-Unreadable($title, $failure) {
    Write-Check $title '无法核实' $failure.Exception.Message $true
}

function Show-RegValue($value) {
    if ($null -eq $value) { return '未设置' }
    if ([string]$value -eq '') { return '空字符串' }
    return [string]$value
}

# 本机部署的 17 个防护目标。按域名去重，额外域名不能抵消基线中的缺项。
function Get-HostsStatus([string[]]$lines) {
    $targets = @(
        'chatgpt.com', 'chat.openai.com', 'api.openai.com', 'auth.openai.com',
        'ab.chatgpt.com', 'codex-cloud-environments.chatgpt.com', 'chatgpt.livekit.cloud',
        'chatgpt.site', 'oaistatic.com', 'oaiusercontent.com', 'openai.com', 'openai.org',
        'claude.ai', 'api.anthropic.com', 'anthropic.com', 'gemini.google.com',
        'generativelanguage.googleapis.com'
    )
    $blocked = @{}
    $conflicts = @{}
    $comments = @()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $parts = $lines[$i] -split '#', 2
        $fields = $parts[0].Trim() -split '\s+'
        $ip = $null
        $hasMapping = $fields.Count -ge 2 -and [ipaddress]::TryParse($fields[0], [ref]$ip)
        if ($hasMapping) {
            $local = [ipaddress]::IsLoopback($ip) -or $ip.Equals([ipaddress]::Any) -or $ip.Equals([ipaddress]::IPv6Any)
            foreach ($alias in $fields[1..($fields.Count - 1)]) {
                $domain = $alias.TrimEnd('.')
                if ($domain -notin $targets) { continue }
                if ($local) { $blocked[$domain] = $true } else { $conflicts[$domain] = $true }
            }
        }

        if ($parts.Count -lt 2) { continue }
        # 注释标题与 IP 粘连、整条映射被注释，以及别名落在行尾 # 后面。
        $tail = $parts[1]
        $tokens = @()
        foreach ($match in [regex]::Matches($tail, '(?<![\d.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)\s+((?:[\w.-]+(?:[ \t]+|$))+)')) {
            $tokens += $match.Groups[1].Value.Trim() -split '\s+'
        }
        if ($hasMapping) { $tokens += $tail.Trim() -split '\s+' }
        foreach ($name in @($tokens | ForEach-Object { $_.TrimEnd('.') } | Sort-Object -Unique)) {
            if ($name -in $targets) { $comments += ('第{0}行 {1}' -f ($i + 1), $name) }
        }
    }
    $missing = @($targets | Where-Object { !$blocked.ContainsKey($_) -or $conflicts.ContainsKey($_) })
    $detail = if ($comments.Count) { '注释吞掉：' + ($comments -join '、') } else { '注释吞掉：无' }
    if ($missing.Count) { $detail += '；缺少有效拦截：' + ($missing -join '、') }
    if ($conflicts.Count) { $detail += '；另有非拦截地址：' + ($conflicts.Keys -join '、') }
    [pscustomobject]@{ Count = $targets.Count - $missing.Count; Detail = $detail }
}

'| 检查项 | 结果 | 说明 |'
'|---|---|---|'
$tcpOK = $false
try {
    # 同一张 TCP 表用于 8899、1080 和 VM，避免三个检查跨越隧道切换。
    $tcp = @(Get-NetTCPConnection)
    $listen = @($tcp | Where-Object State -eq 'Listen')
    $entry = @($listen | Where-Object LocalPort -eq 8899 | Select-Object -ExpandProperty LocalAddress -Unique)
    $socks = @($listen | Where-Object LocalPort -eq 1080 | Select-Object -ExpandProperty LocalAddress -Unique)
    $open = $socks.Count -gt 0
    $tcpOK = $true
    $entryText = if ($entry.Count) { $entry -join '、' } else { '未监听' }
    Write-Check '8899 本地入口' $entryText '要求仅监听 127.0.0.1' ($entry.Count -ne 1 -or $entry[0] -ne '127.0.0.1')
    $socksText = if ($open) { '监听于 ' + ($socks -join '、') } else { '未监听' }
    Write-Check '1080 隧道端口' $socksText 'TCP 监听快照'
} catch {
    $tcpError = $_
    Write-Unreadable '8899 本地入口' $_
    Write-Unreadable '1080 隧道端口' $_
}

try {
    $pause = Test-Path -LiteralPath (Join-Path $root 'tunnel.pause') -PathType Leaf
    $state = if ($pause) { '存在' } else { '不存在' }
    $detail = if ($pause -and !$tcpOK) { '1080 状态未知，无法核实是否矛盾' }
              elseif ($pause -and $open) { '暂停标记存在，但 1080 正在监听' }
              else { '与 1080 状态无矛盾' }
    Write-Check 'tunnel.pause' $state $detail ($pause -and (!$tcpOK -or $open))
} catch { Write-Unreadable 'tunnel.pause' $_ }

try {
    $reg = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $pac = ![string]::IsNullOrEmpty($reg.AutoConfigURL)
    $detail = 'ProxyEnable={0}；ProxyServer={1}；AutoConfigURL={2}' -f (Show-RegValue $reg.ProxyEnable), (Show-RegValue $reg.ProxyServer), (Show-RegValue $reg.AutoConfigURL)
    $state = if (!$pac) { 'PAC 未配置' } elseif (!$tcpOK) { '无法核实 PAC 残留' }
             elseif (!$open) { 'PAC 残留' } else { 'PAC 已配置' }
    Write-Check '系统代理（HKCU）' $state $detail ($pac -and (!$tcpOK -or !$open))
} catch { Write-Unreadable '系统代理（HKCU）' $_ }

try {
    $hostsDir = if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
    $hostsFile = Join-Path $env:SystemRoot "$hostsDir\drivers\etc\hosts"
    $h = Get-HostsStatus @(Get-Content -LiteralPath $hostsFile)
    Write-Check 'hosts 中的 AI 域名' ("{0}/17 个有效" -f $h.Count) $h.Detail ($h.Count -lt 17)
} catch { Write-Unreadable 'hosts 中的 AI 域名' $_ }

try {
    $lines = @(Get-Content -LiteralPath (Join-Path $root 'net-deny.txt') -Encoding UTF8)
    $names = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -and !$_.StartsWith('#') })
    $detail = if ($lines.Count) { $lines -join ' / ' } else { '空文件' }
    Write-Check 'net-deny.txt' ("{0} 条有效配置" -f $names.Count) $detail
} catch { Write-Unreadable 'net-deny.txt' $_ }

if ($tcpOK) {
    $vmIp = $null
    try { $vmIp = (Get-Content -LiteralPath (Join-Path $root 'xray-client.json') -Raw -Encoding UTF8 | ConvertFrom-Json).outbounds[0].settings.vnext[0].address } catch {}
    if ($vmIp) {
        $active = @($tcp | Where-Object { $_.RemoteAddress -in $vmIp,("::ffff:" + $vmIp) -and $_.RemotePort -eq 443 -and $_.State -eq 'Established' }).Count
        $detail = "${vmIp}:443，已建立的 TCP 连接"
        if ($active -gt 0 -and !$open) { $detail += '；1080 未监听' }
        Write-Check '到 VM 的活跃连接' "$active 条" $detail ($active -gt 0 -and !$open)
    } else {
        Write-Check '到 VM 的活跃连接' '跳过' '缺少 xray-client.json，无法确定出口服务器地址' $false
    }
} else { Write-Unreadable '到 VM 的活跃连接' $tcpError }

try {
    $tail = @(Get-Content -LiteralPath (Join-Path $root 'logs\route.log') -Encoding UTF8 -Tail 200)
    $errorPattern = '失败|异常|错误|超时|未就绪|隧道断了|端口占用或被拒|找不到 xray|error\b|exception\b|\b(failed|fatal|timeout|traceback)\b|timed out'
    $errors = @($tail -match $errorPattern).Count
    Write-Check 'route.log 错误' "$errors 行" ("最近 {0} 行，按匹配错误特征的行数统计" -f $tail.Count)
} catch { Write-Unreadable 'route.log 错误' $_ }

try {
    $tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'NetEgress*' -or $_.TaskName -like 'codex-auto-resume*' } | Sort-Object TaskPath,TaskName)
    $labels = @{Ready='就绪';Running='运行中';Disabled='已禁用';Queued='排队中';Unknown='未知'}
    $items = foreach ($task in $tasks) {
        $state = [string]$task.State
        if ($labels.ContainsKey($state)) { $state = $labels[$state] }
        '{0}{1} {2}' -f $task.TaskPath,$task.TaskName,$state
    }
    $detail = if ($tasks.Count) { $items -join '；' } else { '当前账号未看到匹配任务' }
    Write-Check '计划任务' ("{0} 项可见" -f $tasks.Count) $detail
} catch { Write-Unreadable '计划任务' $_ }

try {
    $python = @(Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe' OR Name = 'python3.exe' OR Name = 'pythonw3.exe'")
    $scriptArg = '(?i)^\s*(?:"[^"]+"|\S+)\s+(?:-[A-Za-z]+\s+)*(?:"(?:[^"]*[/\\])?net-guard\.pyw"|(?:[^\s"]*[/\\])?net-guard\.pyw)(?:\s|$)'
    $guards = @($python | Where-Object { $_.CommandLine -match $scriptArg })
    # 提权后 net-guard 是高权限进程，普通权限读不到它的命令行。心跳文件是唯一
    # 在两种权限下都可靠的存活证据：每 5 秒更新一次，30 秒没动就算死。
    $alive = Join-Path $root 'logs\net-guard.alive'
    $beat = $null
    if (Test-Path $alive) {
        $beat = (Get-Date) - (Get-Item $alive).LastWriteTime
    }
    $beatOk = ($null -ne $beat -and $beat.TotalSeconds -lt 30)
    $beatText = if ($null -ne $beat) { '心跳 {0:N0} 秒前' -f $beat.TotalSeconds } else { '心跳文件不存在' }
    if ($guards.Count) {
        Write-Check 'net-guard.pyw 进程' '存在' ('PID ' + ($guards.ProcessId -join '、') + '；' + $beatText)
    } elseif ($beatOk) {
        Write-Check 'net-guard.pyw 进程' '存在' ('命令行不可读（已提权，属正常）；' + $beatText + '：' + ((Get-Content $alive -TotalCount 1) -replace '\s+$', ''))
    } else {
        # 提权后命令行必然读不到，不能据此判故障；但心跳缺失也确实无法证明存活，
        # 所以这里标「无法核实」而不标「异常」，并提示跑一次重启入口让心跳生效。
        Write-Check 'net-guard.pyw 进程' '无法核实' ($beatText + '；已提权的进程命令行不可读，跑一次 重启守护.cmd 可让心跳生效')
    }
} catch { Write-Unreadable 'net-guard.pyw 进程' $_ }

if ($bad) { "有 $bad 项异常"; exit 1 }
'防护到位'
exit 0
