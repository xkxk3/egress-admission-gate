# egress-admission-gate

Windows 本机出口服务＋「校园网准入闸门」。目标只有两条：

- **A**：黑名单网络（如校园网）上不出现本项目的隧道流量；
- **B**：黑名单网络可关联时，本项目 xray 已退出、TCP 1080 已停止监听。

热点等获准网络上按应用策略走隧道（Chrome 全部网站、其它应用 AI 域名）；其余流量直连。入口只监听回环地址，不对外暴露。

## 架构

```
应用 → 127.0.0.1:8899（HTTP 代理，按「进程 + 域名」分流）
         ├─ Chrome（全部网站）→ 127.0.0.1:1080（SOCKS5，xray VLESS+TLS/443）→ 远端出口
         ├─ Edge（全部网站）→ 直连，永不进隧道
         └─ 其它应用：AI/Google 域名 → 隧道；其余域名直连优先、失败回落隧道
net-guard.pyw（管理员）= 网络守护 + 统一准入协调者（127.0.0.1:8898）
route_guard.pyw / watchdog_check.pyw = 看门狗（计划任务 NetEgressGuard）
```

系统 PAC（`/pac-ai.pac`）把所有外部域名交给 8899，由 8899 反查发起进程后按上表决定；
本机/内网地址始终直连。隧道闸门关闭（`tunnel.pause` 或黑名单网络）时 Chrome 退回直连。

**统一准入闸门**（`tunnel_admission.py`）：启动与关停共用同一把锁。

- `/start`：持锁一次完成「查 pause/已有隧道 → 网络判定 → 装 WLAN 用户拒绝过滤并回读 →
  复查关联 → 创建 xray → 登记真实句柄」才放锁。过滤先于放行生效。
- `/release`：持同一把锁「杀 xray → 独立回读进程表与 TCP 监听表双清零 → 才撤本项目
  过滤条目」。排队启动拿锁后按当时状态重判，不存在过期许可。
- WLAN 用户拒绝过滤让黑名单 SSID 在隧道运行期间从系统可用列表隐藏（含手动连接）。

网络守护：源地址变化 0.2s 快路径「先断后判」；命中黑名单/网络判不清 → 关隧道；
回到获准网络且无 pause → 经协调者自动重建。`tunnel.pause` 持久化手动关闭选择，
重启后沿用。**本项目不控制整机出站防火墙**（旧防火墙层已退役，见 `_archive` 本地留底）。

## 分流策略（2026-12-04）

| 发起进程 | 目标 | 出口 |
|---|---|---|
| Chrome（`chrome.exe`） | 任意外部域名 | 隧道；闸门关闭（pause/黑名单网络）时改直连 |
| Edge（`msedge.exe`） | 任意外部域名 | 直连，永不进隧道（含 AI/Google 域名） |
| 其它白名单应用 | AI/Google 域名 | 隧道；闸门关闭时拒绝 |
| 其它白名单应用 | 普通域名 | 直连优先，2.5 秒不通→隧道；该域名记忆 5 分钟 |
| 非白名单 / 身份不明 | 普通域名 | 直连 |
| 任意 | 本机/内网（`127.*`、私网 IP、`*.local`、无点主机名） | 直连 |

系统 PAC（`/pac-ai.pac`）把所有外部域名交给 8899，由它反查连接来源进程后按上表决定；
末尾的 `; DIRECT` 是兜底：8899 不可用时浏览器自动直连，不会整网断。

局限：只在 TCP 连接层判定（超时/拒绝/解析失败会触发回落）；能连上但 TLS 被重置的
干扰检测不到。进程按可执行文件路径识别，Chrome/Edge 只认默认安装路径；装在别处时
可在 `local-paths.json` 的 `extra_apps` 里加入白名单（按域名分流），但「全隧道/全直连」
分类只认内置的两条路径。

## 快速开始

1. Python 3.12+、Windows 10/11；自备 [Xray](https://github.com/XTLS/Xray-core) 可执行文件
   与一台 TLS/443 的 VLESS 出口服务器。
2. 复制模板并填写（这些文件已被 .gitignore 排除，不会进仓库）：
   - `xray-client.example.json` → `xray-client.json`（服务器地址/UUID/域名）
   - `local-paths.example.json` → `local-paths.json`（xray.exe 路径；也可用环境变量 `XRAY_EXE` 或放进 PATH）
   - `allowed-networks.example.txt` → `allowed-networks.txt`（允许开隧道的 SSID）
   - `net-deny.example.txt` → `net-deny.txt`（禁止开隧道的 SSID）
3. 注册最高权限计划任务：管理员 PowerShell 跑 `_register_task.ps1`；
   开机自启用 `自启-开.cmd`（`自启-关.cmd` 取消）。

## 启停

| 操作 | 入口 |
|---|---|
| 启动服务（无窗口） | `启动.cmd` |
| 停止服务 | `停止.cmd` |
| 开/关出口（隧道＋系统代理） | `出口开关.vbs` 双击切换 |
| 重启守护（部署新代码） | `重启守护.cmd` |
| 准入状态 | `准入状态.cmd` |
| 综合自检 | `check-all.ps1` |
| WLAN 过滤离线回退 | `回退-WLAN过滤.cmd` |
| 校园网无隧道流量被动抓包 | `抓包-校园无隧道流量.cmd`（pktmon 60s→pcapng） |

## 判活

- `Get-NetTCPConnection -LocalPort 8899 -State Listen` 有记录 → 入口在
- `Get-NetTCPConnection -LocalPort 1080 -State Listen` 有记录 → 出口在
- 可达性：经 SOCKS5 1080 请求 `https://api.openai.com/v1/models` 返回 401（未带 key 时）
- 协调者：`GET http://127.0.0.1:8898/state`（关联/过滤/进程/监听快照）

## 测试

```
python -X utf8 -m unittest discover -s tests -t .
```

全部离线（假 WLAN 会话/假进程表）；`tests/test_start_collision.py` 用真实子进程
替身验证启动/关停撞车时的先后顺序，不碰真 xray。

## 主要文件

| 文件 | 作用 |
|---|---|
| `route_service.pyw` | 服务本体：8899 入口＋分流＋出口守护 |
| `net-guard.pyw` | 网络守护＋准入协调者（管理员） |
| `tunnel_admission.py` | 统一准入闸门（协调者＋客户端，fail-closed） |
| `wlan_gate.py` | WLAN 用户拒绝过滤装卸（wlanapi） |
| `tunnel_switch.py` | 桌面出口开关，同时管系统代理/PAC |
| `network_policy.py` | 网络识别、白/黑名单判定、占位名处理 |
| `route_guard.pyw` / `watchdog_check.pyw` | 看门狗 |
| `system_proxy.py` / `pac_guard.py` | 系统代理单项开关 / PAC 守护 |
| `acceptance_switch.py` | 实切验收记录器（关联/进程/监听/过滤连续采样） |
| `campus_test.py` | 校园网连通性矩阵与切网延迟观测 |
| `check-all.ps1` | 综合自检 |

## 安全说明

- 服务器地址、UUID、SSID 名单、个人路径全部在本地配置文件里，**不入仓库**；
  代码从 `xray-client.json` / `local-paths.json` 读取。
- 凭据类脚本与运行日志默认被 .gitignore 排除。
- 隧道关闭态（pause）下：白名单应用对 AI/Google 域名的请求立即拒绝，不发起外连；
  Chrome 因「全隧道」策略退回直连，保证浏览器可用。