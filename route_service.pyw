# -*- coding: utf-8 -*-
r"""GPT 出口服务（本地 AI 助手专用，本身不含任何模型逻辑）。

作用：把本机到 OpenAI 的路打通。链路：
    本机 HTTP 代理 127.0.0.1:8899  ->  SOCKS5 127.0.0.1:1080（Xray VLESS+TLS over 443）  ->  远端 VM  ->  chatgpt.com / api.openai.com

谁在用：
    - DSH（DeepSeek Harness，本地助手的大脑）读 $DSH_HOME\.env 的 https_proxy，走 8899；
    - 浏览器登录 ChatGPT 时，系统代理暂时指到 8899。

启动方式：计划任务 / Run 键 -> 启动.cmd -> pythonw 本文件（无控制台）。
停止：停止.cmd（只杀本目录命令行匹配的 pythonw，不误伤别的 pythonw）。
"""

import ctypes
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback

from network_policy import ALLOW_FILE, DENY_FILE, POLL_INTERVAL, current_networks, decide_networks
import tunnel_admission

DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DIR, "logs")
LOG = os.path.join(LOG_DIR, "route.log")
STACKS = os.path.join(LOG_DIR, "stacks.log")
os.makedirs(LOG_DIR, exist_ok=True)

# 2026-11-22 起：链路从「ssh -D 22」换成 Xray VLESS+TLS（443）。
# 链路上呈现的是一条到出口服务器:443 的标准 TLS1.3 连接，
# 证书是出口域名的 Let's Encrypt 证书、客户端指纹是 Chrome。
XRAY_CFG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xray-client.json")


def _find_xray():
    """xray 可执行文件定位：local-paths.json（本地私有，不入仓库）> 环境变量
    XRAY_EXE > PATH。仓库里不硬编码任何个人安装路径。"""
    try:
        with open(os.path.join(DIR, "local-paths.json"), encoding="utf-8") as f:
            p = json.load(f).get("xray")
    except (OSError, ValueError):
        p = None
    p = p or os.environ.get("XRAY_EXE")
    if p and os.path.exists(p):
        return p
    return shutil.which("xray") or "xray.exe"


XRAY = _find_xray()


def _vm_ip():
    """出口服务器地址从 xray-client.json 读取（配置不入仓库，代码不硬编码）。"""
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg["outbounds"][0]["settings"]["vnext"][0]["address"]
    except (OSError, ValueError, KeyError, IndexError):
        return ""


VM_IP = _vm_ip()

SOCKS_PORT = 1080
HTTP_PORT = 8899
LOCAL = "127.0.0.1"

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

# 隧道暂停标记（由「代理开关」脚本控制）：文件存在时只保留 8899 本地入口，
# 不建立、也不重连到远端 VM 的隧道。这样 DSH 的直连请求照常工作，
# 但本机不再有境外长连接。是否暂停按文件持久化，重启后沿用上次选择。
PAUSE_FILE = os.path.join(DIR, "tunnel.pause")
_net_state = None  # 只由 watchdog 发布；请求入口只接受明确的 True。

_lock = threading.Lock()


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg)
    try:
        try:
            if os.path.getsize(LOG) > 2 * 1024 * 1024:
                os.replace(LOG, LOG + ".1")
        except OSError:
            pass
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


_log_seen = {}
_log_lock = threading.Lock()


def log_throttled(key, msg, ttl=60.0):
    """同一 key 在 ttl 秒内只记一条，避免失败重试把日志刷成访问流水。"""
    now = time.time()
    with _log_lock:
        if _log_seen.get(key, 0) > now:
            return
        _log_seen[key] = now + ttl
        if len(_log_seen) > 1024:
            _log_seen.clear()
    log(msg)


# ---------- 出口隧道（Xray VLESS+TLS，TCP 443） ----------
# 链路：本机 SOCKS5 127.0.0.1:1080（xray 入站） -> 443/TLS1.3 -> 远端出口机 xray -> 目标
# 为什么用 TLS 前置而不是裸 SSH：SSH 握手特征单一、易被网络侧的协议识别策略误判，
# 握手层是标准 TLS 1.3（真证书），与普通 HTTPS 访问无法区分。
_xray_proc = None


def port_open(host, port, timeout=1.0):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def stop_xray():
    """停掉隧道。有本地句柄（旧路径遗留）按句柄停；否则经协调者 release——
    2026-12-04 评审修复后 xray 由协调者创建，本进程没有句柄。
    协调者报告零进程零监听时不做无谓的 release，避免看门狗空转刷过滤。"""
    global _xray_proc
    if _xray_proc is None:
        st = tunnel_admission.client_state(timeout=3)
        if st.get("error") or st.get("procs") or st.get("listen_1080"):
            released = tunnel_admission.client_release("route_service stop_xray")
            if not released.get("ok"):
                log("协调者关停未成功：%s（退回本地杀进程，过滤留待 reconcile）" % released)
                from tunnel_switch import tunnel_procs
                for p in tunnel_procs():
                    try:
                        subprocess.run(["taskkill.exe", "/F", "/PID", str(p["ProcessId"])],
                                       capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
                    except Exception as e:
                        log("本地强杀 PID %s 失败：%r" % (p["ProcessId"], e))
        return
    try:
        if _xray_proc.poll() is None:
            _xray_proc.terminate()
            try:
                _xray_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _xray_proc.kill()
                _xray_proc.wait(timeout=5)
            log("已停止 xray 子进程")
    except Exception as e:
        log("停止 xray 失败：%r" % (e,))
        return  # 保留句柄，下轮仍能重试停止
    _xray_proc = None


def network_decision():
    if os.path.exists(PAUSE_FILE):
        return None, "tunnel.pause 存在"
    state = decide_networks(current_networks(), ALLOW_FILE, DENY_FILE,
                            lambda msg: log_throttled("allow-file-missing", msg))
    if os.path.exists(PAUSE_FILE):  # 查询期间也可能收到停止请求
        return None, "tunnel.pause 存在"
    return state


def tunnel_allowed():
    global _net_state
    _net_state, reason = network_decision()
    if reason:
        log_throttled(("tunnel", reason), "隧道禁用：%s" % reason)
        stop_xray()
        return False
    return True


def start_xray():
    global _xray_proc
    with _lock:
        if port_open(LOCAL, SOCKS_PORT):
            return True
        if not os.path.exists(XRAY):
            log("找不到 xray 可执行文件：%s" % XRAY)
            return False
        # 统一准入（2026-12-04 评审修复）：准入＋创建由协调者在同一把锁内
        # 一次完成（client_start），与关停互斥——不存在「拿到许可后延迟创建、
        # 关停已撤过滤」的缝隙。进程句柄登记在协调者；协调者不可达＝拒绝。
        admission = tunnel_admission.client_start("route_service")
        if not admission.get("ok"):
            log_throttled(("admission", str(admission.get("reason"))[:60]),
                          "准入拒绝，不建隧道：%s" % admission.get("reason"))
            return False
        log("xray 由协调者创建（pid=%s%s）-> %s"
            % (admission.get("pid"), "，已在" if admission.get("already") else "", VM_IP))
    next_check = time.monotonic() + POLL_INTERVAL
    for _ in range(40):
        if time.monotonic() >= next_check:
            if not tunnel_allowed():  # 慢启动期间也要撤销切网前的许可
                return False
            next_check = time.monotonic() + POLL_INTERVAL
        if port_open(LOCAL, SOCKS_PORT):
            log("隧道就绪：SOCKS5 %s:%d（TLS/443）" % (LOCAL, SOCKS_PORT))
            return True
        time.sleep(0.5)
    log("隧道 20 秒未就绪")
    return False


# ---------- SOCKS5 客户端（给自己用） ----------
def socks_connect(host, port, timeout=15):
    s = socket.create_connection((LOCAL, SOCKS_PORT), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("socks5 greeting failed")
    hb = host.encode("idna")
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        s.close()
        raise OSError("socks5 connect failed: %r" % (rep,))
    atyp = rep[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    elif atyp == 4:
        s.recv(16 + 2)
    s.settimeout(None)
    return s


# ---------- 分流（2026-12-04 起按应用）：Chrome 全隧道、Edge 全直连 ----------
# 其它应用仍按域名：AI/Google 系走隧道，其余直连优先、直连失败回落隧道。
# 为什么不能一律走隧道：本地助手所有外发都经过这个代理，DeepSeek/千问那条
# 也绕到远端 VM 既慢又依赖隧道；隧道一断就整只助手哑掉。
# 2026-11-29 加：Google / Gemini / Antigravity 系（浏览器与 IDE 共用同一批域名）。
GOOGLE_SUFFIXES = (
    "google.com", "google", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "withgoogle.com", "gvt1.com", "gvt2.com", "google.dev", "googlezip.net",
    # 2026-12-02 加：Google 验证/短链走独立域名，漏掉会导致「登录会话一半走隧道一半直连」，
    # 同一 session 出现两个出口国家，触发 challenge/iap/error（"我们无法验证您的信息"）。
    "g.co", "goo.gl", "google.co.jp", "google.com.hk",
)
AI_SUFFIXES = (
    "openai.com", "openai.org", "chatgpt.com", "chatgpt.livekit.cloud",
    "oaistatic.com", "oaiusercontent.com", "chatgpt.site",
    "anthropic.com", "claude.ai",
) + GOOGLE_SUFFIXES

TUNNEL_SUFFIXES = AI_SUFFIXES


def needs_tunnel(host):
    h = (host or "").lower().strip(".")
    return any(h == suf or h.endswith("." + suf) for suf in TUNNEL_SUFFIXES)


# ---------- 认进程：只有白名单里的应用才许走隧道 ----------
# 路径锚定到本机安装目录。只有标出的数字版本段随升级变化。
_CODEX_APP = r"C:\Program Files\WindowsApps\OpenAI.Codex_{version}_x64__2p2nqsd0c76g0\app"
_EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application"
_CHROME_APP = r"C:\Program Files\Google\Chrome\Application"
_ANTIGRAVITY = os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity")
_GEMINI = os.path.expandvars(r"%LOCALAPPDATA%\Google\Gemini")

# 浏览器单独成组：Chrome 全部走隧道，Edge 全部直连（2026-12-04 用户定）。
_CHROME_WHITELIST = (_CHROME_APP + r"\chrome.exe",)
_EDGE_WHITELIST = (_EDGE + r"\msedge.exe", _EDGE + r"\{version}\msedge.exe")


def _extra_app_paths():
    """个人安装位置放 local-paths.json 的 extra_apps（不入仓库），代码只留通用路径。"""
    try:
        with open(os.path.join(DIR, "local-paths.json"), encoding="utf-8") as f:
            paths = json.load(f).get("extra_apps", [])
        return tuple(p for p in paths if isinstance(p, str))
    except (OSError, ValueError):
        return ()


APP_WHITELIST = (
    _CODEX_APP + r"\ChatGPT.exe",
    _CODEX_APP + r"\Codex.exe",
    _CODEX_APP + r"\resources\codex.exe",
    (os.path.expandvars(r"%APPDATA%\npm\node_modules\@openai\codex\node_modules")
     + r"\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\bin\codex.exe"),
    _CODEX_APP + r"\resources\codex-windows-sandbox.exe",  # 预留位置，待实际进程确认
) + _CHROME_WHITELIST + _EDGE_WHITELIST + (
    _ANTIGRAVITY + r"\Antigravity.exe",
    _ANTIGRAVITY + r"\resources\bin\language_server.exe",
    _GEMINI + r"\Gemini.exe",
    _GEMINI + r"\GeminiAppLauncher.exe",
    _GEMINI + r"\app-{version}\Gemini.exe",
    _GEMINI + r"\app-{version}\GeminiAppLauncher.exe",
) + _extra_app_paths()


def _compile_rules(paths):
    return tuple(re.compile(re.escape(os.path.normcase(path)).replace(
        re.escape("{version}"), r"[0-9]+(?:\.[0-9]+){1,3}")) for path in paths)


_PATH_RULES = _compile_rules(APP_WHITELIST)
_CHROME_RULES = _compile_rules(_CHROME_WHITELIST)
_EDGE_RULES = _compile_rules(_EDGE_WHITELIST)


def _canonical_path(path):
    if not os.path.splitdrive(path)[0] or not os.path.isabs(path):
        return None
    try:
        # Windows realpath 展开 8.3 短名、符号链接和目录联接。
        resolved = os.path.realpath(path, strict=True)
    except FileNotFoundError:
        if path.endswith(" "):
            return _canonical_path(path.rstrip(" "))
        return None
    except (OSError, ValueError):
        return None
    if resolved.startswith("\\\\?\\"):
        resolved = resolved[4:]
    return os.path.normcase(resolved)


def _path_allowed(path):
    canonical = _canonical_path(path)
    return bool(canonical) and any(rule.fullmatch(canonical) for rule in _PATH_RULES)


import ctypes.wintypes as wt

_AF_INET = 2
_TCP_TABLE_OWNER_PID_ALL = 5
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [("dwState", wt.DWORD), ("dwLocalAddr", wt.DWORD),
                ("dwLocalPort", wt.DWORD), ("dwRemoteAddr", wt.DWORD),
                ("dwRemotePort", wt.DWORD), ("dwOwningPid", wt.DWORD)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]


def _tcp_rows():
    get_table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    size = wt.DWORD(0)
    get_table(None, ctypes.byref(size), False, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0)
    buf = ctypes.create_string_buffer(size.value)
    error = get_table(buf, ctypes.byref(size), False, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0)
    if error:
        raise ctypes.WinError(error)
    count = wt.DWORD.from_buffer(buf).value
    return (_MIB_TCPROW_OWNER_PID * count).from_buffer(buf, ctypes.sizeof(wt.DWORD))


def _client_pid(peer_port):
    """按客户端临时端口在 TCP 表里找发起连接的进程 PID。"""
    try:
        rows = _tcp_rows()
        want = ((peer_port & 0xFF) << 8) | (peer_port >> 8)  # 表里端口是网络序
        want_remote = ((HTTP_PORT & 0xFF) << 8) | (HTTP_PORT >> 8)
        for row in rows:
            if (row.dwState == 5 and row.dwLocalPort == want and row.dwRemotePort == want_remote
                    and row.dwLocalAddr == row.dwRemoteAddr == 0x0100007F):
                return row.dwOwningPid
    except Exception:
        pass
    return None


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
_k32.OpenProcess.restype = wt.HANDLE
_k32.QueryFullProcessImageNameW.argtypes = (wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD))
_k32.CreateToolhelp32Snapshot.argtypes = (wt.DWORD, wt.DWORD)
_k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
_k32.Process32FirstW.argtypes = _k32.Process32NextW.argtypes = (wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W))
_k32.CloseHandle.argtypes = (wt.HANDLE,)


def _exe_path(pid):
    handle = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wt.DWORD(len(buf))
        if _k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
    finally:
        _k32.CloseHandle(handle)
    return None


def _snapshot_name(pid):
    snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE:
        return None
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        found = _k32.Process32FirstW(snap, ctypes.byref(entry))
        while found:
            if entry.th32ProcessID == pid:
                return entry.szExeFile
            found = _k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _k32.CloseHandle(snap)
    return None


def client_class(peer_port):
    """判定发起连接的进程：返回 (allowed, name, kind)。

    kind：chrome＝全部走隧道；edge＝全部直连；other＝按域名规则。
    2026-12-03 第二轮审计改：拿不到连接来源端口、或查不到对应进程时，
    原实现返回 (False, "<unknown>")，调用方据此把请求改成「直连」——而这里
    处理的全是受保护域名，直连意味着从本机公网出口直接出去，正是要避免的。
    身份判不清一律终止这条请求（handle 里会关掉连接），不退回直连。
    """
    if not peer_port:
        raise PermissionError("client-port-unknown")
    pid = _client_pid(peer_port)
    if not pid:
        raise PermissionError("client-pid-unknown")
    path = _exe_path(pid)
    if not path:
        # 文件名可被任意目录下的同名程序伪造，不能作为隧道放行证据。
        raise PermissionError("client-path-unknown")
    name = os.path.basename(path)
    allowed = _path_allowed(path)
    kind = "other"
    if allowed:
        canonical = _canonical_path(path)
        if canonical:
            if any(rule.fullmatch(canonical) for rule in _CHROME_RULES):
                kind = "chrome"
            elif any(rule.fullmatch(canonical) for rule in _EDGE_RULES):
                kind = "edge"
    label = {"chrome": "隧道(全部)", "edge": "直连(全部)"}.get(
        kind, "隧道(按域名)" if allowed else "直连(按域名)")
    log_throttled(("app", name, allowed, kind), "分流：%s -> %s" % (name, label))
    return allowed, name, kind


def client_allowed(peer_port):
    """兼容旧调用：只关心是否在白名单内。"""
    allowed, name, _kind = client_class(peer_port)
    return allowed, name


# ---------- 失败负缓存（2026-11-25 加） ----------
# 为什么加：本服务自己不重试，但客户端看到失败会立刻重连，把「一次失败」
# 放大成几十次跨境握手（11-22～11-24 共 827 次 TimeoutError、155 次 gaierror）。
# 做法：同一 host:port 在 FAIL_TTL 秒内失败过，就直接抛错，不再打上游。
# 只对走隧道的连接生效；直连失败多半是本地网络抖动，缓存会误伤正常访问。
FAIL_TTL = 5.0
_fail_until = {}
_fail_lock = threading.Lock()


def _fail_cached(host, port):
    key = ((host or "").lower(), port)
    now = time.time()
    with _fail_lock:
        until = _fail_until.get(key)
        if not until:
            return False
        if until > now:
            return True
        _fail_until.pop(key, None)
        return False


def _mark_fail(host, port):
    key = ((host or "").lower(), port)
    now = time.time()
    with _fail_lock:
        _fail_until[key] = now + FAIL_TTL
        if len(_fail_until) > 512:
            for k in [k for k, v in _fail_until.items() if v <= now]:
                _fail_until.pop(k, None)


# ---------- 按应用 + 域名的路由策略（2026-12-04 用户定） ----------
# Chrome：所有网站都走隧道；Edge：一律直连；
# 其它应用：AI/Google 域名照旧走隧道，其余域名直连优先、直连失败才回落隧道。
DIRECT_PROBE_TIMEOUT = 2.5     # 直连试探上限，失败尽快回落，避免页面长时间卡住
DIRECT_FAIL_TTL = 300.0        # 直连失败记忆：期间该域名直接走隧道，不再每次等 2.5 秒
_direct_fail_until = {}
_direct_fail_lock = threading.Lock()
_policy_seen = None


def _direct_fail_cached(host, port):
    key = ((host or "").lower(), port)
    now = time.time()
    with _direct_fail_lock:
        until = _direct_fail_until.get(key)
        if not until:
            return False
        if until > now:
            return True
        _direct_fail_until.pop(key, None)
        return False


def _mark_direct_fail(host, port):
    key = ((host or "").lower(), port)
    now = time.time()
    with _direct_fail_lock:
        _direct_fail_until[key] = now + DIRECT_FAIL_TTL
        if len(_direct_fail_until) > 512:
            for k in [k for k, v in _direct_fail_until.items() if v <= now]:
                _direct_fail_until.pop(k, None)


def _reset_direct_memo_on_policy_change():
    """暂停开关或网络状态变化后，旧的「直连失败」结论不再可信。"""
    global _policy_seen
    snap = (os.path.exists(PAUSE_FILE), _net_state)
    if snap == _policy_seen:
        return
    _policy_seen = snap
    with _direct_fail_lock:
        _direct_fail_until.clear()


def tunnel_gate():
    """隧道是否允许使用；返回 (是否允许, 原因)。"""
    if os.path.exists(PAUSE_FILE):
        return False, "paused"
    state = _net_state
    if state is not True:
        return False, "net-denied" if state is False else "net-unknown"
    return True, ""


def _is_direct_only(host):
    """本机、内网、无点主机名一律直连，不进隧道。"""
    h = (host or "").lower().strip("[]").rstrip(".")
    if not h or h == "localhost" or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "." not in h
    return (ip.is_loopback or ip.is_private or ip.is_link_local
            or ip.is_reserved or ip.is_unspecified or ip.is_multicast)


def _direct_connect(host, port, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(None)
    return s


def _log_up_fail(host, port, route, pname, err):
    log_throttled(("up", host, port, pname, route),
                  "上游失败：%s:%d 路由=%s 进程=%s 错误=%r" % (
                      host, port, route, pname, err))


def open_upstream(host, port, timeout=15, peer_port=None):
    """按「应用 → 域名 → 直连/隧道」决定出口。"""
    _reset_direct_memo_on_policy_change()
    pname = "?"

    if _is_direct_only(host):
        try:
            return _direct_connect(host, port, timeout)
        except Exception as e:
            _log_up_fail(host, port, "直连(本机/内网)", pname, e)
            raise

    protected = needs_tunnel(host)
    allowed, kind, ident_error = False, "other", None
    try:
        allowed, pname, kind = client_class(peer_port)
    except PermissionError as e:
        ident_error = e

    # Chrome：所有网站都走隧道。闸门关闭（暂停/校园网）或隧道刚失败过时退回直连，
    # 保证浏览器可用。
    if kind == "chrome":
        gate_ok, _reason = tunnel_gate()
        if gate_ok and not _fail_cached(host, port):
            try:
                return socks_connect(host, port, timeout)
            except Exception as e:
                _mark_fail(host, port)
                _log_up_fail(host, port, "隧道(Chrome)", pname, e)
        try:
            return _direct_connect(host, port, timeout)
        except Exception as e:
            _log_up_fail(host, port, "直连(Chrome 回退)", pname, e)
            raise

    # Edge：一律直连，即使目标是 AI/Google 域名。
    if kind == "edge":
        try:
            return _direct_connect(host, port, timeout)
        except Exception as e:
            _log_up_fail(host, port, "直连(Edge)", pname, e)
            raise

    # 以下为其它应用（Codex、DSH 等）。
    if ident_error is not None:
        if protected:
            raise ident_error
        # 身份判不清的普通域名：只直连，不猜着走隧道。
        try:
            return _direct_connect(host, port, timeout)
        except Exception as e:
            _log_up_fail(host, port, "直连(身份不明)", pname, e)
            raise

    if protected:
        if not allowed:
            try:
                return _direct_connect(host, port, timeout)
            except Exception as e:
                _log_up_fail(host, port, "直连(非白名单)", pname, e)
                raise
        gate_ok, reason = tunnel_gate()
        if not gate_ok:
            raise PermissionError(reason)
        if _fail_cached(host, port):
            raise OSError("负缓存：%s:%d 刚失败过，跳过本轮重试" % (host, port))
        try:
            return socks_connect(host, port, timeout)
        except Exception as e:
            _mark_fail(host, port)
            _log_up_fail(host, port, "隧道", pname, e)
            raise

    # 普通域名：直连优先；直连失败且许可时回落隧道。
    gate_ok, _reason = tunnel_gate()
    if allowed and gate_ok and _direct_fail_cached(host, port):
        if _fail_cached(host, port):
            raise OSError("负缓存：%s:%d 刚失败过，跳过本轮重试" % (host, port))
        try:
            return socks_connect(host, port, timeout)
        except Exception as e:
            _mark_fail(host, port)
            _log_up_fail(host, port, "隧道(直连失败记忆)", pname, e)
            raise
    try:
        return _direct_connect(host, port, min(timeout, DIRECT_PROBE_TIMEOUT))
    except Exception as e:
        if allowed and gate_ok:
            try:
                up = socks_connect(host, port, timeout)
            except Exception as e2:
                _mark_fail(host, port)
                _log_up_fail(host, port, "隧道(直连失败回落)", pname, e2)
                raise
            _mark_direct_fail(host, port)
            log("直连不通，已改走隧道：%s:%d 进程=%s 原因=%r" % (host, port, pname, e))
            return up
        _log_up_fail(host, port, "直连", pname, e)
        raise


def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except Exception:
        pass
    finally:
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                x.close()
            except Exception:
                pass


# ---------- HTTP 代理（CONNECT + 绝对 URI 直通） ----------
def read_head(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 65536:
            return None
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


# ---------- 内置 PAC 分发（浏览器 --proxy-pac-url=http://127.0.0.1:8899/proxy.pac） ----------
# 为什么要本地发：Edge/Chromium 新版本不再吃 file:// 的 PAC（实测 153 直接忽略并退回直连）。
# 走 HTTP 发一份就等于把这个端口当成本机的"配置端点"，命令行长这样，看起来只是引用本机配置。
PAC_TEXT = (
    "function FindProxyForURL(url, host) {\n"
    "  if (isPlainHostName(host)) return \"DIRECT\";\n"
    "  if (shExpMatch(host, \"127.*\") || shExpMatch(host, \"localhost\") || shExpMatch(host, \"*.local\")) return \"DIRECT\";\n"
    "  return \"SOCKS5 127.0.0.1:%d; DIRECT\";\n"
    "}\n" % SOCKS_PORT
)


def _ai_pac_text():
    """所有外部域名都交给本机 8899，由它按应用/域名决定直连还是隧道。

    2026-12-04 用户定：Chrome 全部走隧道、Edge 全部直连；
    其它应用 AI/Google 域名走隧道，其余直连优先、直连失败回落隧道。"""
    return (
        "function FindProxyForURL(url, host) {\n"
        "  if (isPlainHostName(host)) return \"DIRECT\";\n"
        "  if (shExpMatch(host, \"127.*\") || shExpMatch(host, \"localhost\") || shExpMatch(host, \"*.local\")) return \"DIRECT\";\n"
        "  return \"PROXY 127.0.0.1:%d; DIRECT\";\n"
        "}\n" % HTTP_PORT
    )


def _serve_pac(conn, method, text=None):
    body = (text if text is not None else PAC_TEXT).encode("utf-8")
    head = ("HTTP/1.1 200 OK\r\n"
            "Content-Type: application/x-ns-proxy-autoconfig\r\n"
            "Cache-Control: no-cache\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n\r\n" % len(body))
    if method.upper() != "HEAD":
        conn.sendall(head.encode("ascii") + body)
    else:
        conn.sendall(head.encode("ascii"))
    try:
        conn.close()
    except Exception:
        pass


def handle(conn):
    try:
        conn.settimeout(20)
        try:
            peer_port = conn.getpeername()[1]
        except Exception:
            peer_port = None
        got = read_head(conn)
        if not got:
            conn.close()
            return
        head, rest = got
        lines = head.decode("latin-1", "replace").split("\r\n")
        method, target, ver = (lines[0].split(" ") + ["", "", ""])[:3]

        # 本机配置端点：GET /proxy.pac（整机 SOCKS）与 GET /pac-ai.pac（全量交给 8899 按应用分流）
        _t = target.split("://", 1)[-1]
        _path = _t.split("/", 1)[-1].split("?")[0] if "/" in _t else _t
        if _path in ("proxy.pac", "pac-ai.pac"):
            _serve_pac(conn, method, _ai_pac_text() if _path == "pac-ai.pac" else None)
            return

        if method.upper() == "CONNECT":
            host, _, port = target.rpartition(":")
            port = int(port or 443)
            up = open_upstream(host, port, peer_port=peer_port)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                up.sendall(rest)
            conn.settimeout(None)
            threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
            pipe(up, conn)
            return

        # 绝对 URI 形式的普通代理请求（http:// 明文）
        if "://" not in target:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            conn.close()
            return
        scheme, _, after = target.partition("://")
        hostport, _, path = after.partition("/")
        host, _, port = hostport.partition(":")
        port = int(port or (443 if scheme == "https" else 80))
        up = open_upstream(host, port, peer_port=peer_port)
        keep = [l for l in lines[1:] if l and not l.lower().startswith(("proxy-connection",))]
        req = ("%s /%s %s\r\n" % (method, path, ver) + "\r\n".join(keep) + "\r\n\r\n").encode("latin-1")
        up.sendall(req)
        if rest:
            up.sendall(rest)
        conn.settimeout(None)
        threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
        pipe(up, conn)
    except Exception as e:
        log_throttled(("req", str(e)[:80]), "代理请求失败：%r" % (e,), 30.0)
        try:
            conn.close()
        except Exception:
            pass


def serve_http():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LOCAL, HTTP_PORT))
    srv.listen(64)
    log("HTTP 代理就绪：%s:%d" % (LOCAL, HTTP_PORT))
    while True:
        try:
            c, _ = srv.accept()
        except Exception as e:
            log("accept 失败：%r" % (e,))
            time.sleep(1)
            continue
        threading.Thread(target=handle, args=(c,), daemon=True).start()


# ---------- 黑匣子：卡住时能看栈 ----------
def blackbox():
    while True:
        try:
            if os.path.exists(STACKS) and os.path.getsize(STACKS) > 512 * 1024:
                os.remove(STACKS)
            frames = sys._current_frames()
            with open(STACKS, "a", encoding="utf-8") as f:
                f.write("\n===== %s =====\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
                for tid, frame in frames.items():
                    f.write("--- thread %s ---\n" % tid)
                    f.write("".join(traceback.format_stack(frame)))
        except Exception:
            pass
        time.sleep(30)


def watchdog():
    global _net_state
    # serve_http 在主线程监听。只认本进程的监听项，不向 8899 发探测连接。
    while True:
        try:
            if any(row.dwState == 2 and row.dwOwningPid == os.getpid()
                   and row.dwLocalAddr == 0x0100007F and row.dwLocalPort == socket.htons(HTTP_PORT)
                   for row in _tcp_rows()):
                break
        except OSError as e:
            log_throttled("listen-check", "查询本进程监听状态失败：%r" % (e,))
        time.sleep(0.2)
    while True:
        started = time.monotonic()
        try:
            if tunnel_allowed() and not port_open(LOCAL, SOCKS_PORT, 2):
                log("隧道断了，重连")
                stop_xray()
                time.sleep(1)
                if _xray_proc is None and tunnel_allowed():  # 等待期间网络或名单可能变化
                    start_xray()
        except Exception as e:
            _net_state = None
            log("watchdog 异常：%r" % (e,))
        time.sleep(max(0, POLL_INTERVAL - (time.monotonic() - started)))


def single_instance():
    """同名进程只留一个：用互斥体，重复启动直接退出（不弹任何窗口）。"""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        mutex = k32.CreateMutexW(None, False, "Local\\GptRoute")
        if not mutex:
            log("创建单实例互斥体失败：%s，退出" % ctypes.get_last_error())
            return False
        return ctypes.get_last_error() != 183  # 183 = ERROR_ALREADY_EXISTS
    except Exception as e:
        log("创建单实例互斥体异常：%r，退出" % (e,))
        return False


def main():
    if not single_instance():
        log("已有实例在跑，本次退出")
        return
    log("=== 启动 GPT 出口服务 ===")
    threading.Thread(target=blackbox, daemon=True).start()
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        serve_http()
    except OSError as e:
        log("HTTP 代理端口占用或被拒：%r" % (e,))
        # 端口被占：若已有本服务在跑就静默退出
        if port_open(LOCAL, HTTP_PORT):
            log("8899 已在监听，退出")
            return
        raise


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log("致命异常：\n" + traceback.format_exc())
