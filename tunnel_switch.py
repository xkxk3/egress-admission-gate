# -*- coding: utf-8 -*-
"""GPT 代理一键开关：隧道 + 系统代理，一起开、一起关。

用法：
    双击「GPT代理开关.vbs」        —— 在开/关之间切换
    python tunnel_switch.py on     —— 强制开
    python tunnel_switch.py off    —— 强制关
    python tunnel_switch.py status —— 只看状态（不弹窗，打印）

设计要点：
    1. 只切「到远端 VM 的隧道（Xray VLESS+TLS/443）」，不切 8899 本地入口。
       8899 是回环地址，外部访问不到；停掉它反而会让 DSH（本地助手）整个哑掉。
    2. 关的时候往目录里写 tunnel.pause，服务端 watchdog 看到它就不再自动重连，
       并且这个选择会持久化——下次开机服务照常起，但**不会**自己建隧道。
    3. 开的时候先等隧道就绪，再把系统代理指过去，避免出现“代理指向死端口”导致全断网。
"""

import ctypes
import json
import http.client
import msvcrt
import re
import tempfile
from pathlib import Path
import os
import socket
import subprocess
import sys
import time
import winreg

from stop_service import project_xray  # 与 stop_service 共用同一个「本项目 xray」匹配器
from network_policy import DENY_FILE, current_networks, is_blacklisted
import tunnel_admission

DIR = os.path.dirname(os.path.abspath(__file__))
PY_EXE = os.path.join(os.path.dirname(sys.executable), "python.exe")
PY_W = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
GUARD = os.path.join(DIR, "route_guard.pyw")
SERVICE = os.path.join(DIR, "route_service.pyw")
PAUSE = os.path.join(DIR, "tunnel.pause")
LOG_DIR = os.path.join(DIR, "logs")
LOG = os.path.join(LOG_DIR, "switch.log")

XRAY_CFG = os.path.join(DIR, "xray-client.json")
HTTP_PORT = 8899
SOCKS_PORT = 1080
PROXY_SERVER = "127.0.0.1:8899"
PAC_URL = "http://127.0.0.1:8899/pac-ai.pac"
INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
CREATE_NO_WINDOW = 0x08000000

os.makedirs(LOG_DIR, exist_ok=True)


def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg) + "\n")
    except Exception:
        pass


# ---------- 基础探测 ----------
def port_open(port, host="127.0.0.1", timeout=1.0):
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


def tunnel_procs(strict=False):
    """返回本项目 xray.exe 进程：可执行名为 xray.exe，且本目录 xray-client.json 作为完整参数出现在命令行里。

    2026-12-03 起改用 stop_service.project_xray（按参数边界匹配），不再按子串匹配——
    子串匹配会把引用 xray-client.json.bak 等其它配置文件的实例也选中并误杀。
    strict=True 时查询失败向上抛出，供网络守护触发强杀回退。
    """
    ps = ("$ErrorActionPreference='Stop'; "
          '[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; '
          '@(Get-CimInstance Win32_Process -Filter "Name=\'xray.exe\'" | '
          'Select-Object Name,ProcessId,ParentProcessId,CommandLine) | ConvertTo-Json -Compress')
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, encoding="utf-8-sig", errors="replace",
                           creationflags=CREATE_NO_WINDOW, timeout=30, check=True)
        data = json.loads(r.stdout or "[]")
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list) or any(not isinstance(p, dict) for p in data):
            raise ValueError("进程查询结果格式无效")
        return [p for p in data if project_xray(p)]
    except Exception as e:
        log("枚举 xray 进程失败：%r" % (e,))
        if strict:
            raise
        return []


def proxy_enabled():
    """PAC 地址或固定代理任一存在即视为「系统代理开着」。
    关闭态会把两者都清空，所以这里返回 False 才算真关。"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_READ) as k:
            try:
                pac = winreg.QueryValueEx(k, "AutoConfigURL")[0]
            except FileNotFoundError:
                pac = ""
            if pac:
                return True
            val, _ = winreg.QueryValueEx(k, "ProxyEnable")
            return int(val) == 1
    except Exception:
        return False


def set_proxy(on):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_ALL_ACCESS) as k:
        if on:
            # 开：只写自动配置（PAC），不再留固定代理地址，
            # 两者并存时 PAC 本来就优先，写清楚避免歧义。
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, "")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "127.0.0.1;localhost;<local>")
            winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, PAC_URL)
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        else:
            # 全关：连自动配置地址一起清掉。
            # 只置 ProxyEnable=0 时 PAC 仍会生效，注册表里也一直留着本机端口。
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, "")
            winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, "")
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    # 通知已在运行的浏览器/应用立刻采用新设置
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)
        wininet.InternetSetOptionW(0, 37, 0, 0)
    except Exception:
        pass


def status():
    return {
        "service": port_open(HTTP_PORT),
        "tunnel": port_open(SOCKS_PORT),
        "procs": [p["ProcessId"] for p in tunnel_procs()],
        "proxy": proxy_enabled(),
        "paused": os.path.exists(PAUSE),
    }


def is_on():
    """严格的「开/关」两态：隧道、xray 进程、系统代理 任何一样还在，就算"开着"。

    2026-11-22 用户要求改成纯二态开关：
      点一次 = 开隧道 + 开系统代理（连境外）
      再点一次 = 断隧道 + 关系统代理（全关，本机不留任何境外长连接）
    所以这里只要检测到"还有一样在"，下一次点击就一定是全关；
    只有三样都不存在时才认为是"关着"，下一次点击才去开。
    这样不会出现"只开了一半、需要连点两次"的中间态。
    """
    st = status()
    return bool(st["tunnel"] or st["proxy"] or st["procs"])


# ---------- 开 ----------
def _deny_names():
    """net-deny.txt 原始条目（保留大小写，供 SSID 比对）。"""
    try:
        with open(DENY_FILE, encoding="utf-8-sig") as f:
            return {line.strip() for line in f if line.strip() and not line.strip().startswith("#")}
    except (OSError, UnicodeError):
        return set()


def do_on():
    names = current_networks()
    if is_blacklisted(names, DENY_FILE) is not False:
        return False, "当前网络不允许开隧道（命中黑名单或网络判定不清）：%s" % (", ".join(names) or "未知网络")
    # 统一准入的 fail-fast：协调者报告已关联校园网时立刻拒绝，不必等 40 秒。
    # 真正的闸门在下方 client_start（协调者锁内准入＋创建）；这里只是提前给原因。
    st_coord = tunnel_admission.client_state(timeout=3)
    for assoc in st_coord.get("associations") or []:
        ssid = assoc.get("ssid")
        if ssid and ssid.casefold() in {n.casefold() for n in _deny_names()}:
            return False, "已关联校园网 %s，拒绝开隧道（WLAN 准入）" % ssid
    # 启动期间只清理由本开关设置、且入口已经掉线的代理。
    if proxy_enabled() and not port_open(HTTP_PORT):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY) as key:
            try:
                server = winreg.QueryValueEx(key, "ProxyServer")[0]
            except FileNotFoundError:
                server = None
        if server == PROXY_SERVER:
            set_proxy(False)
    if os.path.exists(PAUSE):
        os.remove(PAUSE)
        log("已移除暂停标记")

    st = status()
    if not st["service"]:
        log("8899 不在，拉起看门狗与服务")
        # 必须经 start 分离启动：直接 Popen 的进程会随调用方（终端/沙盒会话）一起被回收。
        # 只起看门狗即可，它会在第一次循环内把服务拉起来。
        subprocess.Popen(["cmd.exe", "/c", "start", "", PY_W, GUARD],
                         cwd=DIR, creationflags=CREATE_NO_WINDOW,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    if not _wait(lambda: port_open(HTTP_PORT), 25):
        return False, "本地入口 8899 没起来（服务可能启动失败，看 logs\\route.log）"

    # 评审修复（2026-12-04）：桌面开关与看门狗走同一个「锁内准入＋创建」入口，
    # 不再只等看门狗补建。拒绝时立刻给原因；看门狗仍是后备。
    started = tunnel_admission.client_start("tunnel_switch")
    if not started.get("ok"):
        return False, "准入拒绝：%s" % started.get("reason")

    # 创建已在协调者锁内完成；这里只等 SOCKS 就绪
    if not _wait(lambda: port_open(SOCKS_PORT), 40):
        return False, "隧道 40 秒未就绪（检查 VM 是否在运行、对端 443 是否可达）"

    set_proxy(True)
    if not proxy_enabled():
        return False, "系统代理写入失败"

    return True, ("已开：隧道通了，系统代理也开了（只有 GPT 系应用走隧道，浏览器和其它软件一律直连）。\n"
                  "走的是 443/TLS（TLS），链路上与普通 HTTPS 一致。\n"
                  "用完再点一次就是全关。")


# ---------- 关 ----------
def do_off(write_pause=True):
    # PAUSE 只代表用户主动暂停。网络原因触发的 off-auto 不得创建或清除它。
    if write_pause:
        with open(PAUSE, "w", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S") + " 由代理开关写入，阻止隧道自动重连\n")

    # 统一准入的关闭顺序（协调者执行，跨进程串行）：禁止新启动→杀 xray→
    # 独立回读进程与 1080 监听双清零→才撤本项目 WLAN 过滤。协调者不可达时
    # 退回本地杀进程；过滤留待协调者恢复后 reconcile 清理（安全方向的失败）。
    released = tunnel_admission.client_release("tunnel_switch %s" % ("off" if write_pause else "off-auto"))
    log("准入闸门关闭：%s" % released)

    for attempt in range(4):
        procs = tunnel_procs()
        for p in procs:
            try:
                subprocess.run(["taskkill.exe", "/F", "/PID", str(p["ProcessId"])],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15)
                log("已停止 xray PID %s" % p["ProcessId"])
            except Exception as e:
                log("停止 xray PID %s 失败：%r" % (p["ProcessId"], e))
        time.sleep(1.5)
        if not port_open(SOCKS_PORT) and not tunnel_procs():
            break

    set_proxy(False)
    st = status()
    if st["tunnel"] or st["procs"]:
        return False, "隧道仍在（PID %s），可能是服务刚重启过，再点一次" % (st["procs"],)
    if st["proxy"]:
        return False, "系统代理没关掉"
    return True, ("已全关：隧道断开、系统代理关闭，本机不再有任何境外长连接。\n"
                  "8899 本地入口保留（DSH 用 DeepSeek 模型不受影响）；\n"
                  "如果 DSH 那边选的是 GPT 模型，点开会失败 —— 要用就再点一次开关。")


def _wait(fn, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(0.5)
    return False


# ---------- 提示 ----------
def tip(title, body, timeout_ms=5000):
    log("提示：%s | %s" % (title, body.replace("\n", " / ")))
    if os.environ.get("SWITCH_QUIET") == "1":
        return
    try:
        # 未文档化但稳定的超时消息框；用户不点也会自己消失
        ctypes.windll.user32.MessageBoxTimeoutW(0, body, title, 0x40 | 0x40000, 0, timeout_ms)
    except Exception:
        try:
            ctypes.windll.user32.MessageBoxW(0, body, title, 0x40)
        except Exception:
            pass


BRIDGE = Path(DIR).parent / "qq-bridge"
MODEL_PROFILE = {
    "on": ("openai-codex", "gpt-6.2-sol", "low"),
    "off": ("deepseek-v411-flash", "deepseek-v4.1-flash", "high"),
}


def sync_model(action):
    provider, model, effort = MODEL_PROFILE[action]
    target = dict(provider=provider, model=model, reasoningEffort=effort)
    path = BRIDGE / "config.json"
    original = path.read_bytes()
    cfg = json.loads(original)
    port = int(cfg["consolePort"])
    if not port_open(port):
        # An absent bridge loads config.json on startup. Never overwrite a live writer.
        if (BRIDGE / "state" / "bridge.lock").exists():
            raise RuntimeError("桥接正在启动或离线锁仍在，请稍后重试")
        cfg["dsh"].update(target)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            tmp.write((json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        try:
            if path.read_bytes() != original or (BRIDGE / "state" / "bridge.lock").exists():
                raise RuntimeError("桥接状态或配置已改变，请重试")
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        return model + "（下次启动本地助手时生效）"

    token = str(cfg.get("consoleToken") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", token):
        token = (BRIDGE / "state" / "console-token").read_text().strip()

    def request(endpoint, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=9)
        try:
            conn.request("GET" if body is None else "POST", "/api/dsh/" + endpoint,
                         None if body is None else json.dumps(body),
                         {"Content-Type": "application/json", "x-console-token": token})
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"本地助手 {endpoint} 接口返回 HTTP {response.status}")
            return json.loads(response.read())
        finally:
            conn.close()

    current = request("model")
    if (current["provider"], current["model"]) != (provider, model):
        current = request("model", {"provider": provider, "model": model})
    if current["reasoningEffort"] != effort:
        request("effort", {"reasoningEffort": effort})
    actual = request("model")
    if any(actual.get(k) != v for k, v in target.items()):
        raise RuntimeError("本地助手回读的模型或默认思考档不一致")
    return f"{model}（默认 {effort}，消息自动判档）"


def main():
    action = (sys.argv[1] if len(sys.argv) > 1 else "toggle").lower()

    if action == "status":
        st = status()
        print(json.dumps(st, ensure_ascii=False))
        print("对外状态：%s" % ("开（有境外隧道）" if st["tunnel"] else "关（无境外隧道）"))
        return 0

    if action not in ("on", "off", "off-auto", "toggle"):
        return 2
    with open(os.path.join(LOG_DIR, "switch.lock"), "a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            tip("GPT 代理", "上一次切换仍在进行")
            return 1
        if action == "toggle":
            action = "off" if is_on() else "on"
        log("=== 执行 %s ===" % action)
        ok, msg = (do_on() if action == "on"
                   else do_off(write_pause=action != "off-auto"))
        if ok:
            try:
                sync_action = "off" if action == "off-auto" else action
                selected = sync_model(sync_action)
                msg = ("隧道和系统代理已开启" if action == "on" else "隧道和系统代理已关闭") + "。\n本地助手：" + selected
            except Exception as exc:
                ok = False
                msg = f"代理已{ '开启' if action == 'on' else '关闭' }，模型同步失败：{exc}"

    st = status()
    detail = ("隧道：%s\n系统代理：%s\n本地入口 8899：%s" % (
        "已连远端 VM" if st["tunnel"] else "未连（无境外连接）",
        "开" if st["proxy"] else "关",
        "在" if st["service"] else "不在",
    ))
    log("结果 ok=%s msg=%s" % (ok, msg))
    tip("GPT 代理 · %s" % (("已开启" if action == "on" else "已关闭") if ok else "操作失败"),
        ("%s\n\n%s" % (msg, detail)) if ok else msg)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        # 双击场景没有控制台，异常必须变成看得见的提示，否则等于静默失败
        log("未捕获异常：\n%s" % __import__("traceback").format_exc())
        tip("GPT 代理 · 出错", "脚本异常：\n%r\n\n详情见 logs\\switch.log" % (exc,), 15000)
        sys.exit(1)
