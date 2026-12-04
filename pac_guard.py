# -*- coding: utf-8 -*-
"""系统代理自愈：只修「某个客户端退出时留下的死代理」，不动用户的其它选择。

判据（命中任一条就修）：
  1. ProxyServer 指向 127.0.0.1:<端口>，但该端口没人监听 → 死代理
  2. AutoConfigURL 为空且上面那种死代理存在 → 一并恢复成 PAC

修法：清空 ProxyServer、写回 AutoConfigURL=http://127.0.0.1:8899/pac-ai.pac、ProxyEnable=1，
并通知 WinINET 刷新（InternetSetOption 39/37）。
如果 8899 本身不在（我们的服务没跑），什么都不做，避免把用户搞成"全断网"。
"""

import ctypes
import os
import re
import socket
import time
import winreg

KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
PAC = "http://127.0.0.1:8899/pac-ai.pac"
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "pac-guard.log")
os.makedirs(os.path.dirname(LOG), exist_ok=True)


def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def alive(port, host="127.0.0.1", timeout=0.6):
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


def read(k, name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, k) as key:
            return winreg.QueryValueEx(key, name)[0]
    except Exception:
        return None


def main():
    if not alive(8899):
        return 0  # 入口不在，别乱动
    server = read(KEY, "ProxyServer") or ""
    pac = read(KEY, "AutoConfigURL") or ""
    m = re.search(r"127\.0\.0\.1:(\d+)", server)
    if not m:
        return 0
    port = int(m.group(1))
    if port == 8899 or alive(port):
        return 0  # 不是死代理
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS) as k:
        winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, "")
        winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "<local>")
        winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, PAC)
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
    w = ctypes.windll.wininet
    w.InternetSetOptionW(0, 39, 0, 0)
    w.InternetSetOptionW(0, 37, 0, 0)
    log("修死代理 127.0.0.1:%d（原 PAC=%r）→ 恢复 PAC" % (port, pac))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())