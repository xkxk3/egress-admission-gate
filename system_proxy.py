# -*- coding: utf-8 -*-
"""临时开关系统代理（只为浏览器登录 ChatGPT 用）。

用法：python system_proxy.py on | off | status
把 WinINET 系统代理指到 127.0.0.1:8899（只代理 OpenAI 系，其余直连，所以不影响正常上网）。
"""

import ctypes
import sys
import winreg

KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
SERVER = "127.0.0.1:8899"


def refresh():
    """让已开着的浏览器立刻用上新的代理设置（39=SETTINGS_CHANGED, 37=REFRESH）。"""
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)
        wininet.InternetSetOptionW(0, 37, 0, 0)
    except Exception:
        pass


def main():
    action = (sys.argv[1] if len(sys.argv) > 1 else "status").lower()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS) as k:
        if action == "on":
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, SERVER)
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "127.0.0.1;localhost;<local>")
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            refresh()
            print("系统代理已指向 %s" % SERVER)
        elif action == "off":
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            refresh()
            print("系统代理已关闭")
        else:
            en, _ = winreg.QueryValueEx(k, "ProxyEnable")
            try:
                srv, _ = winreg.QueryValueEx(k, "ProxyServer")
            except FileNotFoundError:
                srv = "(未设置)"
            print("ProxyEnable=%s ProxyServer=%s" % (en, srv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
