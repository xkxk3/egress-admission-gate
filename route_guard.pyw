# -*- coding: utf-8 -*-
"""看门狗：每 60 秒看一次 8899，掉了就把 route_service.pyw 重新拉起来。

为什么要独立一个进程：服务自己崩了，服务内的 watchdog 也跟着没了；
DSH 的 .env 把全部外发都指向 8899，8899 一停本地助手就整个哑掉，所以必须有人在外面拉它。
"""

import ctypes
import os
import socket
import subprocess
import sys
import time

DIR = os.path.dirname(os.path.abspath(__file__))
PYW = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
SERVICE = os.path.join(DIR, "route_service.pyw")
NETGUARD = os.path.join(DIR, "net-guard.pyw")
LOG = os.path.join(DIR, "logs", "guard.log")
CREATE_NO_WINDOW = 0x08000000
FAST_TICK = 15        # 看门狗检查周期
SLOW_EVERY = 4        # 每 4 轮（60 秒）查一次 8899 与 net-guard，保持原节奏

os.makedirs(os.path.dirname(LOG), exist_ok=True)


def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def up():
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect(("127.0.0.1", 8899))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def net_guard_up():
    """网络守护是否还在跑。它没有自己的看门狗，崩了要到下次登录才回来，
    所以由这里每轮顺带盯一下。查不清时按「在跑」算，宁可漏一轮也不刷进程；
    net-guard 自带 Local\\GptRouteNetGuard 互斥体，重复拉起会自己退出。"""
    try:
        out = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "(Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe'\" | "
             "Where-Object { $_.CommandLine -like '*net-guard.pyw*' } | Measure-Object).Count"],
            capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW)
        text = out.stdout.decode("utf-8", "replace").strip()
        return text not in ("", "0")
    except Exception:
        return True


def is_elevated():
    """是否以管理员运行。看门狗必须以最高权限跑，否则它拉起的 net-guard 也装不上 WLAN 过滤。"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() == 1
    except Exception:
        return False


def main():
    # 2026-12-03 23:2x 修（终审暴露）：普通权限不做看门狗，只负责把最高权限任务叫起来。
    #
    # 登录时 HKCU Run 里的条目先于计划任务运行（实测两者都指向本文件）。若普通
    # 实例先取到互斥体，随后最高权限实例会因 ERROR_ALREADY_EXISTS 直接退出，
    # 而它拉起的 net-guard 也继承普通权限——WLAN 拒绝过滤全程装不上，
    # 准入闸门在整个登录会话内失效，且没有自愈路径。
    # 所以低权限入口只做一件事：触发 NetEgressGuard（RunLevel=Highest）然后退出。
    if not is_elevated():
        log("=== 看门狗：无管理员权限，转交计划任务 ===")
        try:
            result = subprocess.run(
                ["schtasks.exe", "/Run", "/TN", "NetEgressGuard"],
                capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=20)
            log("已请求计划任务 NetEgressGuard（最高权限），rc=%s" % result.returncode)
        except Exception as e:
            log("触发计划任务失败：%r" % (e,))
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        mutex = k32.CreateMutexW(None, False, "Local\\GptRouteGuard")
        if not mutex:
            log("创建单实例互斥体失败：%s，退出" % ctypes.get_last_error())
            return
        if ctypes.get_last_error() == 183:
            return
    except Exception as e:
        log("创建单实例互斥体异常：%r，退出" % (e,))
        return
    log("=== 看门狗启动 ===")
    miss = 1  # 启动时先按"疑似挂了"算一次，保证冷启动后几秒内就把服务拉起来
    tick = 0
    while True:
        if tick % SLOW_EVERY == 0:
            if up():
                miss = 0
            else:
                miss += 1
                if miss >= 2:  # 连续两次探测失败才拉起，避免服务启动中的误判
                    log("8899 不通，拉起服务")
                    try:
                        subprocess.Popen([PYW, SERVICE], creationflags=CREATE_NO_WINDOW,
                                         cwd=DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except Exception as e:
                        log("拉起失败：%r" % (e,))
                    miss = 0
            if not net_guard_up():
                log("net-guard 不在，拉起")
                try:
                    subprocess.Popen([PYW, NETGUARD], creationflags=CREATE_NO_WINDOW,
                                     cwd=DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception as e:
                    log("拉起 net-guard 失败：%r" % (e,))
        tick += 1
        time.sleep(FAST_TICK)


if __name__ == "__main__":
    main()
