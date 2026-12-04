# -*- coding: utf-8 -*-
"""每 5 分钟自检：8899 或 net-guard 任一失联，就重启最高权限主任务。

2026-12-03 23:3x 补：原来只看 8899。而 route_guard 与 net-guard 是两个独立进程，
只要 8899（route_service）还活着，这里就直接 return，不会启动 NetEgressGuard；
于是没人拉起 route_guard，也没人拉起 net-guard——整个登录会话里整机阻断彻底
消失，而 check-all 仍然显示「8899 正常、防护到位」。这和登录竞态那条是同一类：
看起来有东西在跑，实际闸门没人管。

现在同时看 net-guard 的心跳文件，两个条件任一不满足就触发最高权限任务。
net-guard 每 5 秒写一次心跳，120 秒等于连续 24 次没写，不是抖动。
"""

import os
import socket
import subprocess
import sys
import time

CREATE_NO_WINDOW = 0x08000000
HOST, PORT = "127.0.0.1", 8899
TASK = "NetEgressGuard"  # 2026-11-25 修正：原先写的 GptRouteGuard 不存在，导致本自检从未生效
ALIVE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "net-guard.alive")
HEARTBEAT_MAX_AGE = 120  # 秒


def up():
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((HOST, PORT))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def guard_alive():
    """net-guard 心跳是否新鲜。文件缺失、读不到、或过期，一律算失联。"""
    try:
        return (time.time() - os.path.getmtime(ALIVE)) <= HEARTBEAT_MAX_AGE
    except OSError:
        return False


def main():
    if up() and guard_alive():
        return 0
    try:
        subprocess.run(["schtasks.exe", "/run", "/tn", TASK],
                       creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=30)
    except Exception:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())