# -*- coding: utf-8 -*-
"""离线回退：不依赖网络、不依赖协调者，在本机撤销本项目 WLAN 过滤。

顺序与准入闸门一致：先确认（必要时强杀）本项目 xray 与 1080 监听清零，
再撤过滤——绝不在隧道活着时撤过滤。只动本项目归属记录里的条目，
他人过滤原样保留。需要管理员（由 回退-WLAN过滤.cmd 提权入口调用）。
"""
import sys
import time

import tunnel_admission
import wlan_gate


def main():
    print("== 离线回退：WLAN 过滤 ==")
    try:
        procs = tunnel_admission.project_procs(strict=False)
        listeners = tunnel_admission.listen_pids(tunnel_admission.SOCKS_PORT)
    except Exception as e:
        print("进程/监听查询失败，为安全起见不动过滤：%r" % (e,))
        return 1
    if procs or listeners:
        print("隧道仍在（procs=%s listen=%s），先强杀" % ([p["ProcessId"] for p in procs], listeners))
        tunnel_admission.kill_pids([p["ProcessId"] for p in procs])
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            procs = tunnel_admission.project_procs(strict=False)
            listeners = tunnel_admission.listen_pids(tunnel_admission.SOCKS_PORT)
            if not procs and not listeners:
                break
            tunnel_admission.kill_pids([p["ProcessId"] for p in procs])
            time.sleep(0.5)
        if procs or listeners:
            print("未能清零，保持过滤不动。请人工排查。")
            return 1
    try:
        with wlan_gate.WlanSession() as session:
            before = session.get_filter_list(wlan_gate.USER_DENY)
            print("当前用户拒绝列表：%s" % (before or "空"))
            own = tunnel_admission._read_own()
            installed = {s for s, b in before if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}
            if own is None:
                own = (tunnel_admission.deny_ssids() or set()) & installed
            target = own & installed
            if not target:
                print("无本项目过滤条目，无需撤销。")
            else:
                remaining = wlan_gate.remove_entries(before, target)
                session.set_filter_list(wlan_gate.USER_DENY, remaining)
                readback = session.get_filter_list(wlan_gate.USER_DENY)
                print("撤销 %s 后回读：%s" % (sorted(target), readback or "空"))
                tunnel_admission._write_own(own - target)
            print("当前 WLAN 关联：%s" % session.associations())
    except Exception as e:
        print("过滤操作失败：%r" % (e,))
        return 1
    print("回退完成：校园网恢复可连。隧道开关与守护不受本脚本影响。")
    return 0


if __name__ == "__main__":
    sys.exit(main())