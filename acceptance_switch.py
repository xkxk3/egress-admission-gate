# -*- coding: utf-8 -*-
"""实切验收记录器：同一时钟连续记录 WLAN 关联、xray 进程、1080 监听、
到隧道服务器的已建立连接、用户拒绝过滤与 tunnel.pause。

用法：python acceptance_switch.py <场景标签> [--duration 秒] [--interval 0.2]
输出：logs/acceptance-switch-<标签>-<时间戳>.jsonl（每行一个采样，epoch 毫秒）。
2026-12-04 减法（白板第 11 条）：防火墙不再由本项目控制， firewall 采样已删。
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import socket
import struct
import time

import tunnel_admission

DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DIR, "logs")
def _vm_ip():
    """出口服务器地址从 xray-client.json 读取（配置不入仓库，代码不硬编码）。"""
    try:
        with open(os.path.join(DIR, "xray-client.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg["outbounds"][0]["settings"]["vnext"][0]["address"]
    except (OSError, ValueError, KeyError, IndexError):
        return ""


VM_IP = _vm_ip()
VM_PORT = 443
SOCKS_PORT = 1080

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_TH32CS_SNAPPROCESS = 0x00000002


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]


def xray_pids():
    """按可执行名枚举 xray.exe（提权进程命令行不可读，名字+TCP 表足够定位）。"""
    snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    out = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        found = _k32.Process32FirstW(snap, ctypes.byref(entry))
        while found:
            if entry.szExeFile.lower() == "xray.exe":
                out.append(entry.th32ProcessID)
            found = _k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _k32.CloseHandle(snap)
    return out


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [("dwState", wt.DWORD), ("dwLocalAddr", wt.DWORD),
                ("dwLocalPort", wt.DWORD), ("dwRemoteAddr", wt.DWORD),
                ("dwRemotePort", wt.DWORD), ("dwOwningPid", wt.DWORD)]


def tcp_snapshot():
    get_table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    size = wt.DWORD(0)
    get_table(None, ctypes.byref(size), False, 2, 5, 0)
    buf = ctypes.create_string_buffer(size.value)
    err = get_table(buf, ctypes.byref(size), False, 2, 5, 0)
    if err:
        raise ctypes.WinError(err)
    count = wt.DWORD.from_buffer(buf).value
    rows = (_MIB_TCPROW_OWNER_PID * count).from_buffer(buf, ctypes.sizeof(wt.DWORD))
    want_socks = socket.htons(SOCKS_PORT)
    vm_addr = struct.unpack("<I", socket.inet_aton(VM_IP))[0]
    want_vm = socket.htons(VM_PORT)
    listen, vm_conn = [], []
    for r in rows:
        if r.dwState == 2 and r.dwLocalPort == want_socks:
            listen.append(r.dwOwningPid)
        if r.dwState == 5 and r.dwRemoteAddr == vm_addr and r.dwRemotePort == want_vm:
            vm_conn.append(r.dwOwningPid)
    return listen, vm_conn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--duration", type=float, default=0)
    ap.add_argument("--interval", type=float, default=0.2)
    args = ap.parse_args()
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, "acceptance-switch-%s-%s.jsonl"
                        % (args.label, time.strftime("%Y%m%d-%H%M%S")))
    start = time.time()
    n = 0
    with open(path, "a", encoding="utf-8") as out:
        while True:
            now = time.time()
            if args.duration and now - start >= args.duration:
                break
            rec = {"t": round(now * 1000), "wall": time.strftime("%H:%M:%S", time.localtime(now))}
            # 关联与过滤快照取自已提权的协调器：实测非提权进程
            # WlanQueryInterface current_connection 返回 1168，本地读全是 error。
            st = tunnel_admission.client_state(timeout=2)
            if st.get("error") or "associations" not in st:
                rec["coord_error"] = st.get("error") or repr(st)[:120]
            else:
                rec["assoc"] = st["associations"]
                rec["user_deny"] = st["user_deny"]
                rec["gp_permit"] = st.get("gp_permit", [])
                rec["gp_deny"] = st.get("gp_deny", [])
                rec["forbid"] = st["forbid"]
                rec["coord_procs"] = st["procs"]
                rec["coord_listen"] = st["listen_1080"]
            try:
                rec["xray_pids"] = xray_pids()
                rec["listen_1080"], rec["vm443_established"] = tcp_snapshot()
            except Exception as e:
                rec["tcp_error"] = repr(e)
            rec["pause"] = os.path.exists(os.path.join(DIR, "tunnel.pause"))
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            n += 1
            time.sleep(max(0.02, args.interval - (time.time() - now)))
    print("已记录 %d 个采样 -> %s" % (n, path))


if __name__ == "__main__":
    main()