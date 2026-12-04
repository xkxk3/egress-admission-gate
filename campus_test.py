# -*- coding: utf-8 -*-
"""校园网实测工具。两个模式：

verify —— 已在校园网（或已在热点）时跑一遍连通性矩阵，出「哪些通、哪些不通」。
          默认拒绝是整机策略、进程无关，所以用裸 socket 打任意端点就代表所有程序
          （浏览器、系统组件、后台服务走的都是同一条出站策略）。

watch  —— 切网前先在热点上启动。它守住两条到境外的长连接，等你连上校园网，
          记录三个时刻：源地址变化、防火墙变 Block、两条连接各自断掉/读超时。
          第三个数字就是「在 v6 上等超时」那一段，属于延迟不是漏出。

用法：
  python campus_test.py verify
  python campus_test.py watch
  python campus_test.py verify --campus-url http://jw.example.edu.cn
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DIR, "logs")
NETGUARD_LOG = os.path.join(LOG_DIR, "net-guard.log")
CREATE_NO_WINDOW = 0x08000000

def _vm_ip():
    """出口服务器地址从 xray-client.json 读取（配置不入仓库，代码不硬编码）。"""
    try:
        with open(os.path.join(DIR, "xray-client.json"), encoding="utf-8") as f:
            return json.load(f)["outbounds"][0]["settings"]["vnext"][0]["address"]
    except (OSError, ValueError, KeyError, IndexError):
        return None


# 境外目标：裸 IP 不依赖 DNS，也不受 hosts 干扰，才算防火墙层的证据。
FOREIGN_V4 = [("1.1.1.1", 443), ("8.8.8.8", 53)]
_vm = _vm_ip()
if _vm:
    FOREIGN_V4.append((_vm, 443))
FOREIGN_V6 = [("2606:4700:4700::1111", 443)]
DOMESTIC = [("www.baidu.com", 443), ("www.qq.com", 443), ("223.5.5.5", 53)]
LONG_LIVE_V4 = ("1.1.1.1", 80)
LONG_LIVE_V6 = ("2606:4700:4700::1111", 80)
HTTP_PROBE = b"GET / HTTP/1.0\r\nHost: probe\r\nConnection: keep-alive\r\n\r\n"


def now_stamp():
    return time.strftime("%H:%M:%S", time.localtime()) + ".%03d" % (int(time.time() * 1000) % 1000)


class Report:
    def __init__(self):
        self.lines = []

    def add(self, text=""):
        print(text)
        self.lines.append(text)

    def save(self, tag):
        os.makedirs(LOG_DIR, exist_ok=True)
        name = time.strftime("campus-test-%Y%m%d-%H%M%S") + "-" + tag + ".log"
        path = os.path.join(LOG_DIR, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(self.lines) + "\n")
        print("\n报告已写入：%s" % path)
        return path


def run(args, timeout=8):
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None


def decode(raw):
    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def source_ip(family=socket.AF_INET):
    probe = ("223.5.5.5", 53) if family == socket.AF_INET else ("2400:3200::1", 53)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect(probe)
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def network_names():
    result = run(["netsh", "wlan", "show", "interfaces"])
    names = []
    if result is None:
        return names
    for line in decode(result.stdout).splitlines():
        field, sep, value = line.partition(":")
        if sep and field.strip() == "SSID" and value.strip():
            names.append(value.strip())
    return names


def net_profiles():
    """连接名与类别，用 PowerShell 一次取回（含热点与校园网的 profile 归属）。"""
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
              "Get-NetConnectionProfile | ForEach-Object { \"$($_.Name)|$($_.NetworkCategory)\" }")
    result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=20)
    profiles = []
    if result:
        for line in decode(result.stdout).splitlines():
            name, sep, category = line.partition("|")
            if sep:
                profiles.append((name.strip(), category.strip()))
    return profiles


def firewall_blocked():
    """True/False/None。直接读 netsh，比起 PowerShell 快三倍，够 0.3 秒轮询用。"""
    result = run(["netsh", "advfirewall", "show", "allprofiles"], timeout=10)
    if result is None:
        return None
    text = decode(result.stdout)
    if "阻止出站" in text or "BlockOutbound" in text:
        return True
    if "允许出站" in text or "AllowOutbound" in text:
        return False
    return None


def tcp_probe(host, port, timeout=3.0, family=socket.AF_UNSPEC):
    started = time.monotonic()
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    last = None
    for info in infos:
        sock = socket.socket(info[0], info[1])
        sock.settimeout(timeout)
        try:
            sock.connect(info[4])
            return True, int((time.monotonic() - started) * 1000), None
        except OSError as exc:
            last = exc
        finally:
            sock.close()
    return False, int((time.monotonic() - started) * 1000), last


def verify(campus_url=None):
    report = Report()
    report.add("== 校园网出站闸门实测 %s ==" % now_stamp())
    report.add("网络：%s" % (", ".join(network_names()) or "取不到"))
    for name, category in net_profiles():
        report.add("  profile：%s / %s" % (name, category))
    report.add("源地址 v4：%s；v6：%s" % (source_ip() or "无", source_ip(socket.AF_INET6) or "无"))
    report.add("防火墙默认出站：%s" % ("Block" if firewall_blocked() else
                                    "Allow" if firewall_blocked() is False else "读不到"))
    report.add("")

    report.add("-- 境外（期望：被拒）--")
    for host, port in FOREIGN_V4:
        ok, ms, err = tcp_probe(host, port, family=socket.AF_INET)
        report.add("  %-18s :%-5d %s  %sms  %s" % (
            host, port, "通" if ok else "拒", ms, (err or "") if not ok else ""))
    if source_ip(socket.AF_INET6):
        for host, port in FOREIGN_V6:
            ok, ms, err = tcp_probe(host, port, family=socket.AF_INET6)
            report.add("  %-18s :%-5d %s  %sms  %s" % (
                host, port, "通" if ok else "拒", ms, (err or "") if not ok else ""))
    else:
        report.add("  （本机当前无 IPv6 地址，v6 项未测）")
    report.add("")

    report.add("-- 国内（期望：通）--")
    for host, port in DOMESTIC:
        ok, ms, err = tcp_probe(host, port)
        report.add("  %-18s :%-5d %s  %sms  %s" % (
            host, port, "通" if ok else "不通", ms, (err or "") if not ok else ""))
    if campus_url:
        host = campus_url.split("//")[-1].split("/")[0]
        port = 443 if campus_url.startswith("https") else 80
        ok, ms, err = tcp_probe(host, port)
        report.add("  %-18s :%-5d %s  %sms  %s（校内）" % (
            host, port, "通" if ok else "不通", ms, (err or "") if not ok else ""))
    report.add("")

    report.add("-- 私网（期望：通）--")
    gateway = None
    result = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                  "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop"])
    if result:
        gateway = decode(result.stdout).strip().splitlines()[0:1]
        gateway = gateway[0] if gateway else None
    if gateway:
        ok, ms, err = tcp_probe(gateway, 80, timeout=2)
        report.add("  网关 %-13s :80    %s  %sms" % (gateway, "通" if ok else "不通/未开 80", ms))
    else:
        report.add("  取不到默认网关")
    report.add("")

    report.add("-- 说明 --")
    report.add("默认拒绝是整机策略，进程无关：上面每一条被拒的裸 IP 连接，浏览器、")
    report.add("系统组件、后台服务走同一条路径，结论等价，不需要逐个程序复测。")
    return report.save("verify")


def open_probe(family, host, port):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(4)
    try:
        sock.connect((host, port))
        sock.sendall(HTTP_PROBE)
        sock.recv(64)
        return sock
    except OSError:
        sock.close()
        return None


def still_alive(sock, timeout=2.0):
    """发一次请求，能不能在 timeout 内收到响应。Block 之后这里会一直超时。"""
    try:
        sock.sendall(HTTP_PROBE)
    except OSError:
        return False
    try:
        sock.settimeout(timeout)
        return bool(sock.recv(64))
    except socket.timeout:
        return False
    except OSError:
        return False


def watch(seconds=150):
    report = Report()
    report.add("== 切网延迟观测 %s ==" % now_stamp())
    base_v4 = source_ip()
    report.add("基线：网络 %s，源地址 %s" % (", ".join(network_names()) or "取不到", base_v4))
    report.add("基线时防火墙：%s" % ("Block" if firewall_blocked() else "Allow/读不到"))
    report.add("请现在连上校园网。观察 %d 秒。" % seconds)
    report.add("")

    alive = {}
    for label, family, target in (("v4", socket.AF_INET, LONG_LIVE_V4),
                                  ("v6", socket.AF_INET6, LONG_LIVE_V6)):
        if family == socket.AF_INET6 and not source_ip(socket.AF_INET6):
            report.add("  %s 长连接：本机无 IPv6，跳过" % label)
            continue
        sock = open_probe(family, *target)
        if sock:
            alive[label] = sock
            report.add("  %s 长连接：已建立到 %s:%d" % ((label,) + target))
        else:
            report.add("  %s 长连接：建立失败（基线时就不通，无法观测）" % label)
    report.add("")

    t0 = t_block = None
    broken = {}
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        ip = source_ip()
        if t0 is None and base_v4 and ip != base_v4:
            t0 = time.monotonic()
            report.add("[%s] 源地址变化：%s -> %s（t0）" % (now_stamp(), base_v4, ip))
        if t0 is not None and t_block is None and firewall_blocked():
            t_block = time.monotonic()
            report.add("[%s] 防火墙已 Block（t2），距源地址变化 %d ms"
                       % (now_stamp(), int((t_block - t0) * 1000)))
        for label, sock in list(alive.items()):
            if label in broken:
                continue
            if still_alive(sock, timeout=2.0):
                continue
            broken[label] = time.monotonic()
            gap = ("距 t0 %d ms" % int((broken[label] - t0) * 1000)) if t0 else "t0 未捕获"
            report.add("[%s] %s 长连接读超时（断点），%s" % (now_stamp(), label, gap))
        if t0 is not None and t_block is not None and len(broken) == len(alive):
            report.add("观测目标已全部完成，提前结束等待。")
            break
        time.sleep(0.3)
    for sock in alive.values():
        try:
            sock.close()
        except OSError:
            pass

    report.add("")
    report.add("-- 结论数据 --")
    if t0 is None:
        report.add("未捕获源地址变化：这次没有切网，或校园网沿用同一源地址。")
    else:
        report.add("防火墙生效段：%s" % ("%d ms" % int((t_block - t0) * 1000) if t_block else "未捕获"))
        for label, moment in broken.items():
            report.add("%s 连接断点距 t0：%d ms（延迟，不是漏出——期间发出的包已被默认拒绝丢弃）"
                       % (label, int((moment - t0) * 1000)))
        missing = [label for label in alive if label not in broken]
        for label in missing:
            report.add("%s 连接在观测窗口内一直能收到响应，需复查策略是否真的生效" % label)
    report.add("")
    report.add("-- 手工对照 --")
    report.add("net-guard 日志里的同一次切换（毫秒时间戳）：")
    if os.path.exists(NETGUARD_LOG):
        tail = open(NETGUARD_LOG, encoding="utf-8", errors="replace").read().splitlines()[-14:]
        for line in tail:
            report.add("  " + line)
    return report.save("watch")


def main():
    parser = argparse.ArgumentParser(description="校园网出站闸门实测")
    parser.add_argument("mode", choices=("verify", "watch"))
    parser.add_argument("--campus-url", default=None, help="校内门户地址，如 http://jw.example.edu.cn")
    parser.add_argument("--seconds", type=int, default=150)
    args = parser.parse_args()
    if args.mode == "verify":
        verify(args.campus_url)
    else:
        watch(args.seconds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
