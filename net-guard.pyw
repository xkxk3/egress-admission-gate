# -*- coding: utf-8 -*-
"""网络环境守护。网络未获准时关闭已开启的出口隧道。

2026-12-04 减法（白板第 11 条裁决）：本项目不再控制整机出站防火墙。
A（校园网内无本项目隧道流量）/B（校园关联时 xray 已死、1080 不监听）
全部由统一准入闸门（tunnel_admission + WLAN 用户拒绝过滤）承担。
本进程只保留网络判定与隧道关停/恢复的调度。

判定节奏（2026-12-03 改：切换窗口从 5 秒压到亚秒级）：
1. 快路径：每 0.2 秒用 UDP connect 读一次路由选出的源地址（不发包，微秒级）。
   源地址一变说明换了网络，立刻「先断后判」——不等 SSID 判定结果先停隧道，
   防止切网瞬间客户端自动重连漏出境外连接。
2. 慢路径：每 POLL_INTERVAL 秒做一次完整判定（取网络名 + 名单比对），兜住
   「两个网络同网段、源地址不变」这种快路径看不见的切换。
3. 恢复：先断后判关掉隧道后，若最终判定为获准，且关闭前不是用户手动暂停的，
   自动把隧道拉回来，避免每次换 WiFi 都要手动重开。

隧道「只关不开」的例外就是上面第 3 条：只有本进程自己关的才恢复，
用户 pause 过的一律不动。
"""
import ctypes
import os
import socket
import subprocess
import sys
import threading
import time

import tunnel_admission
from network_policy import (ALLOW_FILE, DENY_FILE, POLL_INTERVAL, current_networks,
                            decide_networks, is_blacklisted)

DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DIR, "logs")
LOG = os.path.join(LOG_DIR, "net-guard.log")
# 心跳：提权后 net-guard 是高权限进程，普通权限读不到它的 CommandLine，
# 自检脚本没法靠命令行认它。改成看这个文件有没有在更新。
ALIVE = os.path.join(LOG_DIR, "net-guard.alive")
SWITCH = os.path.join(DIR, "tunnel_switch.py")
PAUSE = os.path.join(DIR, "tunnel.pause")
PY_EXE = os.path.join(os.path.dirname(sys.executable), "python.exe")
SOCKS_PORT = 1080
FAST_INTERVAL = 0.2
CREATE_NO_WINDOW = 0x08000000

# 隧道恢复的冷却：tunnel_switch on 内部最长等 40 秒，失败后立刻重试只会叠加超时。
# running 标记防止重复开线程：on 要握手，几秒到几十秒都有可能。
RECOVER = {"next": 0.0, "running": False}
RECOVER_COOLDOWN = 60.0

# 上一个「非空」的源地址，用来识别抖动：热点掉线再回来会走
# 「有地址 -> None -> 同一地址」，这种不该触发整机阻断。
STABLE = {"ip": None}

# off 的收尾实测要 6 秒（4 轮 sleep 1.5），放后台跑，别挡住判定和恢复。
# on/off 共用这把锁：切网抖动时两个 tunnel_switch 同时改 PAC 会互相覆盖。
SWITCH_LOCK = threading.Lock()
# 网络查询在锁外；防火墙与隧道动作串行，避免慢判定覆盖快路径的阻断。
ACTION_LOCK = threading.Lock()

os.makedirs(LOG_DIR, exist_ok=True)

# 统一准入协调者（白板 2026-12-04 第 5 条）：本进程是管理员，WLAN 过滤的
# 安装/撤销与「进程+监听双清零」回读都在这里串行；route_service 与
# tunnel_switch 经 127.0.0.1:8898 走同一套准入。
COORD = tunnel_admission.AdmissionCoordinator()


def log(msg):
    """时间戳带毫秒：验收要算「从源地址变化到隧道死、到防火墙生效」的两段延迟。"""
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()) + \
            ".%03d" % (int(time.time() * 1000) % 1000)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(stamp + " " + str(msg) + "\n")
        if os.path.getsize(LOG) > 512 * 1024:
            with open(LOG, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-300:]
            with open(LOG, "w", encoding="utf-8") as f:
                f.writelines(lines)
    except Exception:
        pass


def port_open(port):
    s = socket.socket()
    s.settimeout(0.6)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def source_ip():
    """路由选出的源地址。UDP connect 只查路由表，不产生任何数据包。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("223.5.5.5", 53))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def run_switch(action, timeout):
    with SWITCH_LOCK:
        return subprocess.run([PY_EXE, SWITCH, action],
                              cwd=DIR, capture_output=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW,
                              env=dict(os.environ, SWITCH_QUIET="1"))


def kill_tunnel():
    """精确掐断本项目隧道，不等 tunnel_switch 的 4 轮等待（实测 6 秒）。

    匹配走 tunnel_switch.tunnel_procs（可用名 + 本目录配置路径，按参数边界比对），
    不再用 taskkill /IM 按名字全杀——那样会误伤引用 xray-client.json.bak 的实例。
    匹配器要起一次 powershell，实测 428 ms，仍远早于 off 的 6 秒收尾。
    匹配器本身出错时才退回按进程名，保证「断」这一步不会静默失败。
    """
    procs = None
    try:
        from tunnel_switch import tunnel_procs
        procs = tunnel_procs(strict=True)
    except Exception as e:
        log("匹配隧道进程失败，回退按进程名：%r" % (e,))

    if procs is None:
        try:
            r = subprocess.run(["taskkill.exe", "/F", "/IM", "xray.exe"],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
            log("回退强杀 xray.exe：rc=%s" % r.returncode)
        except Exception as e:
            log("回退强杀失败：%r" % (e,))
        return

    if not procs:
        log("未见本项目隧道进程")
        return
    for p in procs:
        try:
            subprocess.run(["taskkill.exe", "/F", "/PID", str(p["ProcessId"])],
                           capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
            log("已强杀隧道 PID %s" % p["ProcessId"])
        except Exception as e:
            log("强杀 PID %s 失败：%r" % (p["ProcessId"], e))


def _switch_off(automatic=False):
    try:
        action = "off-auto" if automatic else "off"
        run_switch(action, 60)
        log("已执行 tunnel_switch %s" % action)
    except Exception as e:
        log("关闭失败：%r" % (e,))


def shutdown_tunnel(reason, wait_off=True):
    """自动关闭：走统一准入 release（禁止新启动→杀 xray→进程与 1080 监听
    双清零→撤本项目 WLAN 过滤），最后后台清理系统代理。

    PAUSE 只表示用户主动暂停；网络原因关闭由 restore 状态负责恢复，
    不写 PAUSE，避免回热点后被误判成用户手动暂停。
    """
    log("触发关闭：%s" % reason)
    result = COORD.release(reason)
    log("准入闸门关闭结果：%s" % result)
    if wait_off:
        _switch_off(automatic=True)
    else:
        threading.Thread(target=_switch_off, kwargs={"automatic": True}, daemon=True).start()


def start_tunnel():
    """恢复慢一些：on 要起 xray 并写回 PAC，实测约 6 秒，给 90 秒余量。

    返回是否成功：tunnel_switch 用退出码表示结果（0 成功、1 失败），
    调用方要靠它决定要不要进入冷却期，否则隧道真坏了会每轮重试刷日志。
    """
    log("恢复隧道：tunnel_switch on")
    try:
        result = run_switch("on", 90)
        ok = result.returncode == 0
        log("已执行 tunnel_switch on（rc=%s）" % result.returncode)
        return ok
    except Exception as e:
        log("恢复失败：%r" % (e,))
        return False


def start_tunnel_async():
    """后台拉起隧道，绝不能让 on 的握手卡住主循环。

    实测 2026-12-03 19:26：热点刚连上就触发 on，人随即又切回校园网，
    主循环被 tunnel_switch on 卡了 38 秒以上，这期间源地址怎么变都检测
    不到，防火墙一直停在 Allow —— 人在校园网里、境外直连全开。恢复本身
    要几秒到几十秒，但「盯着网络」这件事一毫秒都不能停。
    """
    if RECOVER["running"]:
        return
    RECOVER["running"] = True

    def _run():
        try:
            ok = start_tunnel()
            RECOVER["next"] = time.monotonic() + (0.0 if ok else RECOVER_COOLDOWN)
        except Exception as e:
            log("恢复线程异常：%r" % (e,))
            RECOVER["next"] = time.monotonic() + RECOVER_COOLDOWN
        finally:
            RECOVER["running"] = False

    try:
        threading.Thread(target=_run, daemon=True).start()
    except Exception as e:
        RECOVER["running"] = False
        log("恢复线程启动失败：%r" % (e,))


def check_once(last_status, restore, names=None):
    """做一次完整判定，返回 (last_status, restore)。

    只有明确获准（白名单命中且不在黑名单）才允许隧道在；黑名单、未知、
    不在白名单一律禁隧道，隧道在就经统一准入关停。防火墙不再由本项目触碰。
    """
    notices = []
    names = current_networks() if names is None else names
    state, reason = decide_networks(names, ALLOW_FILE, DENY_FILE, notices.append)
    blacklist = is_blacklisted(names, DENY_FILE)
    status = (names, reason, notices, blacklist)
    if status != last_status:
        for msg in notices:
            log(msg)
        log(reason or "当前网络：%s" % ", ".join(names))
        last_status = status

    if state is not True:
        if port_open(SOCKS_PORT):
            shutdown_tunnel(reason or "网络未获准", wait_off=False)
            # 明确不在黑名单（只是没进白名单）不自动恢复；黑名单/未知
            # 关掉后记 restore，回到获准网络时自动拉回。
            return last_status, blacklist is not False
        return last_status, False

    # 网络获准：隧道该在却不在就拉起来。
    #
    # 判据不能只用 restore（「这一轮是我关的」）：在校园网里隧道早就关了，
    # 回到热点时 restore 是 False，隧道会永远不恢复——第 4 条验收就是这么挂的。
    # 改成看「现在该在而实际不在」。
    #
    # 2026-12-03 补：但「不在」有两种，必须分开——一种是意外掉线，一种是用户
    # 自己 pause 的。「用户 pause 的一律不动」是本程序的硬约定，只按端口不通
    # 判定会把手动暂停也撤销掉（on 会删 tunnel.pause）。所以只有 restore
    # （本次是自己关的）或「没暂停且端口不通」才自动拉起。
    # PAUSE 永远优先于自动恢复；restore 只说明本轮因网络原因关过隧道。
    if (not os.path.exists(PAUSE)
            and (restore or not port_open(SOCKS_PORT))):
        # 后台拉，不阻塞：on 的握手最长几十秒，卡住主循环等于这段时间瞎了。
        if time.monotonic() >= RECOVER["next"]:
            start_tunnel_async()
    return last_status, False


def acquire_single_instance():
    """同名互斥体。看门狗按进程命令行判断存活，误判时可能重复拉起，
    这里再挡一道，避免两个守护同时跑导致重复关隧道。"""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        mutex = k32.CreateMutexW(None, False, "Local\\GptRouteNetGuard")
        if not mutex:
            log("创建单实例互斥体失败：%s，退出" % ctypes.get_last_error())
            return False
        if ctypes.get_last_error() == 183:
            return False
    except Exception as e:
        log("创建单实例互斥体异常：%r，退出" % (e,))
        return False
    return True


def heartbeat():
    """每 5 秒写一次。写失败不影响守护逻辑，只是自检看不到存活。"""
    try:
        with open(ALIVE, "w", encoding="utf-8") as handle:
            handle.write("%s pid=%d\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
    except OSError:
        pass


def is_elevated():
    """是否以管理员运行。WLAN 拒绝过滤的安装/撤销和跨用户掐进程都需要它。"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() == 1
    except Exception:
        return False


def main():
    # 2026-12-03 23:2x 修（终审暴露）：必须在上面的互斥体之前检查权限。
    #
    # 原来无管理员权限时只记一行日志就继续跑。登录时的实情是：HKCU Run 里的
    # 普通权限条目先启动，抢到 Local\GptRouteNetGuard；随后最高权限的计划任务
    # 拉起的实例发现互斥体已存在，按 ERROR_ALREADY_EXISTS 正常退出。结果是整个
    # 登录会话里跑着的是无权限实例——心跳在、进程在，但 WLAN 拒绝过滤装不上、
    # 提权进程杀不掉，准入闸门永不落地，而且没有任何路径能把它纠回来。
    #
    # 现在无权限直接退出，把互斥体让给管理员实例。退出的代价只是"少了一个干活
    # 的进程"，继续跑的代价是"看起来在干活，实际闸门是开的"。
    try:
        elevated = is_elevated()
    except Exception:
        elevated = False
    if not elevated:
        log("=== net-guard 启动（快速切换检测）===")
        log("管理员权限：否 —— 拒绝在无权限状态下运行并占用互斥体")
        log("无权限时 WLAN 拒绝过滤必然装不上；若继续运行，管理员实例会因"
            "互斥体已存在而退出，准入闸门将在整个登录会话内失效。"
            "请由看门狗拉起：计划任务 NetEgressGuard（RunLevel=Highest）。")
        return
    if not acquire_single_instance():
        return
    log("=== net-guard 启动（快速切换检测）===")
    log("管理员权限：是")
    heartbeat()
    COORD.serve()
    last_ip = source_ip()
    STABLE["ip"] = last_ip
    last_check = 0.0
    last_beat = 0.0
    work = {"version": 0, "fast_done": 0, "last_status": None, "restore": False}
    fast_pending = threading.Event()
    fast_running = threading.Event()
    slow_pending = threading.Event()

    def is_current(version):
        return (version == (work["version"], work["fast_done"]) and not fast_pending.is_set()
                and not fast_running.is_set())

    def fast_worker():
        while True:
            fast_pending.wait()
            fast_running.set()
            fast_pending.clear()
            try:
                with ACTION_LOCK:
                    work["last_status"] = None
                    was_up = port_open(SOCKS_PORT)
                    work["restore"] = was_up
                    if was_up:
                        log("先断后判：判定前先停隧道")
                        # 自动关闭不写 PAUSE；若已有用户 PAUSE，则恢复阶段仍会让位。
                        shutdown_tunnel("源地址变化，先断后判", wait_off=False)
            except Exception as e:
                log("快路径动作异常：%r" % (e,))
            finally:
                work["fast_done"] += 1
                fast_running.clear()
                slow_pending.set()

    def slow_worker():
        try:
            # 崩溃/重启/唤醒后的重判：按有效过滤、实际关联、进程与监听收敛。
            COORD.reconcile(force=True)
        except Exception as e:
            log("准入启动自检异常：%r" % (e,))
        while True:
            slow_pending.wait()
            slow_pending.clear()
            version = (work["version"], work["fast_done"])
            try:
                names = current_networks()
                with ACTION_LOCK:
                    if is_current(version):
                        work["last_status"], work["restore"] = check_once(
                            work["last_status"], work["restore"], names)
            except Exception as e:
                log("循环异常：%r" % (e,))
            try:
                COORD.reconcile()  # 自带 30 秒节流；拿不到锁就跳过
            except Exception as e:
                log("准入周期自检异常：%r" % (e,))

    threading.Thread(target=fast_worker, daemon=True).start()
    threading.Thread(target=slow_worker, daemon=True).start()
    while True:
        started = time.monotonic()
        if started - last_beat >= 5:
            last_beat = started
            heartbeat()
        force = False
        try:
            ip = source_ip()
            if ip != last_ip:
                log("源地址变化 %s -> %s" % (last_ip, ip))
                # 抖动识别：掉线再回来会走「有地址 -> None -> 同一地址」。
                # 不认这一种的话，热点每次 DHCP 续租都要白断几秒。
                same_as_before = ip is not None and ip == STABLE["ip"]
                if ip is not None:
                    STABLE["ip"] = ip
                last_ip = ip
                force = True
                work["version"] += 1
                work["last_status"] = None
                if ip is not None and not same_as_before:
                    # 2026-12-03 改：真换了网就立刻先停隧道，不再等 5 秒慢路径
                    # 判定，防止切网瞬间客户端自动重连漏出境外连接。判定为获准
                    # 网络时 check_once 会自动拉回——代价只是换网瞬间断一两秒。
                    fast_pending.set()
        except Exception as e:
            log("源地址检测异常：%r" % (e,))

        if force or (time.monotonic() - last_check) >= POLL_INTERVAL:
            last_check = time.monotonic()
            slow_pending.set()

        time.sleep(max(0.02, FAST_INTERVAL - (time.monotonic() - started)))


if __name__ == "__main__":
    main()