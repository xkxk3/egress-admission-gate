# -*- coding: utf-8 -*-
"""隧道统一准入闸门（协调者 + 客户端）。

架构（白板 2026-12-04 第 5 条；第 11 条减法后本项目不再控制整机出站防火墙）：
    Windows 允许关联校园网的前提是本项目 xray 已退出、1080 无监听、
    自动拉起被禁止。闸门是 WLAN 用户拒绝过滤（wlan_gate）＋进程/监听双清零。

协调者跑在 net-guard（管理员）里，通过 127.0.0.1:8898 提供操作：
    start    生产启动入口（2026-12-04 评审修复）：持锁一次完成
             查 pause/已有隧道→关联与名单判定→加过滤回读→复查关联→
             Popen 创建 xray→登记真实句柄→才放锁。与 release 共用同一把锁，
             消灭「拿到许可后暂停、等关停撤了过滤再补启动」的 TOCTOU 缝隙。
    release  关隧道：持同一把锁，杀 xray→独立回读进程与 TCP 监听表双清零
             →才撤本项目过滤条目。排队的 start 拿到锁后按当时网络与 pause
             重新判定，不存在旧许可。
    state    只读快照

所有创建 xray 的入口（route_service.start_xray、tunnel_switch.do_on）必须走
client_start；所有关闭入口（tunnel_switch off/off-auto、net-guard 先断后判、
stop_service）都走 release。协调者内部一把锁串行，跨进程请求经 HTTP 排队。
旧两段式 acquire/confirm 已按白板第 11 条删除（许可与创建分离有 TOCTOU 缝隙）。

失败语义一律 fail-closed：
    - 协调者不可达 → start 拒绝（隧道宁可不建）；release 调用方退回本地
      杀进程，过滤留待协调者恢复后 reconcile 清理（过滤在＝校园网连不上，
      是安全方向的失败）。
    - 关联/名单/过滤任何一项查不清 → 拒绝启动。
    - release 任一步失败 → 保持禁止与过滤，把原因写进日志。

崩溃/重启/休眠唤醒：协调者启动时与每 30 秒 reconcile——按 Windows 有效
过滤、实际 WLAN 关联、进程与监听重新判定，只清理本项目创建且已确认零进程
零监听的过滤条目。
"""
import ctypes
import ctypes.wintypes as wt
import http.client
import http.server
import json
import os
import subprocess
import threading
import time

import wlan_gate
from network_policy import DENY_FILE, current_networks, decide_networks, is_blacklisted, ALLOW_FILE

DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DIR, "logs")
OWN_FILE = os.path.join(LOG_DIR, "wlan-filter-own.json")
PAUSE = os.path.join(DIR, "tunnel.pause")
SOCKS_PORT = 1080
COORD_PORT = 8898
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

VERIFY_SECONDS = 8.0      # 进程+监听双清零的回读上限
RECONCILE_INTERVAL = 30.0


def log(msg):
    """协调者日志独立成文件，验收时与 net-guard.log 同一时钟对照。"""
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S") + ".%03d" % (int(time.time() * 1000) % 1000)
        with open(os.path.join(LOG_DIR, "admission.log"), "a", encoding="utf-8") as f:
            f.write(stamp + " " + str(msg) + "\n")
    except Exception:
        pass


# ---------- 独立回读：TCP 监听表（不依赖任何进程自述） ----------
_AF_INET = 2
_TCP_TABLE_OWNER_PID_ALL = 5
_MIB_TCP_LISTEN = 2


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [("dwState", wt.DWORD), ("dwLocalAddr", wt.DWORD),
                ("dwLocalPort", wt.DWORD), ("dwRemoteAddr", wt.DWORD),
                ("dwRemotePort", wt.DWORD), ("dwOwningPid", wt.DWORD)]


def listen_pids(port):
    """返回监听该 TCP 端口的 PID 列表。查询失败向上抛——查不清不是零。"""
    get_table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    size = wt.DWORD(0)
    get_table(None, ctypes.byref(size), False, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0)
    buf = ctypes.create_string_buffer(size.value)
    error = get_table(buf, ctypes.byref(size), False, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0)
    if error:
        raise ctypes.WinError(error)
    count = wt.DWORD.from_buffer(buf).value
    rows = (_MIB_TCPROW_OWNER_PID * count).from_buffer(buf, ctypes.sizeof(wt.DWORD))
    want = ((port & 0xFF) << 8) | (port >> 8)
    return [row.dwOwningPid for row in rows
            if row.dwState == _MIB_TCP_LISTEN and row.dwLocalPort == want]


def project_procs(strict=True):
    """本项目 xray 进程（按可执行名+本目录配置参数边界匹配）。"""
    from tunnel_switch import tunnel_procs
    return tunnel_procs(strict=strict)


def kill_pids(pids):
    for pid in pids:
        try:
            subprocess.run(["taskkill.exe", "/F", "/PID", str(pid)],
                           capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
            log("已强杀 PID %s" % pid)
        except Exception as e:
            log("强杀 PID %s 失败：%r" % (pid, e))


def deny_ssids():
    """net-deny.txt 的原始 SSID（保留大小写；WLAN 过滤按字节精确匹配）。"""
    try:
        with open(DENY_FILE, encoding="utf-8-sig") as f:
            return {line.strip() for line in f if line.strip() and not line.strip().startswith("#")}
    except (OSError, UnicodeError):
        return None


def _read_own():
    try:
        with open(OWN_FILE, encoding="utf-8") as f:
            return set(json.load(f).get("ssids", []))
    except (OSError, ValueError):
        return None


def _write_own(ssids):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(OWN_FILE, "w", encoding="utf-8") as f:
            json.dump({"ssids": sorted(ssids), "updated": time.strftime("%Y-%m-%d %H:%M:%S")}, f,
                      ensure_ascii=False)
    except OSError as e:
        log("过滤归属记录写入失败：%r" % (e,))


class AdmissionCoordinator:
    """只在管理员进程（net-guard）里实例化。所有公开方法自带串行锁。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.forbid = False
        self.generation = 0
        self.started = {}          # pid -> {"proc": 句柄, "caller":…, "at":…}（start 登记）
        self.last_reconcile = 0.0
        self.httpd = None

    # ---- 内部：过滤安装/撤销（锁内调用） ----
    def _install_filter(self, session, wanted):
        existing = session.get_filter_list(wlan_gate.USER_DENY)
        merged = wlan_gate.merge_entries(existing, wanted)
        if merged != existing:
            session.set_filter_list(wlan_gate.USER_DENY, merged)
        readback = {s for s, b in session.get_filter_list(wlan_gate.USER_DENY)
                    if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}
        missing = wanted - readback
        if missing:
            raise RuntimeError("过滤回读缺项：%s" % ", ".join(sorted(missing)))
        effective, detail = wlan_gate.deny_effective(session, wanted)
        if effective is not True:
            raise RuntimeError("拒绝过滤无效：%s" % detail)
        own = _read_own()
        if own is None:
            own = set()
        _write_own(own | wanted)
        return detail

    def _remove_filter(self, session):
        """只撤本项目记录的条目；他人条目原样保留。返回是否做了写入。"""
        own = _read_own()
        existing = session.get_filter_list(wlan_gate.USER_DENY)
        installed = {s for s, b in existing if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}
        if own is None:
            # 归属记录丢失（崩溃在写入前）：把名单内且已安装的条目认领为本项目，
            # 否则孤儿过滤永远没人清。当前本机用户列表为空，此路径是兜底。
            own = (deny_ssids() or set()) & installed
            if own:
                log("归属记录缺失，认领已安装条目：%s" % ", ".join(sorted(own)))
        target = own & installed
        if not target:
            return False
        remaining = wlan_gate.remove_entries(existing, target)
        session.set_filter_list(wlan_gate.USER_DENY, remaining)
        readback = {s for s, b in session.get_filter_list(wlan_gate.USER_DENY)
                    if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}
        if target & readback:
            raise RuntimeError("过滤撤销回读仍在：%s" % ", ".join(sorted(target & readback)))
        _write_own(own - target)
        return True

    def _campus_associated(self, associations, wanted):
        """返回 (是否关联黑名单, 是否查不清)。查不清必须当不安全。"""
        if any("error" in a for a in associations):
            return False, True
        lowered = {s.casefold() for s in wanted}
        hit = any(a.get("ssid") and a["ssid"].casefold() in lowered for a in associations)
        return hit, False

    # ---- 对外操作 ----
    def _admit(self, caller):
        """锁内准入判定＋装过滤回读＋复查关联。返回 (detail, None) 或 (None, 拒绝原因)。"""
        wanted = deny_ssids()
        if not wanted:
            return None, "黑名单读不到或为空，拒绝启动"
        try:
            with wlan_gate.WlanSession() as session:
                associations = session.associations()
                campus, unclear = self._campus_associated(associations, wanted)
                if unclear:
                    return None, "WLAN 关联查不清，拒绝启动"
                if campus:
                    return None, "已关联校园网，拒绝启动"
                names = current_networks()
                if is_blacklisted(names, DENY_FILE) is not False:
                    return None, "网络名单判定未获准：%s" % (names or "未知",)
                state, reason = decide_networks(names, ALLOW_FILE, DENY_FILE, lambda m: None)
                if state is not True:
                    return None, "网络未获准：%s" % reason
                detail = self._install_filter(session, wanted)
                # 加过滤后复查关联：过滤不踢已有关联，若此刻已在校园网必须拒绝。
                associations = session.associations()
                campus, unclear = self._campus_associated(associations, wanted)
                if unclear or campus:
                    return None, "过滤后复查关联未通过（校园网=%s 查不清=%s）" % (campus, unclear)
        except Exception as e:
            log("准入检查失败（%s）：%r" % (caller, e))
            return None, "准入检查失败：%r" % (e,)
        return detail, None

    def _spawn_xray(self):
        """锁内创建 xray，返回真实 Popen 句柄。路径与 route_service 保持一致。
        隔离测试覆盖本方法以生成真实替身子进程，不碰真 xray。"""
        from route_service import XRAY, XRAY_CFG
        if not os.path.exists(XRAY):
            raise FileNotFoundError("找不到 xray 可执行文件：%s" % XRAY)
        return subprocess.Popen(
            [XRAY, "run", "-c", XRAY_CFG],
            creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(LOG_DIR, "xray.err.log"), "ab"),
        )

    def start(self, caller):
        """生产启动入口：准入＋创建在同一个锁内一次完成，与 release 互斥。
        排队的请求拿到锁后按当时的网络与 pause 状态重新判定，无旧许可可用。"""
        with self.lock:
            if os.path.exists(PAUSE):
                return {"ok": False, "reason": "tunnel.pause 存在，手动暂停中"}
            if self.forbid:
                return {"ok": False, "reason": "关闭流程进行中，禁止新启动"}
            try:
                if listen_pids(SOCKS_PORT) or project_procs(strict=False):
                    return {"ok": True, "already": True, "detail": "隧道已在，不重复创建"}
            except Exception as e:
                return {"ok": False, "reason": "已有隧道回读不清，拒绝启动：%r" % (e,)}
            detail, reason = self._admit(caller)
            if reason:
                return {"ok": False, "reason": reason}
            try:
                proc = self._spawn_xray()
            except Exception as e:
                log("start 创建失败（%s）：%r" % (caller, e))
                return {"ok": False, "reason": "创建 xray 失败：%r" % (e,)}
            if proc.poll() is not None:
                log("start 创建后立即退出（exit=%s）" % proc.returncode)
                return {"ok": False, "reason": "xray 创建后立即退出（exit=%s）" % proc.returncode}
            self.started[proc.pid] = {"proc": proc, "caller": caller, "at": time.time()}
            log("start 落地 pid=%s（%s）：过滤已生效（%s）" % (proc.pid, caller, detail))
            return {"ok": True, "pid": proc.pid, "generation": self.generation}

    def release(self, reason):
        with self.lock:
            wanted = deny_ssids() or set()
            # 快速路径：已经零进程零监听、过滤不在 → 无事可做。
            try:
                quick = (not project_procs(strict=False) and not listen_pids(SOCKS_PORT))
                if quick:
                    with wlan_gate.WlanSession() as session:
                        installed = {s for s, b in session.get_filter_list(wlan_gate.USER_DENY)}
                    if not (wanted & installed):
                        return {"ok": True, "detail": "已处于关闭态"}
            except Exception:
                pass  # 查不清就走完整流程

            self.forbid = True
            self.generation += 1
            log("release 开始：%s（generation=%d）" % (reason, self.generation))
            try:
                try:
                    procs = project_procs(strict=True)
                except Exception as e:
                    log("匹配失败，回退按进程名：%r" % (e,))
                    subprocess.run(["taskkill.exe", "/F", "/IM", "xray.exe"],
                                   capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
                    procs = []
                kill_pids([p["ProcessId"] for p in procs])
                # 创建只发生在 start 的锁内，release 持同一把锁期间不可能有
                # 在途 Popen；回读循环兜住杀完后的残留与监听归属。
                deadline = time.monotonic() + VERIFY_SECONDS
                while True:
                    try:
                        procs = project_procs(strict=True)
                        listeners = listen_pids(SOCKS_PORT)
                    except Exception as e:
                        log("release 回读失败：%r" % (e,))
                        return {"ok": False, "detail": "回读失败，保持禁止与过滤：%r" % (e,)}
                    if procs:
                        kill_pids([p["ProcessId"] for p in procs])
                    if listeners:
                        # 1080 为本项目专用端口：命令行匹配漏掉的进程，
                        # 按监听归属兜底杀，否则双清零永远达不到。
                        kill_pids(listeners)
                    if not procs and not listeners:
                        break
                    if time.monotonic() >= deadline:
                        log("release 超时未清零：procs=%s listen=%s" % (procs, listeners))
                        return {"ok": False, "detail": "进程/监听未清零，保持禁止与过滤"}
                    time.sleep(0.4)
                log("release 双清零确认：进程=[] 监听=[]")
                self.started.clear()
                try:
                    with wlan_gate.WlanSession() as session:
                        removed = self._remove_filter(session)
                    log("release 过滤撤销：%s" % ("已撤本项目条目" if removed else "无本项目条目"))
                except Exception as e:
                    log("release 过滤撤销失败：%r（保持过滤，校园网暂不可连，原因已留档）" % (e,))
                    return {"ok": False, "detail": "过滤撤销失败：%r" % (e,)}
                return {"ok": True, "detail": "已关停并撤销过滤"}
            finally:
                self.forbid = False

    def reconcile(self, force=False):
        """崩溃/重启/唤醒后的重判，以及周期自愈。拿不到锁就跳过（下轮再来）。"""
        if not self.lock.acquire(blocking=False):
            return
        try:
            now = time.monotonic()
            if not force and now - self.last_reconcile < RECONCILE_INTERVAL:
                return
            self.last_reconcile = now
            wanted = deny_ssids()
            if not wanted:
                return
            try:
                procs = project_procs(strict=False)
                listeners = listen_pids(SOCKS_PORT)
                with wlan_gate.WlanSession() as session:
                    associations = session.associations()
                    campus, unclear = self._campus_associated(associations, wanted)
                    installed = {s for s, b in session.get_filter_list(wlan_gate.USER_DENY)
                                 if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}
                    if unclear:
                        log("reconcile：关联查不清，本轮不动")
                        return
                    tunnel_up = bool(procs or listeners)
                    if tunnel_up and (campus or is_blacklisted(current_networks(), DENY_FILE) is not False):
                        log("reconcile 紧急关停：隧道在而网络不允许（campus=%s）" % campus)
                        kill_pids([p["ProcessId"] for p in procs] + listeners)
                        self.started.clear()
                        return
                    if tunnel_up and not (wanted <= installed):
                        log("reconcile：隧道在而过滤缺，补装")
                        self._install_filter(session, wanted)
                        return
                    if not tunnel_up and (wanted & installed):
                        log("reconcile：零进程零监听，清理孤儿过滤")
                        self._remove_filter(session)
            except Exception as e:
                log("reconcile 异常：%r" % (e,))
        finally:
            self.lock.release()

    def state(self):
        with self.lock:
            out = {"forbid": self.forbid, "generation": self.generation}
            try:
                out["listen_1080"] = listen_pids(SOCKS_PORT)
                out["procs"] = [p["ProcessId"] for p in project_procs(strict=False)]
                with wlan_gate.WlanSession() as session:
                    out["associations"] = session.associations()
                    out["user_deny"] = session.get_filter_list(wlan_gate.USER_DENY)
                    out["gp_permit"] = session.get_filter_list(wlan_gate.GP_PERMIT)
                    out["gp_deny"] = session.get_filter_list(wlan_gate.GP_DENY)
                    out["own"] = sorted(_read_own() or [])
            except Exception as e:
                out["error"] = repr(e)
            return out

    # ---- 本机 HTTP IPC（仅回环） ----
    def serve(self):
        coord = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, obj, code=200):
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/state":
                    self._send(coord.state())
                else:
                    self._send({"error": "not found"}, 404)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    req = json.loads(self.rfile.read(length) or b"{}")
                except Exception:
                    req = {}
                if self.path == "/start":
                    self._send(coord.start(str(req.get("caller") or "?")))
                elif self.path == "/release":
                    self._send(coord.release(str(req.get("reason") or "未注明")))
                else:
                    self._send({"error": "not found"}, 404)

        try:
            self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", COORD_PORT), Handler)
        except OSError as e:
            log("准入 IPC 绑定失败：%r（进程内准入仍可用，跨进程调用将 fail-closed）" % (e,))
            return
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        log("准入 IPC 就绪：127.0.0.1:%d" % COORD_PORT)


# ---------- 客户端（任何权限都可调用；协调者负责提权动作） ----------
def _request(method, path, body=None, timeout=10):
    conn = http.client.HTTPConnection("127.0.0.1", COORD_PORT, timeout=timeout)
    try:
        payload = json.dumps(body or {}).encode("utf-8")
        conn.request(method, path, payload if method == "POST" else None,
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        return json.loads(resp.read())
    finally:
        conn.close()


def client_start(caller, timeout=30):
    """生产启动入口：协调者持锁完成准入＋创建＋登记，返回真实 pid。
    超时给 30s：锁内可能排在一次完整 release（最长约 12s）之后。"""
    try:
        return _request("POST", "/start", {"caller": caller}, timeout)
    except Exception as e:
        return {"ok": False, "reason": "准入协调者不可达：%r" % (e,)}


def client_release(reason, timeout=45):
    try:
        return _request("POST", "/release", {"reason": reason}, timeout)
    except Exception as e:
        return {"ok": False, "detail": "协调者不可达：%r" % (e,)}


def client_state(timeout=5):
    try:
        return _request("GET", "/state", timeout=timeout)
    except Exception as e:
        return {"error": repr(e)}


if __name__ == "__main__":
    import sys
    action = (sys.argv[1] if len(sys.argv) > 1 else "state").lower()
    if action == "state":
        print(json.dumps(client_state(), ensure_ascii=False, indent=2))
    elif action == "release":
        print(json.dumps(client_release("命令行手动"), ensure_ascii=False))
    else:
        print("用法：python tunnel_admission.py [state|release]")