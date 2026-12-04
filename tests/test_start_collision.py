# -*- coding: utf-8 -*-
"""隔离撞车验收（2026-12-04 评审修复第 3 条）。

启动与关停故意撞在一起，用**真实子进程**（python 替身，不碰真 xray）记录
创建、退出与过滤撤销的先后。两种先后顺序都验：
  A. start 先拿锁、创建慢 → release 排队；撤过滤必须晚于创建与退出。
  B. release 先拿锁、pause 已写 → 排队的 start 必须按当时 pause 拒绝，零创建。
  C. release 先拿锁、无 pause 且网络仍获准 → 排队的 start 重新判定后
     先重装过滤再创建（新许可，不是旧许可补启动）。
不变量：任何「撤过滤之后」都不存在来自旧许可的迟到进程。
"""
import ctypes
import ctypes.wintypes as wt
import json
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import tunnel_admission
import wlan_gate

STILL_ACTIVE = 259


def pid_alive(pid):
    """独立回读：OpenProcess+GetExitCodeProcess，不依赖协调者自述。"""
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = wt.DWORD()
        if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(handle)


class RecordingSession:
    """假 WLAN 会话；过滤装/撤都带时间戳记入 events。"""

    def __init__(self, state, events):
        self.state = state
        self.events = events

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def associations(self):
        return self.state["assoc"]

    def get_filter_list(self, list_type):
        if list_type == wlan_gate.USER_DENY:
            return list(self.state["user_deny"])
        return []

    def set_filter_list(self, list_type, entries):
        assert list_type == wlan_gate.USER_DENY
        old = {s for s, b in self.state["user_deny"]}
        new = {s for s, b in entries}
        now = time.monotonic()
        if new - old:
            self.events.append(("filter_install", now))
        if old - new:
            self.events.append(("filter_remove", now))
        self.state["user_deny"] = list(entries)


class CollisionBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        self.events = []
        self.spawned = []
        self.slow_spawn = 0.0
        deny = self.tmp / "net-deny.txt"
        allow = self.tmp / "allowed-networks.txt"
        deny.write_text("CampusWiFi\n", encoding="utf-8")
        allow.write_text("热点\n", encoding="utf-8")
        self.state = {"assoc": [{"guid": "1", "desc": "WLAN", "state": 1, "ssid": "热点"}],
                      "user_deny": []}
        self.coord = tunnel_admission.AdmissionCoordinator()
        for target, value in (
            ("DENY_FILE", str(deny)), ("ALLOW_FILE", str(allow)),
            ("OWN_FILE", str(self.tmp / "own.json")),
            ("PAUSE", str(self.tmp / "tunnel.pause")),
            ("VERIFY_SECONDS", 5),
        ):
            self.enterContext(patch.object(tunnel_admission, target, value))
        self.enterContext(patch.object(tunnel_admission.wlan_gate, "WlanSession",
                                       lambda: RecordingSession(self.state, self.events)))
        self.enterContext(patch.object(tunnel_admission, "current_networks", lambda: ["热点"]))
        self.enterContext(patch.object(tunnel_admission, "log", lambda msg: None))
        # 进程表＝协调者登记过的替身中仍存活者（真实 OpenProcess 回读）。
        self.enterContext(patch.object(
            tunnel_admission, "project_procs",
            lambda strict=False: [{"ProcessId": pid} for pid in list(self.coord.started)
                                  if pid_alive(pid)]))
        self.enterContext(patch.object(tunnel_admission, "listen_pids", lambda port: []))

        def real_kill(pids):
            self.events.append(("kill", tuple(pids), time.monotonic()))
            for pid in pids:
                subprocess.run(["taskkill.exe", "/F", "/PID", str(pid)],
                               capture_output=True, creationflags=0x08000000, timeout=10)
        self.enterContext(patch.object(tunnel_admission, "kill_pids", real_kill))

        def spawn():
            self.events.append(("spawn_begin", time.monotonic()))
            if self.slow_spawn:
                time.sleep(self.slow_spawn)
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                    creationflags=0x08000000)
            self.spawned.append(proc)
            self.events.append(("spawn_done", proc.pid, time.monotonic()))
            return proc
        self.enterContext(patch.object(self.coord, "_spawn_xray", spawn))
        self.addCleanup(self._kill_leftovers)

    def _kill_leftovers(self):
        for pid in list(self.coord.started):
            if pid_alive(pid):
                subprocess.run(["taskkill.exe", "/F", "/PID", str(pid)],
                               capture_output=True, creationflags=0x08000000, timeout=10)
        for proc in self.spawned:
            try:
                proc.wait(timeout=5)  # 回收句柄，避免 ResourceWarning
            except Exception:
                pass

    def preinstall_filter(self):
        """预装过滤＋归属记录，让 release 走完整路径（否则快速路径直接返回）。"""
        self.state["user_deny"] = [("CampusWiFi", wlan_gate.DOT11_BSS_INFRASTRUCTURE)]
        (self.tmp / "own.json").write_text(json.dumps({"ssids": ["CampusWiFi"]}), encoding="utf-8")

    def wait_event(self, name, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(e[0] == name for e in self.events):
                return
            time.sleep(0.01)
        self.fail("等待事件 %s 超时" % name)

    def ts(self, name):
        return [e[-1] for e in self.events if e[0] == name]

    def idx(self, name):
        """事件在列表中的序号。所有事件都在协调者锁内追加，序号即真实先后；
        单调时钟可能同刻度并列，不能用时间戳做严格先后断言。"""
        return [i for i, e in enumerate(self.events) if e[0] == name]


class StartFirstCollision(CollisionBase):
    def test_release_waits_for_spawn_and_removes_filter_after_exit(self):
        self.slow_spawn = 0.6
        results = {}
        t1 = threading.Thread(target=lambda: results.update(start=self.coord.start("A")))
        t1.start()
        self.wait_event("spawn_begin")
        # 此刻 start 持锁且尚未创建进程；release 必须排队而不是插队撤过滤。
        t2 = threading.Thread(target=lambda: results.update(release=self.coord.release("撞车")))
        t2.start()
        t1.join(20)
        t2.join(20)
        self.assertFalse(t1.is_alive() or t2.is_alive())
        self.assertTrue(results["start"]["ok"], results)
        self.assertTrue(results["release"]["ok"], results)
        pid = results["start"]["pid"]
        self.assertFalse(pid_alive(pid), "撞车后替身进程必须已退出")
        install, create, remove = self.idx("filter_install")[0], self.idx("spawn_done")[0], self.idx("filter_remove")[-1]
        self.assertLess(install, create, "必须先装过滤再创建")
        self.assertLess(create, remove, "撤过滤必须晚于创建")
        kills = [i for i, e in enumerate(self.events) if e[0] == "kill" and pid in e[1]]
        self.assertTrue(kills and kills[0] < remove, "退出必须早于撤过滤")
        self.assertTrue(all(i < remove for i in self.idx("spawn_done")),
                        "撤过滤后不得有任何迟到创建")
        self.assertEqual(self.coord.started, {}, "双清零后登记应清空")


class ReleaseFirstCollision(CollisionBase):
    def test_queued_start_refuses_by_pause_after_release(self):
        self.preinstall_filter()
        (self.tmp / "tunnel.pause").write_text("手动暂停", encoding="utf-8")
        original_remove = self.coord._remove_filter

        def slow_remove(session):
            self.events.append(("remove_begin", time.monotonic()))
            time.sleep(0.5)
            return original_remove(session)

        results = {}
        with patch.object(self.coord, "_remove_filter", slow_remove):
            t2 = threading.Thread(target=lambda: results.update(release=self.coord.release("先关")))
            t2.start()
            self.wait_event("remove_begin")
            t1 = threading.Thread(target=lambda: results.update(start=self.coord.start("排队")))
            t1.start()
            t1.join(20)
            t2.join(20)
        self.assertFalse(t1.is_alive() or t2.is_alive())
        self.assertTrue(results["release"]["ok"], results)
        self.assertFalse(results["start"]["ok"], "pause 在时必须拒绝排队启动")
        self.assertIn("pause", results["start"]["reason"])
        self.assertEqual(self.ts("spawn_done"), [], "拒绝后零创建")
        self.assertEqual(self.state["user_deny"], [], "过滤应已撤")

    def test_queued_start_rejudges_and_reinstalls_filter_before_spawn(self):
        self.preinstall_filter()  # 无 pause，网络仍获准 → 排队启动应重新判定后重建
        original_remove = self.coord._remove_filter

        def slow_remove(session):
            self.events.append(("remove_begin", time.monotonic()))
            time.sleep(0.5)
            return original_remove(session)

        results = {}
        with patch.object(self.coord, "_remove_filter", slow_remove):
            t2 = threading.Thread(target=lambda: results.update(release=self.coord.release("先关")))
            t2.start()
            self.wait_event("remove_begin")
            t1 = threading.Thread(target=lambda: results.update(start=self.coord.start("排队")))
            t1.start()
            t1.join(20)
            t2.join(20)
        self.assertTrue(results["release"]["ok"], results)
        self.assertTrue(results["start"]["ok"], results)
        remove = self.idx("filter_remove")[-1]
        installs_after = [i for i in self.idx("filter_install") if i > remove]
        create = self.idx("spawn_done")[0]
        self.assertTrue(installs_after, "重建前必须重新装过滤")
        self.assertLess(installs_after[0], create,
                        "新过滤生效后才许创建（不是旧许可补启动）")
        self.assertTrue(pid_alive(results["start"]["pid"]))


class StartGateTests(CollisionBase):
    def test_refuses_when_campus_associated(self):
        self.state["assoc"][0]["ssid"] = "CampusWiFi"
        result = self.coord.start("test")
        self.assertFalse(result["ok"])
        self.assertEqual(self.ts("spawn_done"), [])
        self.assertEqual(self.state["user_deny"], [], "拒绝时不得加过滤")

    def test_refuses_when_pause_exists(self):
        (self.tmp / "tunnel.pause").write_text("暂停", encoding="utf-8")
        result = self.coord.start("test")
        self.assertFalse(result["ok"])
        self.assertIn("pause", result["reason"])

    def test_already_running_returns_without_second_spawn(self):
        first = self.coord.start("test")
        self.assertTrue(first["ok"], first)
        with patch.object(tunnel_admission, "listen_pids", lambda port: [first["pid"]]):
            second = self.coord.start("test2")
        self.assertTrue(second["ok"] and second.get("already"))
        self.assertEqual(len(self.ts("spawn_done")), 1, "不得重复创建")

    def test_spawn_failure_is_fail_closed(self):
        def boom():
            raise OSError("创建失败")
        with patch.object(self.coord, "_spawn_xray", boom):
            result = self.coord.start("test")
        self.assertFalse(result["ok"])
        self.assertIn("CampusWiFi", {s for s, b in self.state["user_deny"]},
                        "创建失败时过滤保留（安全方向）")


if __name__ == "__main__":
    unittest.main()