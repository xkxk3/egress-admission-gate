# -*- coding: utf-8 -*-
"""统一准入闸门（白板 2026-12-04 第 5 条）的离线单测。

全部用假 WLAN 会话/假进程表，不碰真实过滤、不杀真实进程。
"""
import importlib.util
import json
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import tunnel_admission
import wlan_gate

ROOT = Path(__file__).resolve().parents[1]


def load_source(name, path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


with patch("os.makedirs"):
    route_service = load_source("route_service_admission_test", ROOT / "route_service.pyw")
    tunnel_switch = load_source("tunnel_switch_admission_test", ROOT / "tunnel_switch.py")


class FakeSession:
    """共享 state 字典的假 WLAN 会话。"""

    def __init__(self, state):
        self.state = state

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def associations(self):
        return self.state["assoc"]

    def get_filter_list(self, list_type):
        if list_type == wlan_gate.USER_DENY:
            return list(self.state["user_deny"])
        if list_type == wlan_gate.GP_PERMIT:
            return list(self.state.get("gp_permit", []))
        if list_type == wlan_gate.GP_DENY:
            return list(self.state.get("gp_deny", []))
        return []

    def set_filter_list(self, list_type, entries):
        assert list_type == wlan_gate.USER_DENY
        self.state["user_deny"] = list(entries)


def hotspot_state():
    return {"assoc": [{"guid": "1", "desc": "WLAN", "state": 1, "ssid": "热点"}],
            "user_deny": [], "gp_permit": [], "gp_deny": []}


class CoordinatorTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        self.deny = self.tmp / "net-deny.txt"
        self.allow = self.tmp / "allowed-networks.txt"
        self.deny.write_text("CampusWiFi\n", encoding="utf-8")
        self.allow.write_text("热点\n", encoding="utf-8")
        self.state = hotspot_state()
        self.killed = []
        self.coord = tunnel_admission.AdmissionCoordinator()
        for target, value in (
            ("DENY_FILE", str(self.deny)), ("ALLOW_FILE", str(self.allow)),
            ("OWN_FILE", str(self.tmp / "own.json")),
            ("PAUSE", str(self.tmp / "tunnel.pause")),
            ("VERIFY_SECONDS", 2),
        ):
            self.enterContext(patch.object(tunnel_admission, target, value))
        # start 锁内创建用替身句柄：不碰真 xray，pid 登记/清理走真实代码路径。
        self.enterContext(patch.object(
            tunnel_admission.AdmissionCoordinator, "_spawn_xray",
            lambda self: SimpleNamespace(pid=4242, poll=lambda: None)))
        self.enterContext(patch.object(tunnel_admission.wlan_gate, "WlanSession",
                                       lambda: FakeSession(self.state)))
        self.enterContext(patch.object(tunnel_admission, "current_networks",
                                       lambda: ["热点"]))
        self.enterContext(patch.object(tunnel_admission, "project_procs", lambda strict=False: []))
        self.enterContext(patch.object(tunnel_admission, "listen_pids", lambda port: []))
        self.enterContext(patch.object(tunnel_admission, "kill_pids",
                                       lambda pids: self.killed.extend(pids)))
        self.enterContext(patch.object(tunnel_admission, "log", lambda msg: None))

    def installed(self):
        return {s for s, b in self.state["user_deny"] if b == wlan_gate.DOT11_BSS_INFRASTRUCTURE}


class StartTests(CoordinatorTestBase):
    """生产入口 start：准入判定＋锁内创建。旧 acquire/confirm 已按白板第 11 条删除。"""

    def test_starts_and_installs_filter(self):
        result = self.coord.start("test")
        self.assertTrue(result["ok"], result)
        self.assertIn("CampusWiFi", self.installed())
        self.assertIn(result["pid"], self.coord.started)

    def test_refuses_when_campus_associated(self):
        self.state["assoc"][0]["ssid"] = "CampusWiFi"
        result = self.coord.start("test")
        self.assertFalse(result["ok"])
        self.assertEqual(self.installed(), set())  # 拒绝时不得加过滤踢校园网

    def test_refuses_when_association_unclear(self):
        self.state["assoc"][0]["error"] = "query failed"
        self.assertFalse(self.coord.start("test")["ok"])

    def test_refuses_when_network_names_unknown(self):
        with patch.object(tunnel_admission, "current_networks", lambda: []):
            self.assertFalse(self.coord.start("test")["ok"])

    def test_refuses_when_group_policy_permit_overrides(self):
        self.state["gp_permit"] = [("CampusWiFi", 1)]
        self.assertFalse(self.coord.start("test")["ok"])

    def test_preserves_existing_foreign_entries(self):
        self.state["user_deny"] = [("别人的网络", 1)]
        self.assertTrue(self.coord.start("test")["ok"])
        self.assertIn("别人的网络", self.installed())
        self.assertIn("CampusWiFi", self.installed())

    def test_refuses_while_forbidden(self):
        self.coord.forbid = True
        self.assertFalse(self.coord.start("test")["ok"])


class ReleaseTests(CoordinatorTestBase):
    def test_release_removes_only_own_entries(self):
        self.state["user_deny"] = [("别人的网络", 1)]
        self.coord.start("test")
        result = self.coord.release("测试关闭")
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.installed(), {"别人的网络"})

    def test_release_kills_process_found_on_readback(self):
        self.coord.start("test")
        calls = {"n": 0}

        def procs(strict=False):
            calls["n"] += 1
            # 第一轮杀完后回读又见进程（如残留子进程）；第二轮必须再杀并清零。
            return [{"ProcessId": 777}] if calls["n"] == 2 else []

        with patch.object(tunnel_admission, "project_procs", procs):
            result = self.coord.release("测试关闭")
        self.assertTrue(result["ok"], result)
        self.assertIn(777, self.killed)
        self.assertEqual(self.installed(), set())

    def test_release_keeps_filter_when_not_zero(self):
        self.coord.start("test")
        with patch.object(tunnel_admission, "project_procs",
                          lambda strict=False: [{"ProcessId": 999}]), \
             patch.object(tunnel_admission, "VERIFY_SECONDS", 0.3):
            result = self.coord.release("测试关闭")
        self.assertFalse(result["ok"])
        self.assertIn("CampusWiFi", self.installed())  # 失败守住过滤＝校园网连不上，安全方向
        self.assertFalse(self.coord.forbid)          # 但禁止标记必须复位，不能锁死

    def test_release_quick_path_when_already_off(self):
        result = self.coord.release("重复关闭")
        self.assertTrue(result["ok"])


class ReconcileTests(CoordinatorTestBase):
    def test_removes_orphan_filter_when_zero(self):
        self.coord.start("test")
        self.coord.reconcile(force=True)
        self.assertEqual(self.installed(), set())

    def test_reinstalls_filter_when_tunnel_up_without_filter(self):
        with patch.object(tunnel_admission, "project_procs",
                          lambda strict=False: [{"ProcessId": 555}]):
            self.coord.reconcile(force=True)
        self.assertIn("CampusWiFi", self.installed())

    def test_kills_tunnel_when_campus_associated(self):
        self.state["assoc"][0]["ssid"] = "CampusWiFi"
        with patch.object(tunnel_admission, "project_procs",
                          lambda strict=False: [{"ProcessId": 555}]):
            self.coord.reconcile(force=True)
        self.assertIn(555, self.killed)

    def test_skips_when_association_unclear(self):
        self.coord.start("test")
        self.state["assoc"][0]["error"] = "query failed"
        self.coord.reconcile(force=True)
        self.assertIn("CampusWiFi", self.installed())  # 查不清不动


class MergeTests(unittest.TestCase):
    def test_merge_adds_only_missing_infrastructure(self):
        existing = [("A", 1), ("B", 2)]
        merged = wlan_gate.merge_entries(existing, {"A", "C"})
        self.assertEqual(merged, [("A", 1), ("B", 2), ("C", 1)])

    def test_remove_keeps_other_bss_and_foreign(self):
        existing = [("A", 1), ("A", 2), ("B", 1)]
        self.assertEqual(wlan_gate.remove_entries(existing, {"A"}), [("A", 2), ("B", 1)])

    def test_ssid_roundtrip_bytes(self):
        raw = wlan_gate._ssid_bytes("校园网")
        self.assertEqual(raw, "校园网".encode("utf-8"))
        ssid = wlan_gate.DOT11_SSID()
        ssid.uSSIDLength = len(raw)
        for i, b in enumerate(raw):
            ssid.ucSSID[i] = b
        self.assertEqual(wlan_gate._ssid_text(ssid), "校园网")


class StartXrayGateTests(unittest.TestCase):
    """评审修复后：route_service.start_xray 走 client_start（协调者锁内准入＋创建），
    本进程不再 Popen；旧 acquire/confirm 协议已删除。"""

    def setUp(self):
        self.enterContext(patch.object(route_service, "log"))
        self.enterContext(patch.object(route_service, "log_throttled"))
        self.enterContext(patch.object(route_service, "port_open", lambda *a, **k: False))
        self.enterContext(patch.object(route_service.os.path, "exists", lambda p: True))
        self.popen = self.enterContext(patch.object(route_service.subprocess, "Popen"))

    def test_refused_start_never_spawns(self):
        with patch.object(route_service.tunnel_admission, "client_start",
                          return_value={"ok": False, "reason": "已关联校园网"}):
            self.assertFalse(route_service.start_xray())
        self.popen.assert_not_called()

    def test_unreachable_coordinator_never_spawns(self):
        with patch.object(route_service.tunnel_admission, "client_start",
                          return_value={"ok": False, "reason": "协调者不可达"}):
            self.assertFalse(route_service.start_xray())
        self.popen.assert_not_called()

    def test_ok_start_waits_readiness_without_local_popen(self):
        # 入口探测 False（隧道不在），就绪循环探测 True（隧道已起）。
        with patch.object(route_service.tunnel_admission, "client_start",
                          return_value={"ok": True, "pid": 4242}) as st, \
             patch.object(route_service, "port_open", side_effect=[False, True]):
            self.assertTrue(route_service.start_xray())
        st.assert_called_once_with("route_service")
        self.popen.assert_not_called()

    def test_already_running_waits_readiness(self):
        with patch.object(route_service.tunnel_admission, "client_start",
                          return_value={"ok": True, "already": True}), \
             patch.object(route_service, "port_open", side_effect=[False, True]):
            self.assertTrue(route_service.start_xray())
        self.popen.assert_not_called()


class DoOffGateTests(unittest.TestCase):
    def test_do_off_calls_release_before_local_kill(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        order = []
        with patch.object(tunnel_switch, "PAUSE", str(tmp / "tunnel.pause")), \
             patch.object(tunnel_switch.tunnel_admission, "client_release",
                          side_effect=lambda reason, **k: order.append("release") or {"ok": True}), \
             patch.object(tunnel_switch, "tunnel_procs",
                          side_effect=lambda *a, **k: order.append("procs") or []), \
             patch.object(tunnel_switch, "port_open", lambda *a, **k: False), \
             patch.object(tunnel_switch, "set_proxy", lambda on: order.append("proxy")), \
             patch.object(tunnel_switch, "proxy_enabled", lambda: False), \
             patch.object(tunnel_switch, "log", lambda msg: None), \
             patch.object(tunnel_switch.time, "sleep", lambda s: None):
            ok, msg = tunnel_switch.do_off(write_pause=True)
        self.assertTrue(ok, msg)
        self.assertEqual(order[0], "release")
        self.assertIn("proxy", order)


class ListenerKillTests(CoordinatorTestBase):
    """命令行匹配漏掉 xray 时，按 1080 监听归属兜底杀（端口本项目专用）。"""

    def test_release_kills_listener_owner_when_matcher_misses(self):
        with patch.object(tunnel_admission, "listen_pids",
                          side_effect=[[4321], [4321], []]):
            result = self.coord.release("matcher-miss")
        self.assertTrue(result["ok"], result)
        self.assertIn(4321, self.killed)

    def test_reconcile_emergency_kills_listener_owner(self):
        self.state["assoc"] = [{"guid": "1", "desc": "WLAN", "state": 1, "ssid": "CampusWiFi"}]
        with patch.object(tunnel_admission, "listen_pids", return_value=[4321]), \
                patch.object(tunnel_admission, "current_networks", lambda: ["CampusWiFi"]):
            self.coord.reconcile(force=True)
        self.assertEqual(self.killed, [4321])


class NullPointerTests(unittest.TestCase):
    """2026-12-04 实机缺陷：空过滤列表/无连接时 API 返回成功+NULL 指针，
    直接解引用抛 ValueError('NULL pointer access')，reconcile 每轮失败、
    过滤永远装不上。这里锁住 NULL＝空/未连接，而不是异常。"""

    def session(self):
        s = wlan_gate.WlanSession.__new__(wlan_gate.WlanSession)
        s.handle = 1
        return s

    def test_empty_filter_list_null_pointer_reads_as_empty(self):
        with patch.object(wlan_gate.wlanapi, "WlanGetFilterList", return_value=0), \
                patch.object(wlan_gate.wlanapi, "WlanFreeMemory"):
            self.assertEqual(self.session().get_filter_list(wlan_gate.USER_DENY), [])

    def test_no_interfaces_null_pointer_reads_as_empty(self):
        with patch.object(wlan_gate.wlanapi, "WlanEnumInterfaces", return_value=0), \
                patch.object(wlan_gate.wlanapi, "WlanFreeMemory"):
            self.assertEqual(self.session().interfaces(), [])

    def test_disconnected_null_query_data_reads_as_not_connected(self):
        with patch.object(wlan_gate.wlanapi, "WlanQueryInterface", return_value=0), \
                patch.object(wlan_gate.wlanapi, "WlanFreeMemory"):
            guid = wlan_gate.GUID()
            self.assertEqual(self.session().current_connection(guid), (0, None))


if __name__ == "__main__":
    unittest.main()