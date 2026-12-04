"""第三轮修复的行为测试：执行状态转移，不断言源码字符串。

2026-12-04 减法（白板第 11 条）：FirewallRepairTests 与 RestoreScriptTests
随防火墙层退役删除；保留客户端路径、自动关停与恢复策略的行为测试。
"""
import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, filename):
    loader = SourceFileLoader(name, str(ROOT / filename))
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(name, loader))
    with patch("os.makedirs"):
        loader.exec_module(module)
    return module


route_service = load_module("route_service_round3", "route_service.pyw")
net_guard = load_module("net_guard_round3", "net-guard.pyw")
tunnel_switch = load_module("tunnel_switch_round3", "tunnel_switch.py")


class ImmediateThread:
    def __init__(self, target, kwargs=None, daemon=None):
        self.target = target
        self.kwargs = kwargs or {}

    def start(self):
        self.target(**self.kwargs)


class ClientPathTests(unittest.TestCase):
    def test_unknown_path_terminates_without_direct_or_tunnel(self):
        with tempfile.TemporaryDirectory() as directory:
            absent_pause = Path(directory) / "absent.pause"
            with patch.object(route_service, "PAUSE_FILE", absent_pause), \
                    patch.object(route_service, "_net_state", True), \
                    patch.object(route_service, "_client_pid", return_value=4321), \
                    patch.object(route_service, "_exe_path", return_value=None), \
                    patch.object(route_service, "socks_connect") as tunnel, \
                    patch.object(route_service.socket, "create_connection") as direct:
                with self.assertRaisesRegex(PermissionError, "client-path-unknown"):
                    route_service.open_upstream("api.openai.com", 443, peer_port=54321)
        tunnel.assert_not_called()
        direct.assert_not_called()


class AutomaticShutdownTests(unittest.TestCase):
    def test_unknown_shutdown_preserves_user_pause_semantics_and_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            pause = Path(directory) / "tunnel.pause"
            # 名单用临时夹具，不依赖本机私有配置（不入仓库）。
            allow = Path(directory) / "allowed-networks.txt"
            deny = Path(directory) / "net-deny.txt"
            allow.write_text("MyHotspot\n", encoding="utf-8")
            deny.write_text("CampusWiFi\n", encoding="utf-8")
            with patch.object(net_guard, "PAUSE", pause), \
                    patch.object(net_guard, "RECOVER", {"running": False, "next": 0.0}), \
                    patch.object(net_guard, "log"), \
                    patch.object(net_guard.COORD, "release", return_value={"ok": True}), \
                    patch.object(net_guard, "_switch_off") as switch_off, \
                    patch.object(net_guard, "start_tunnel_async") as recover, \
                    patch.object(net_guard.threading, "Thread", ImmediateThread), \
                    patch.object(net_guard, "port_open", return_value=True):
                _, restore = net_guard.check_once(None, False, names=[])
            self.assertTrue(restore)
            self.assertFalse(pause.exists())
            switch_off.assert_called_once_with(automatic=True)

            with patch.object(net_guard, "PAUSE", pause), \
                    patch.object(net_guard, "ALLOW_FILE", allow), \
                    patch.object(net_guard, "DENY_FILE", deny), \
                    patch.object(net_guard, "RECOVER", {"running": False, "next": 0.0}), \
                    patch.object(net_guard, "log"), \
                    patch.object(net_guard, "start_tunnel_async") as recover, \
                    patch.object(net_guard, "port_open", return_value=False):
                net_guard.check_once(None, restore, names=["MyHotspot"])
            recover.assert_called_once_with()
            self.assertFalse(pause.exists())

    def test_off_auto_preserves_existing_manual_pause(self):
        with tempfile.TemporaryDirectory() as directory:
            pause = Path(directory) / "tunnel.pause"
            pause.write_text("user pause", encoding="utf-8")
            with patch.object(tunnel_switch, "PAUSE", pause), \
                    patch.object(tunnel_switch.tunnel_admission, "client_release",
                                 return_value={"ok": True}), \
                    patch.object(tunnel_switch, "tunnel_procs", return_value=[]), \
                    patch.object(tunnel_switch, "port_open", return_value=False), \
                    patch.object(tunnel_switch, "set_proxy"), \
                    patch.object(tunnel_switch, "status", return_value={
                        "tunnel": False, "procs": [], "proxy": False}), \
                    patch.object(tunnel_switch.time, "sleep"):
                ok, _ = tunnel_switch.do_off(write_pause=False)
            self.assertTrue(ok)
            self.assertEqual(pause.read_text(encoding="utf-8"), "user pause")


class RecoveryPolicyTests(unittest.TestCase):
    def test_restore_true_still_yields_to_manual_pause(self):
        with tempfile.TemporaryDirectory() as directory:
            pause = Path(directory) / "tunnel.pause"
            pause.write_text("user pause", encoding="utf-8")
            allow = Path(directory) / "allowed-networks.txt"
            deny = Path(directory) / "net-deny.txt"
            allow.write_text("MyHotspot\n", encoding="utf-8")
            deny.write_text("CampusWiFi\n", encoding="utf-8")
            with patch.object(net_guard, "PAUSE", pause), \
                    patch.object(net_guard, "ALLOW_FILE", allow), \
                    patch.object(net_guard, "DENY_FILE", deny), \
                    patch.object(net_guard, "log"), \
                    patch.object(net_guard, "start_tunnel_async") as recover, \
                    patch.object(net_guard, "port_open") as port:
                net_guard.check_once(None, True, names=["MyHotspot"])
            recover.assert_not_called()
            port.assert_not_called()
            self.assertEqual(pause.read_text(encoding="utf-8"), "user pause")


if __name__ == "__main__":
    unittest.main()
