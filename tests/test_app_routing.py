# -*- coding: utf-8 -*-
"""2026-12-04 应用分流策略的离线回归。

用户定：Chrome 所有网站全走隧道；Edge 全部直连；
其它应用 AI/Google 域名走隧道，普通域名直连优先、失败回落隧道。
"""
import importlib.util
import time
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    loader = SourceFileLoader(name, str(ROOT / filename))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    with patch("os.makedirs"):
        loader.exec_module(module)
    return module


route_service = load("route_service_app_routing", "route_service.pyw")


class AppRoutingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pause = Path(self.tmp.name) / "tunnel.pause"
        self.patches = [
            patch.object(route_service, "PAUSE_FILE", self.pause),
            patch.object(route_service, "_net_state", True),
            patch.object(route_service, "_fail_until", {}),
            patch.object(route_service, "_direct_fail_until", {}),
            patch.object(route_service, "_policy_seen", None),
            # 离线用例不往真实 route.log 写分流/失败记录。
            patch.object(route_service, "log"),
            patch.object(route_service, "log_throttled"),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    # ---- PAC ----
    def test_pac_sends_all_external_hosts_to_local_proxy(self):
        text = route_service._ai_pac_text()
        self.assertIn('return "PROXY 127.0.0.1:%d; DIRECT";' % route_service.HTTP_PORT, text)
        self.assertIn("localhost", text)

    # ---- Chrome ----
    def test_chrome_goes_through_tunnel_for_any_host(self):
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          return_value=(True, "chrome.exe", "chrome")), \
                patch.object(route_service, "socks_connect", return_value=expect) as tunnel, \
                patch.object(route_service.socket, "create_connection") as direct:
            got = route_service.open_upstream("example.cn", 443, peer_port=1001)
        self.assertIs(got, expect)
        tunnel.assert_called_once_with("example.cn", 443, 15)
        direct.assert_not_called()

    def test_chrome_uses_direct_when_gate_closed(self):
        self.pause.write_text("user pause", encoding="utf-8")
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          return_value=(True, "chrome.exe", "chrome")), \
                patch.object(route_service, "socks_connect") as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             return_value=expect) as direct:
            got = route_service.open_upstream("example.cn", 443, peer_port=1001)
        self.assertIs(got, expect)
        tunnel.assert_not_called()
        direct.assert_called_once()

    def test_chrome_falls_back_to_direct_when_tunnel_fails(self):
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          return_value=(True, "chrome.exe", "chrome")), \
                patch.object(route_service, "socks_connect",
                             side_effect=OSError("tunnel down")) as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             return_value=expect) as direct:
            got = route_service.open_upstream("example.cn", 443, peer_port=1001)
        self.assertIs(got, expect)
        tunnel.assert_called_once()
        direct.assert_called_once()

    # ---- Edge ----
    def test_edge_stays_direct_even_for_ai_hosts(self):
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          return_value=(True, "msedge.exe", "edge")), \
                patch.object(route_service, "socks_connect") as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             return_value=expect) as direct:
            got = route_service.open_upstream("api.openai.com", 443, peer_port=1002)
        self.assertIs(got, expect)
        tunnel.assert_not_called()
        direct.assert_called_once()

    # ---- 其它应用 ----
    def test_other_whitelisted_app_direct_first_then_tunnel_on_failure(self):
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          return_value=(True, "Codex.exe", "other")), \
                patch.object(route_service, "socks_connect", return_value=expect) as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             side_effect=OSError("timeout")) as direct:
            got = route_service.open_upstream("example.com", 443, peer_port=1003)
        self.assertIs(got, expect)
        direct.assert_called_once_with(
            ("example.com", 443), timeout=route_service.DIRECT_PROBE_TIMEOUT)
        tunnel.assert_called_once_with("example.com", 443, 15)

    def test_other_app_direct_failure_without_permission_does_not_tunnel(self):
        with patch.object(route_service, "client_class",
                          return_value=(False, "unknown.exe", "other")), \
                patch.object(route_service, "socks_connect") as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             side_effect=OSError("timeout")) as direct:
            with self.assertRaises(OSError):
                route_service.open_upstream("example.com", 443, peer_port=1004)
        direct.assert_called_once()
        tunnel.assert_not_called()

    def test_ai_host_for_other_app_respects_pause(self):
        self.pause.write_text("user pause", encoding="utf-8")
        with patch.object(route_service, "client_class",
                          return_value=(True, "Codex.exe", "other")), \
                patch.object(route_service, "socks_connect") as tunnel, \
                patch.object(route_service.socket, "create_connection") as direct:
            with self.assertRaisesRegex(PermissionError, "paused"):
                route_service.open_upstream("api.openai.com", 443, peer_port=1005)
        tunnel.assert_not_called()
        direct.assert_not_called()

    def test_unknown_identity_generic_host_is_direct_only(self):
        expect = MagicMock()
        with patch.object(route_service, "client_class",
                          side_effect=PermissionError("client-pid-unknown")), \
                patch.object(route_service, "socks_connect") as tunnel, \
                patch.object(route_service.socket, "create_connection",
                             return_value=expect):
            got = route_service.open_upstream("example.com", 443, peer_port=1006)
        self.assertIs(got, expect)
        tunnel.assert_not_called()

    def test_direct_failure_memo_makes_next_request_tunnel_first(self):
        with patch.object(route_service, "_policy_seen", (False, True)), \
                patch.object(route_service, "client_class",
                             return_value=(True, "Codex.exe", "other")), \
                patch.object(route_service, "socks_connect",
                             return_value=MagicMock()) as tunnel, \
                patch.object(route_service.socket, "create_connection") as direct:
            route_service._direct_fail_until[("example.com", 443)] = time.time() + 60
            route_service.open_upstream("example.com", 443, peer_port=1007)
        tunnel.assert_called_once()
        direct.assert_not_called()

    # ---- 本机/内网 ----
    def test_local_targets_are_always_direct(self):
        for host in ("127.0.0.1", "192.168.1.1", "localhost", "router"):
            with self.subTest(host=host):
                expect = MagicMock()
                with patch.object(route_service, "client_class") as ident, \
                        patch.object(route_service, "socks_connect") as tunnel, \
                        patch.object(route_service.socket, "create_connection",
                                     return_value=expect):
                    got = route_service.open_upstream(host, 80, peer_port=1008)
                self.assertIs(got, expect)
                ident.assert_not_called()
                tunnel.assert_not_called()

    def test_is_direct_only_classification(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.31.1", "fe80::1", "nas", "localhost", "x.local"):
            with self.subTest(host=host):
                self.assertTrue(route_service._is_direct_only(host))
        for host in ("github.com", "api.openai.com", "1.1.1.1"):
            with self.subTest(host=host):
                self.assertFalse(route_service._is_direct_only(host))


if __name__ == "__main__":
    unittest.main()
