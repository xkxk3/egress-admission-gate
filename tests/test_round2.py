# -*- coding: utf-8 -*-
"""第二轮审计（gpt-6.1-sol, 2026-12-03 22:2x）发现的离线回归。

2026-12-04 减法（白板第 11 条）：防火墙 reconcile 与 egress CLI 用例随
egress_gate 退役删除；「判不清一律不得放行隧道」由 test_admission 的
start 拒绝用例覆盖。这里保留名单判定与客户端身份判定。全部 mock。
"""
import importlib.util
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import network_policy


ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    loader = SourceFileLoader(name, str(ROOT / filename))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    with patch("os.makedirs"):
        loader.exec_module(module)
    return module


route_service = load("r2_route_service", "route_service.pyw")


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(TemporaryDirectory()))

    def write(self, text, name="deny.txt"):
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return path


class EmptyDenyListTests(TempDirCase):
    """审计第 2 条：黑名单被截断成空/只剩注释时，不能得出「不在黑名单」。"""

    def test_empty_file_is_unknown(self):
        self.assertIsNone(network_policy.is_blacklisted(["hotspot"], self.write("")))

    def test_comment_only_is_unknown(self):
        self.assertIsNone(network_policy.is_blacklisted(
            ["hotspot"], self.write("# 校园网\n# CampusWiFi\n")))

    def test_whitespace_only_is_unknown(self):
        self.assertIsNone(network_policy.is_blacklisted(["hotspot"], self.write("\n\n  \n")))

    def test_non_empty_list_still_discriminates(self):
        deny = self.write("CampusWiFi\n")
        self.assertIs(True, network_policy.is_blacklisted(["campuswifi"], deny))
        self.assertIs(False, network_policy.is_blacklisted(["hotspot"], deny))


class MixedPlaceholderTests(unittest.TestCase):
    """审计第 1 条：有接口还在识别时，不能拿另一条清晰的名字去顶替。"""

    def test_one_unknown_interface_poisons_the_answer(self):
        self.assertEqual(
            network_policy._drop_placeholders(["MyHotspot", "网络 正在识别..."]),
            [])

    def test_single_real_name_unchanged(self):
        self.assertEqual(
            network_policy._drop_placeholders(["MyHotspot"]), ["MyHotspot"])

    def test_mixed_then_decide_is_unknown(self):
        names = network_policy._drop_placeholders(["CampusWiFi", "网络 正在识别..."])
        state, reason = network_policy.decide_networks(
            names, network_policy.ALLOW_FILE, network_policy.DENY_FILE, lambda _m: None)
        self.assertIsNone(state)
        self.assertIn("取不到", reason)

    def test_mixed_is_not_reported_as_not_blacklisted(self):
        names = network_policy._drop_placeholders(["MyHotspot", "Network 3"])
        self.assertIsNone(network_policy.is_blacklisted(names, network_policy.DENY_FILE))


class ClientIdentityTests(unittest.TestCase):
    """审计第 5 条：进程身份判不清时终止请求，不退回直连。"""

    def test_missing_peer_port_raises(self):
        for value in (None, 0):
            with self.subTest(value=value):
                with self.assertRaises(PermissionError):
                    route_service.client_allowed(value)

    def test_missing_pid_raises(self):
        with patch.object(route_service, "_client_pid", return_value=None):
            with self.assertRaises(PermissionError):
                route_service.client_allowed(54321)

    def test_known_path_still_allowed(self):
        path = r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1.0_x64__2p2nqsd0c76g0\app\Codex.exe"
        with patch.object(route_service, "_client_pid", return_value=4321), \
                patch.object(route_service, "_exe_path", return_value=path), \
                patch.object(route_service, "_path_allowed", return_value=True):
            allowed, name = route_service.client_allowed(54321)
        self.assertTrue(allowed)
        self.assertEqual(name, "Codex.exe")

    def test_unknown_path_terminates_instead_of_filename_fallback(self):
        with patch.object(route_service, "_client_pid", return_value=4321), \
                patch.object(route_service, "_exe_path", return_value=None), \
                patch.object(route_service, "_snapshot_name", return_value="Codex.exe") as snapshot:
            with self.assertRaisesRegex(PermissionError, "client-path-unknown"):
                route_service.client_allowed(54321)
        snapshot.assert_not_called()


if __name__ == "__main__":
    unittest.main()