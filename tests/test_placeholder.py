# -*- coding: utf-8 -*-
"""占位网络名回归：Windows 识别期间给的不是真实 SSID，不能当成"陌生网络"。

2026-12-03 21:29 实测：连上校园网时先读到「网络 正在识别...」，判成不在黑名单，
防火墙从 Block 恢复成 Allow 约 1.45 秒，直到 21:30:00 才认出 CampusWiFi。
"""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import network_policy


PLACEHOLDERS = (
    "网络",
    "网络 2",
    "网络 正在识别...",
    "网络正在识别",
    "Network",
    "Network 3",
    "未识别的网络",
    "未识别网络",
    # 2026-12-03 22:37 实测暴露：占位名本身不带「网络」前缀。
    # 日志写的是 "网络 '正在识别...' 不在白名单内"——那个「网络」是
    # decide_networks 的日志模板加的，不是名字的一部分。原正则要求以
    # 「网络/Network」开头，于是整条漏过去，在校园网里解封了 3.49 秒。
    "正在识别...",
    "正在识别",
    "识别中...",
    "识别中",
    "正在识别网络...",
    "Identifying...",
    "identifying",
)

REAL_NAMES = (
    "CampusWiFi",
    "MyHotspot",
    "Redmi Note 11 5G",
    "荣耀400",
    "Starbucks WiFi",
    "CMCC-EDU",
    # 本机实际存在的几个，防止正则放宽后误伤
    "宇宙连接器(★StatTrak™)",
    "107108_5G",
    "CMCC-GGCC-5G",
    "11111111",
)


class PlaceholderTests(unittest.TestCase):
    def test_placeholders_are_dropped(self):
        for name in PLACEHOLDERS:
            with self.subTest(name=name):
                self.assertEqual(network_policy._drop_placeholders([name]), [])

    def test_real_names_survive(self):
        for name in REAL_NAMES:
            with self.subTest(name=name):
                self.assertEqual(network_policy._drop_placeholders([name]), [name])

    def test_mixed_returns_unknown(self):
        """混合结果不能当完整证据：有一条是占位名，整轮就判不清。

        2026-12-03 第二轮审计改：原来期望保留 ["CampusWiFi"]。但那样等于拿已经
        看清的那条去覆盖还没看清的接口，被判成"确认不在黑名单"后直接解封。
        """
        self.assertEqual(
            network_policy._drop_placeholders(["网络 正在识别...", "CampusWiFi"]),
            [])

    def test_placeholder_only_equals_unknown(self):
        """全是占位名时必须等价于「名字取不到」：既不算黑名单，也不算陌生网络。"""
        self.assertIsNone(network_policy.is_blacklisted([], network_policy.DENY_FILE))

    def test_blacklist_still_hits_real_ssid(self):
        # 用临时夹具名单，不读本机私有 net-deny.txt（该文件不入仓库）。
        with TemporaryDirectory() as directory:
            deny = Path(directory) / "net-deny.txt"
            deny.write_text("CampusWiFi\n", encoding="utf-8")
            self.assertIs(True, network_policy.is_blacklisted(["CampusWiFi"], str(deny)))

    def test_placeholder_is_not_a_stranger(self):
        """关键回归：占位名不得让 decide_networks 落到「不在白名单」分支去解封。"""
        names = network_policy._drop_placeholders(["网络 正在识别..."])
        state, reason = network_policy.decide_networks(
            names, network_policy.ALLOW_FILE, network_policy.DENY_FILE, lambda _m: None)
        self.assertIsNone(state)
        self.assertIn("取不到", reason)


if __name__ == "__main__":
    unittest.main()