import importlib.util
import re
import shutil
import subprocess
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import stop_service


ROOT = Path(__file__).resolve().parents[1]
HOSTS = Path(r"C:\Windows\System32\drivers\etc\hosts")
DOMAINS = (
    "chatgpt.com", "chat.openai.com", "api.openai.com", "auth.openai.com",
    "ab.chatgpt.com", "codex-cloud-environments.chatgpt.com",
    "chatgpt.livekit.cloud", "chatgpt.site", "oaistatic.com",
    "oaiusercontent.com", "openai.com", "openai.org", "claude.ai",
    "api.anthropic.com", "anthropic.com", "gemini.google.com",
    "generativelanguage.googleapis.com",
)


def load_source(name, path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


# .pyw 导入时会创建日志目录，测试不需要这个目录。
with patch("os.makedirs"):
    route_service = load_source("route_service", ROOT / "route_service.pyw")


class CurrentNetworksTests(unittest.TestCase):
    def recognize(self, *responses):
        # 每个响应绑定对应命令，以免错误的调用顺序也通过。
        commands = []
        results = []
        for command, response in responses:
            commands.append(command)
            if isinstance(response, Exception):
                results.append(response)
            else:
                results.append(subprocess.CompletedProcess([command], 0, stdout=response))
        with patch.object(route_service.subprocess, "run", side_effect=results) as run:
            names = route_service.current_networks()
        self.assertEqual([call.args[0][0] for call in run.call_args_list], commands)
        for call in run.call_args_list:
            self.assertGreater(call.kwargs.get("timeout", 0), 0)
        return names

    def test_powershell_utf8_chinese_profiles(self):
        output = "  校园无线  \r\n\r\n办公网络\r\n".encode("utf-8-sig")
        self.assertEqual(self.recognize(("powershell.exe", output)), ["校园无线", "办公网络"])

    def test_failed_powershell_falls_back_to_gbk_netsh(self):
        error = subprocess.CalledProcessError(1, "powershell.exe")
        output = "    BSSID : 00:11:22:33:44:55\r\n    SSID : 访客无线\r\n".encode("gbk")
        self.assertEqual(self.recognize(("powershell.exe", error), ("netsh.exe", output)),
                         ["访客无线"])

    def test_both_outputs_empty(self):
        self.assertEqual(self.recognize(("powershell.exe", b""), ("netsh.exe", b"")), [])

    def test_timeouts(self):
        self.assertEqual(self.recognize(
            ("powershell.exe", subprocess.TimeoutExpired("powershell.exe", 10)),
            ("netsh.exe", subprocess.TimeoutExpired("netsh.exe", 10)),
        ), [])

    def test_invalid_bytes(self):
        self.assertEqual(self.recognize(("powershell.exe", b"WiFi\xff"),
                                        ("netsh.exe", b"SSID : WiFi\xff")), [])

    def test_replacement_character(self):
        name = "校园\ufffd".encode("utf-8")
        self.assertEqual(self.recognize(("powershell.exe", name),
                                        ("netsh.exe", b"SSID : " + name)), [])


class TunnelAllowedTests(unittest.TestCase):
    """双名单语义：黑名单命中即拒；白名单存在时所有网络须在内；白名单缺失退回黑名单模式。"""

    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.deny = directory / "net-deny.txt"
        self.allow = directory / "allowed-networks.txt"
        self.enterContext(patch.object(route_service, "DENY_FILE", self.deny))
        self.enterContext(patch.object(route_service, "ALLOW_FILE", self.allow))
        self.enterContext(patch.object(route_service, "PAUSE_FILE", directory / "tunnel.pause"))
        self.enterContext(patch.object(route_service, "log_throttled"))
        self.stop = self.enterContext(patch.object(route_service, "stop_xray"))
        self.networks = self.enterContext(patch.object(route_service, "current_networks"))

    def check_access(self, names, expected):
        self.stop.reset_mock()
        self.networks.return_value = names
        self.assertIs(route_service.tunnel_allowed(), expected)
        if expected:
            self.stop.assert_not_called()
        else:
            self.stop.assert_called_once_with()

    def test_allowlisted_network_permitted(self):
        self.allow.write_text("家庭\n", encoding="utf-8")
        self.deny.write_text("校园网\n", encoding="utf-8")
        self.check_access(["家庭"], True)

    def test_blacklisted_network_denied(self):
        self.allow.write_text("家庭\n校园网\n", encoding="utf-8")
        self.deny.write_text("校园网\n", encoding="utf-8")
        self.check_access(["校园网"], False)

    def test_unlisted_network_denied(self):
        self.allow.write_text("家庭\n", encoding="utf-8")
        self.deny.write_text("校园网\n", encoding="utf-8")
        self.check_access(["咖啡厅"], False)

    def test_no_network_name(self):
        self.allow.write_text("家庭\n", encoding="utf-8")
        self.deny.write_text("校园网\n", encoding="utf-8")
        self.check_access([], False)

    def test_deny_file_format(self):
        self.allow.write_text("家庭\n", encoding="utf-8")
        self.deny.write_text("  # Guest\n\n   \n  CaMpUs  \n", encoding="utf-8-sig")
        self.check_access(["cAMPus"], False)
        self.check_access(["家庭"], True)

    def test_allow_missing_falls_back_to_deny_mode(self):
        self.allow.unlink(missing_ok=True)
        self.deny.write_text("校园网\n", encoding="utf-8")
        self.check_access(["家庭"], True)
        self.check_access(["校园网"], False)


class HostsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = HOSTS.read_text(encoding="utf-8-sig", errors="replace").splitlines()

    def test_all_target_domains_resolve_only_to_loopback(self):
        addresses = {}
        for line in self.lines:
            fields = line.partition("#")[0].split()
            if len(fields) >= 2:
                for domain in fields[1:]:
                    addresses.setdefault(domain.casefold(), set()).add(fields[0])
        for domain in DOMAINS:
            with self.subTest(domain=domain):
                self.assertEqual(addresses.get(domain, set()), {"127.0.0.1"}, domain)

    def test_no_loopback_mapping_after_comment_marker(self):
        # 只关心受保护域名是否被注释吞掉；系统自带的 localhost 注释不算问题。
        hits = []
        for number, line in enumerate(self.lines, start=1):
            comment = line.partition("#")[2]
            if not re.search(r"127\.0\.0\.1(?![\d.])", comment):
                continue
            for domain in DOMAINS:
                if re.search(r"(?<![\w.-])" + re.escape(domain) + r"(?![\w.-])", comment):
                    hits.append(f"{number}: {line}")
                    break
        self.assertFalse(hits, "受保护域名被注释吞掉\n" + "\n".join(hits))


class ProjectXrayTests(unittest.TestCase):
    config = ROOT / "xray-client.json"

    def matches(self, command, module=stop_service):
        return module.project_xray({"Name": "xray.exe", "CommandLine": command})

    def test_project_config_full_path(self):
        self.assertTrue(self.matches(f"xray.exe run -c {self.config}"))

    def test_case_insensitive(self):
        self.assertTrue(self.matches(f"xray.exe run -c {str(self.config).upper()}"))

    def test_quoted_project_path_with_spaces(self):
        with TemporaryDirectory(prefix="route test ") as tmp:
            # 模块按 __file__ 编译路径正则；从含空格的目录加载原脚本。
            script = Path(tmp) / "stop_service.py"
            shutil.copyfile(ROOT / script.name, script)
            module = load_source("stop_service_with_spaces", script)
            config = script.with_name("xray-client.json")
            self.assertTrue(self.matches(f'xray.exe run -c "{config}"', module))

    def test_same_filename_in_other_directory(self):
        other = ROOT.parent / "another-project" / self.config.name
        self.assertFalse(self.matches(f'xray.exe run -c "{other}"'))

    def test_backup_suffix(self):
        self.assertFalse(self.matches(f"xray.exe run -c {self.config}.bak"))

    def test_null_command_line(self):
        self.assertFalse(self.matches(None))
