"""六项复审缺陷的离线回归；系统调用和网络探测均替换为 mock。

2026-12-04 减法（白板第 11 条）：EnabledProfileTests 随 egress_gate 退役删除；
后台循环与关停顺序测试不再含防火墙 Block 步骤。
"""
import ctypes
import importlib.util
import subprocess
import threading
import time
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import tunnel_switch


ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    loader = SourceFileLoader(name, str(ROOT / filename))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    with patch("os.makedirs"):
        loader.exec_module(module)
    return module


net_guard = load("review_net_guard", "net-guard.pyw")
route_guard = load("review_route_guard", "route_guard.pyw")
route_service = load("review_route_service", "route_service.pyw")


class ManualOnTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.pause = directory / "tunnel.pause"
        self.pause.write_text("manual pause", encoding="utf-8")
        deny = directory / "deny.txt"
        deny.write_text("CampusWiFi\n", encoding="utf-8")
        self.enterContext(patch.object(tunnel_switch, "PAUSE", self.pause))
        self.enterContext(patch.object(tunnel_switch, "DENY_FILE", deny))
        self.names = self.enterContext(patch.object(tunnel_switch, "current_networks"))
        # 隔离统一准入：do_on 的 fail-fast 查询不得打到真实协调器。
        self.enterContext(patch.object(tunnel_switch.tunnel_admission, "client_state",
                                       return_value={"ok": True, "associations": []}))
        self.proxy = self.enterContext(patch.object(tunnel_switch, "set_proxy"))
        self.proxy_state = self.enterContext(patch.object(tunnel_switch, "proxy_enabled"))
        self.popen = self.enterContext(patch.object(tunnel_switch.subprocess, "Popen"))
        self.enterContext(patch.object(tunnel_switch, "log"))

    def assert_denied(self, names):
        self.names.return_value = names
        ok, message = tunnel_switch.do_on()
        self.assertFalse(ok)
        self.assertIn("当前网络不允许开隧道", message)
        self.assertEqual(self.pause.read_text(encoding="utf-8"), "manual pause")
        self.proxy.assert_not_called()
        self.proxy_state.assert_not_called()
        self.popen.assert_not_called()

    def test_blacklist_case_insensitive_and_multiple_networks(self):
        self.assert_denied(["hotspot", "campuswifi"])

    def test_unknown_network(self):
        self.assert_denied([])

    def test_missing_deny_file(self):
        with patch.object(tunnel_switch, "DENY_FILE", self.pause.with_name("missing")):
            self.assert_denied(["hotspot"])

    def test_non_blacklisted_manual_on_keeps_existing_behavior(self):
        self.names.return_value = ["hotspot"]
        self.proxy_state.return_value = False
        with patch.object(tunnel_switch, "status", return_value={"service": True}), \
                patch.object(tunnel_switch, "_wait", return_value=False):
            tunnel_switch.do_on()
        self.assertFalse(self.pause.exists())


class ProcessQueryTests(unittest.TestCase):
    def test_successful_empty_query_does_not_fallback(self):
        result = subprocess.CompletedProcess([], 0, stdout="[]")
        with patch.object(tunnel_switch.subprocess, "run", return_value=result), \
                patch.object(net_guard, "log"):
            self.assertEqual(tunnel_switch.tunnel_procs(strict=True), [])
        with patch.object(tunnel_switch, "tunnel_procs", return_value=[]) as query, \
                patch.object(net_guard.subprocess, "run") as run, \
                patch.object(net_guard, "log"):
            net_guard.kill_tunnel()
        query.assert_called_once_with(strict=True)
        run.assert_not_called()

    def test_query_errors_trigger_image_name_fallback(self):
        for error in (OSError("query failed"), subprocess.TimeoutExpired("ps", 30),
                      subprocess.CalledProcessError(1, "ps")):
            with self.subTest(error=type(error).__name__):
                with patch.object(tunnel_switch.subprocess, "run", side_effect=error), \
                        patch.object(tunnel_switch, "log"):
                    with self.assertRaises(type(error)):
                        tunnel_switch.tunnel_procs(strict=True)
                    self.assertEqual(tunnel_switch.tunnel_procs(), [])
                with patch.object(tunnel_switch, "tunnel_procs", side_effect=error), \
                        patch.object(net_guard.subprocess, "run") as run, \
                        patch.object(net_guard, "log"):
                    net_guard.kill_tunnel()
                self.assertEqual(run.call_args.args[0],
                                 ["taskkill.exe", "/F", "/IM", "xray.exe"])

    def test_malformed_json_is_failure(self):
        for output in ("not json", "null", '"wrong shape"', "[null]"):
            with self.subTest(output=output), \
                    patch.object(tunnel_switch.subprocess, "run", return_value=
                                 subprocess.CompletedProcess([], 0, stdout=output)), \
                    patch.object(tunnel_switch, "log"):
                with self.assertRaises(ValueError):
                    tunnel_switch.tunnel_procs(strict=True)

    def test_query_is_checked_and_stops_on_powershell_errors(self):
        with patch.object(tunnel_switch.subprocess, "run", return_value=
                          subprocess.CompletedProcess([], 0, stdout="[]")) as run:
            tunnel_switch.tunnel_procs(strict=True)
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertIn("$ErrorActionPreference='Stop'", run.call_args.args[0][-1])


class MutexTests(unittest.TestCase):
    def test_all_three_reject_null_exception_and_existing_instance(self):
        for module, acquire in ((net_guard, net_guard.acquire_single_instance),
                                (route_service, route_service.single_instance),
                                (route_guard, route_guard.main)):
            for handle, error in ((0, 5), (None, 5), (123, 183), ("exception", 0)):
                with self.subTest(module=module.__name__, handle=handle):
                    kernel = Mock()
                    kernel.CreateMutexW.return_value = handle
                    if handle == "exception":
                        kernel.CreateMutexW.side_effect = OSError("mutex failed")
                    with patch.object(ctypes, "WinDLL", return_value=kernel), \
                            patch.object(ctypes, "get_last_error", return_value=error), \
                            patch.object(module, "log") as log, \
                            patch.object(route_guard, "up") as up:
                        self.assertFalse(acquire())
                        up.assert_not_called()
                        if error != 183:
                            log.assert_called()

    def test_valid_handle_is_accepted(self):
        for module, acquire in ((net_guard, net_guard.acquire_single_instance),
                                (route_service, route_service.single_instance)):
            kernel = Mock()
            kernel.CreateMutexW.return_value = 0x123456789
            with patch.object(ctypes, "WinDLL", return_value=kernel), \
                    patch.object(ctypes, "get_last_error", return_value=0):
                self.assertTrue(acquire())
                self.assertIs(kernel.CreateMutexW.restype, ctypes.c_void_p)


class RecoveryTests(unittest.TestCase):
    def test_thread_start_failure_rolls_back_and_allows_retry(self):
        state = {"next": 0.0, "running": False}
        factory = Mock()
        factory.return_value.start.side_effect = RuntimeError("no thread")
        with patch.object(net_guard, "RECOVER", state), \
                patch.object(net_guard, "threading", SimpleNamespace(Thread=factory)), \
                patch.object(net_guard, "log"):
            net_guard.start_tunnel_async()
            self.assertFalse(state["running"])
            net_guard.start_tunnel_async()
        self.assertEqual(factory.return_value.start.call_count, 2)

    def test_running_recovery_still_prevents_duplicate_thread(self):
        with patch.object(net_guard, "RECOVER", {"next": 0.0, "running": True}), \
                patch.object(net_guard.threading, "Thread") as factory:
            net_guard.start_tunnel_async()
        factory.assert_not_called()


class BackgroundLoopTests(unittest.TestCase):
    def test_detection_and_fast_kill_survive_stalled_network_query(self):
        """真实后台线程阻塞在 mock 查询时，检测仍继续，且先停隧道。"""
        class StopLoop(BaseException):
            pass

        stopped = threading.Event()
        query_entered = threading.Event()
        release_query = threading.Event()
        fresh_query_entered = threading.Event()
        release_fresh_query = threading.Event()
        fast_done = threading.Event()
        threads = []
        events = []
        order = []
        polls = []
        query_calls = []

        class WorkerEvent:
            def __init__(self):
                self.event = threading.Event()
                events.append(self.event)

            def wait(self):
                while not self.event.wait(0.01):
                    if stopped.is_set():
                        raise StopLoop()
                if stopped.is_set():
                    raise StopLoop()

            def set(self):
                self.event.set()

            def clear(self):
                self.event.clear()

            def is_set(self):
                return self.event.is_set()

        def thread_factory(target, daemon):
            def run():
                try:
                    target()
                except StopLoop:
                    pass
            thread = threading.Thread(target=run, daemon=daemon)
            threads.append(thread)
            return thread

        def query():
            query_calls.append(threading.get_ident())
            query_entered.set()
            if len(query_calls) == 1:
                release_query.wait(2)
            else:
                fresh_query_entered.set()
                release_fresh_query.wait(2)
            if stopped.is_set():
                raise StopLoop()
            return ["old-hotspot"]

        def source():
            polls.append(time.monotonic())
            return "old-ip" if not query_entered.is_set() else "new-ip"

        def shutdown(*args, **kwargs):
            order.append("kill")
            fast_done.set()

        def sleep(_seconds):
            # 慢查询保持阻塞到主循环已独立轮询多次：证明检测不被慢判定卡住。
            if fast_done.is_set() and len(polls) >= 8:
                release_query.set()
                if fresh_query_entered.is_set():
                    raise StopLoop()
            if len(polls) > 200:
                raise AssertionError("background workers did not progress")
            time.sleep(0.005)

        try:
            with patch.object(net_guard, "threading", SimpleNamespace(
                    Thread=thread_factory, Event=WorkerEvent)), \
                    patch.object(net_guard, "time", SimpleNamespace(
                        monotonic=time.monotonic, sleep=sleep)), \
                    patch.object(net_guard, "acquire_single_instance", return_value=True), \
                    patch.object(net_guard, "is_elevated", return_value=True), \
                    patch.object(net_guard.COORD, "serve"), \
                    patch.object(net_guard.COORD, "reconcile"), \
                    patch.object(net_guard, "log"), patch.object(net_guard, "heartbeat"), \
                    patch.object(net_guard, "source_ip", side_effect=source), \
                    patch.object(net_guard, "current_networks", side_effect=query), \
                    patch.object(net_guard, "check_once") as check, \
                    patch.object(net_guard, "port_open", return_value=True), \
                    patch.object(net_guard.os.path, "exists", return_value=False), \
                    patch.object(net_guard, "shutdown_tunnel", side_effect=shutdown):
                try:
                    with self.assertRaises(StopLoop):
                        net_guard.main()
                    self.assertGreaterEqual(len(polls), 8)
                    self.assertEqual(len(query_calls), 2)
                    self.assertEqual(len(set(query_calls)), 1)
                    self.assertEqual(order, ["kill"])
                    self.assertFalse(release_fresh_query.is_set())
                    # 旧网络结果已返回，但版本过期，不能执行恢复。
                    check.assert_not_called()
                finally:
                    stopped.set()
                    release_query.set()
                    release_fresh_query.set()
                    for event in events:
                        event.set()
                    for thread in threads:
                        thread.join(2)
                        self.assertFalse(thread.is_alive())
        finally:
            stopped.set()
            release_query.set()
            release_fresh_query.set()

    def test_shutdown_orders_release_off_without_creating_user_pause(self):
        # 2026-12-04 统一准入：kill+回读+撤过滤收进 COORD.release；
        # 同日减法（白板第 11 条）：防火墙 Block 步骤删除，PAUSE 语义不变。
        order = []
        with TemporaryDirectory() as directory, \
                patch.object(net_guard, "PAUSE", Path(directory) / "tunnel.pause"), \
                patch.object(net_guard, "log"), \
                patch.object(net_guard.COORD, "release",
                             side_effect=lambda reason: order.append("release") or {"ok": True}), \
                patch.object(net_guard, "_switch_off",
                             side_effect=lambda automatic=False: order.append("off-auto" if automatic else "off")):
            net_guard.shutdown_tunnel("test")
            self.assertFalse(Path(net_guard.PAUSE).exists())
        self.assertEqual(order, ["release", "off-auto"])
