# -*- coding: utf-8 -*-
"""终审（gpt-6.1-sol）唯一一条高严重度缺陷的回归：低权限不得占用守护链。

2026-12-03 23:2x 实测配置：HKCU Run 里同时有
  GptRouteGuard    -> route_guard.pyw   （普通权限）
  GptRouteNetGuard -> net-guard.pyw     （普通权限，已删除）
而计划任务 NetEgressGuard（RunLevel=Highest）也跑 route_guard.pyw。
登录时 Run 先于任务运行，普通实例先取到互斥体；随后最高权限实例按
ERROR_ALREADY_EXISTS 正常退出。结果是整个登录会话跑着无权限实例——
心跳在、进程在，但 Set-NetFirewallProfile 每次都失败，整机阻断永不落地，
且没有任何自愈路径。

修法：两个入口都在取互斥体之前检查权限。net-guard 无权限直接退出；
route_guard 无权限只触发最高权限任务然后退出。
"""
import importlib.util
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    loader = SourceFileLoader(name, str(ROOT / filename))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    with patch("os.makedirs"):
        loader.exec_module(module)
    return module


net_guard = load("final_net_guard", "net-guard.pyw")
route_guard = load("final_route_guard", "route_guard.pyw")


class NetGuardPrivilegeGateTests(unittest.TestCase):
    def test_not_elevated_exits_before_taking_mutex(self):
        """无权限时必须先退出，绝不占用互斥体。

        占用互斥体会让管理员实例在整个登录会话内起不来——这是缺陷的完整形态。
        """
        with patch.object(net_guard, "is_elevated", return_value=False), \
                patch.object(net_guard, "acquire_single_instance") as mutex, \
                patch.object(net_guard, "log"):
            net_guard.main()
        mutex.assert_not_called()

    def test_elevated_still_takes_mutex_and_runs(self):
        """反向保护：有权限时行为不变，仍然取互斥体、仍然进主循环。"""
        class StopLoop(BaseException):
            pass

        with patch.object(net_guard, "is_elevated", return_value=True), \
                patch.object(net_guard, "acquire_single_instance", return_value=True), \
                patch.object(net_guard, "log"), \
                patch.object(net_guard, "heartbeat"), \
                patch.object(net_guard, "source_ip", side_effect=StopLoop), \
                patch.object(net_guard, "current_networks", return_value=[]):
            with self.assertRaises(StopLoop):
                net_guard.main()


watchdog_check = load("final_watchdog_check", "watchdog_check.pyw")


class WatchdogCheckTests(unittest.TestCase):
    """自检必须同时盯 8899 和 net-guard 心跳。

    原来只看 8899：route_guard 与 net-guard 都被杀掉、而 8899 还活着时，
    自检直接 return，不会启动 NetEgressGuard——没人拉起 route_guard，也没人
    拉起 net-guard，整个登录会话阻断消失，而 check-all 仍显示「8899 正常」。
    """

    def test_both_healthy_does_nothing(self):
        with patch.object(watchdog_check, "up", return_value=True), \
                patch.object(watchdog_check, "guard_alive", return_value=True), \
                patch.object(watchdog_check.subprocess, "run") as run:
            self.assertEqual(watchdog_check.main(), 0)
        run.assert_not_called()

    def test_8899_up_but_guard_dead_triggers_task(self):
        with patch.object(watchdog_check, "up", return_value=True), \
                patch.object(watchdog_check, "guard_alive", return_value=False), \
                patch.object(watchdog_check.subprocess, "run") as run:
            watchdog_check.main()
        run.assert_called_once()
        self.assertIn("NetEgressGuard", run.call_args[0][0])

    def test_8899_down_triggers_task(self):
        with patch.object(watchdog_check, "up", return_value=False), \
                patch.object(watchdog_check, "guard_alive", return_value=True), \
                patch.object(watchdog_check.subprocess, "run") as run:
            watchdog_check.main()
        run.assert_called_once()

    def test_missing_heartbeat_file_is_dead(self):
        with patch.object(watchdog_check.os.path, "getmtime", side_effect=OSError):
            self.assertFalse(watchdog_check.guard_alive())

    def test_fresh_heartbeat_is_alive(self):
        now = watchdog_check.time.time()
        with patch.object(watchdog_check.os.path, "getmtime", return_value=now - 5):
            self.assertTrue(watchdog_check.guard_alive())

    def test_stale_heartbeat_is_dead(self):
        now = watchdog_check.time.time()
        stale = now - (watchdog_check.HEARTBEAT_MAX_AGE + 30)
        with patch.object(watchdog_check.os.path, "getmtime", return_value=stale):
            self.assertFalse(watchdog_check.guard_alive())


class RouteGuardPrivilegeGateTests(unittest.TestCase):
    def test_not_elevated_requests_highest_task_and_exits(self):
        with patch.object(route_guard, "is_elevated", return_value=False), \
                patch.object(route_guard, "log"), \
                patch.object(route_guard.subprocess, "run") as run:
            route_guard.main()
        run.assert_called_once()
        argv = run.call_args[0][0]
        self.assertIn("/TN", argv)
        self.assertIn("NetEgressGuard", argv)

    def test_elevated_does_not_invoke_schtasks(self):
        with patch.object(route_guard, "is_elevated", return_value=True), \
                patch.object(route_guard, "log"), \
                patch.object(route_guard.subprocess, "run") as run, \
                patch.object(route_guard, "ctypes") as fake_ctypes, \
                patch.object(route_guard, "up", return_value=True), \
                patch.object(route_guard, "net_guard_up", return_value=True), \
                patch.object(route_guard.time, "sleep", side_effect=KeyboardInterrupt):
            fake_ctypes.WinDLL.return_value.CreateMutexW.return_value = 1
            fake_ctypes.get_last_error.return_value = 0
            fake_ctypes.windll = fake_ctypes
            try:
                route_guard.main()
            except KeyboardInterrupt:
                pass
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()