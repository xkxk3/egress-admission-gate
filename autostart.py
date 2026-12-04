# -*- coding: utf-8 -*-
"""登录自启只启动看门狗；看门狗负责拉起服务，避免双入口竞速。"""
import json
import os
import sys
import winreg

RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
DIR = os.path.dirname(os.path.abspath(__file__))
PYW = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
GUARD = 'GptRouteGuard'


def _legacy_names():
    """旧自启入口名记在 local-paths.json（不入仓库），只用于本机清理。"""
    try:
        with open(os.path.join(DIR, 'local-paths.json'), encoding='utf-8') as f:
            names = json.load(f).get('legacy_autostart', [])
        return [n for n in names if isinstance(n, str)]
    except (OSError, ValueError):
        return []


LEGACY = _legacy_names()


def main():
    action = (sys.argv[1] if len(sys.argv) > 1 else 'status').lower()
    if action not in {'on', 'off', 'status'}:
        print('用法：autostart.py on | off | status')
        return 2
    access = winreg.KEY_READ if action == 'status' else winreg.KEY_READ | winreg.KEY_SET_VALUE
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, access) as key:
        if action in {'on', 'off'}:
            if action == 'on':
                script = os.path.join(DIR, 'route_guard.pyw')
                if not os.path.isfile(PYW) or not os.path.isfile(script):
                    raise FileNotFoundError('看门狗或 Python 不存在，未更改自启')
                winreg.SetValueEx(key, GUARD, 0, winreg.REG_SZ, '"%s" "%s"' % (PYW, script))
            for name in (LEGACY if action == 'on' else [GUARD] + LEGACY):
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            print('已开启：仅自启看门狗，由看门狗拉起服务' if action == 'on' else '已关闭登录自启；当前服务不受影响')
        for name in [GUARD] + LEGACY:
            try:
                value, _ = winreg.QueryValueEx(key, name)
                print('%s：已开启 -> %s' % (name, value))
            except FileNotFoundError:
                print('%s：未开启' % name)
    return 0


if __name__ == '__main__':
    sys.exit(main())