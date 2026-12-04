# -*- coding: utf-8 -*-
"""先写暂停标记，再停本目录看门狗、服务、旧 ssh 子进程和项目 xray。--dry-run 只列目标。"""
import json
import os
import re
import subprocess
import sys

DIR = os.path.dirname(os.path.abspath(__file__))
CREATE_NO_WINDOW = 0x08000000
SCRIPTS = ['route_guard.pyw', 'route_service.pyw']
PATTERNS = [re.compile(r'^\s*(?:"[^"\r\n]+"|\S+)\s+"?' + re.escape(os.path.join(DIR, n)) + r'"?\s*$', re.I) for n in SCRIPTS]
XRAY_CONFIG = re.escape(os.path.join(DIR, 'xray-client.json'))
XRAY_ARG = re.compile(r'(?:^|\s)(?:"' + XRAY_CONFIG + r'"|' + XRAY_CONFIG + r')(?=\s|$)', re.I)


def snapshot():
    ps = ('[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; '
          '@(Get-CimInstance Win32_Process -Filter '
          '"Name=\'pythonw.exe\' OR Name=\'python.exe\' OR Name=\'ssh.exe\' OR Name=\'xray.exe\'" | '
          'Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate) | ConvertTo-Json -Compress')
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps],
                            capture_output=True, encoding='utf-8-sig', errors='strict',
                            creationflags=CREATE_NO_WINDOW, timeout=30, check=True)
    data = json.loads(result.stdout or '[]')
    return data if isinstance(data, list) else [data]


def role(process):
    if process['Name'].lower() not in {'python.exe', 'pythonw.exe'}:
        return None
    for index, pattern in enumerate(PATTERNS):
        if pattern.fullmatch(process.get('CommandLine') or ''):
            return index
    return None


def project_xray(process):
    return process['Name'].lower() == 'xray.exe' and XRAY_ARG.search(process.get('CommandLine') or '') is not None


def stop_exact(process):
    current = next((p for p in snapshot() if p['ProcessId'] == process['ProcessId']), None)
    if current is None:
        return
    if any(current.get(k) != process.get(k) for k in ('Name', 'CreationDate', 'CommandLine')):
        raise RuntimeError('PID 身份已变化，拒绝停止 %s' % process['ProcessId'])
    subprocess.run(['taskkill.exe', '/F', '/PID', str(process['ProcessId'])],
                   capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15, check=True)
    print('已停止 %s (PID %s)' % (process['Name'], process['ProcessId']))


def main():
    if sys.argv[1:] not in ([], ['--dry-run']):
        print('用法：stop_service.py [--dry-run]')
        return 2
    dry = '--dry-run' in sys.argv
    if not dry:
        with open(os.path.join(DIR, 'tunnel.pause'), 'a', encoding='utf-8'):
            pass
    initial = snapshot()
    guards = [p for p in initial if role(p) == 0]
    if not dry:
        for process in guards:
            stop_exact(process)
        if any(role(p) == 0 for p in snapshot()):
            raise RuntimeError('看门狗仍在运行，服务未停止')
    services = [p for p in snapshot() if role(p) == 1]
    service_ids = {p['ProcessId'] for p in services}
    children = [p for p in snapshot() if p['Name'].lower() == 'ssh.exe' and p['ParentProcessId'] in service_ids]
    if dry:
        print(json.dumps({'guardPids': [p['ProcessId'] for p in guards],
                          'servicePids': sorted(service_ids),
                          'sshChildPids': [p['ProcessId'] for p in children],
                          'xrayPids': [p['ProcessId'] for p in snapshot() if project_xray(p)]}))
        return 0
    for process in services + children:
        stop_exact(process)
    for process in snapshot():  # 服务退出后枚举，也能收走最后一次重连产生的子进程
        if project_xray(process):
            stop_exact(process)
    remaining = snapshot()
    if any(role(p) is not None or project_xray(p) for p in remaining):
        raise RuntimeError('仍有项目进程，停止未完成')
    if any(p['ProcessId'] == c['ProcessId'] and p.get('CreationDate') == c.get('CreationDate')
           for p in remaining for c in children):
        raise RuntimeError('仍有本服务的 ssh 子进程，停止未完成')
    # 统一准入：全停后请协调者撤销本项目 WLAN 过滤，让校园网恢复可连。
    # 协调者不可达时不阻塞停服——过滤由 net-guard 恢复后的 reconcile 清理。
    try:
        import tunnel_admission
        print('准入闸门：%s' % tunnel_admission.client_release('stop_service 全停'))
    except Exception as exc:
        print('准入闸门清理未完成（不影响停服）：%r' % (exc,))
    print('服务与看门狗已停止；下次登录自启设置保持不变')
    return 0


if __name__ == '__main__':
    sys.exit(main())
