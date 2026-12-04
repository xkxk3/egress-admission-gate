"""两项守护共用的网络识别与准入规则。"""
import os
import re
import subprocess

ALLOW_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "allowed-networks.txt")
DENY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "net-deny.txt")
POLL_INTERVAL = 5
QUERY_TIMEOUT = 3
CREATE_NO_WINDOW = 0x08000000

# Windows 在网络识别完成前，Get-NetConnectionProfile 给的是占位名而不是真实
# SSID（"网络"、"网络 2"、"网络 正在识别..."、"Network"）。这类名字既不在黑名单
# 也不在白名单，原本会被判成"陌生网络"进而解封。
# 实测 2026-12-03 21:29 连上校园网时就是这条路径：21:29:56 已切 Block，
# 21:29:57 读到"网络 正在识别..."判成不在黑名单，21:29:58 恢复 Allow，
# 21:30:00 才认出校园网、21:30:01 补回 Block —— 中间约 1.45 秒人在校园网里
# 而防火墙是 Allow。占位名一律按"判不清"（空列表）处理，调用方保持现状。
_PLACEHOLDER = re.compile(
    r"^(?:"
    r"未识别的?(?:网络|network)"
    r"|(?:网络|network)(?:\s*\d+)?(?:\s*(?:正在识别|未识别|识别中|identifying))?"
    r"|(?:正在识别|识别中|identifying)(?:网络)?"
    r")(?:\.*|\s*\.*)$",
    re.IGNORECASE)


def _drop_placeholders(names):
    """滤掉识别中的占位名。只要出现占位名就返回空列表，等价于"名字取不到"。

    2026-12-03 第二轮审计改：原来只删占位名、保留其余真实名。多接口场景下
    「已识别的热点」+「正在识别的另一个接口」会残留热点名，于是被判成"确认
    不在黑名单"而解封——那个还没识别完的接口照样拿到出站机会。判不清必须
    是整体判不清：有一条名字看不清，就不能拿另一条的清晰去覆盖它。

    实测本机同时 Up 的只有 WLAN 和 Hyper-V vEthernet(FSE HostVnic)，后者不产生
    Get-NetConnectionProfile 条目，所以正常的单网络场景（只有一条真实名）不受
    影响，不会因为这条改动把热点的隧道判成未知而开不起来。
    """
    cleaned = [name.strip() for name in names]
    if any(_PLACEHOLDER.match(name) for name in cleaned):
        return []
    return [name for name in cleaned if name]


def current_networks():
    def capture(command):
        return subprocess.run(command, capture_output=True, check=True, timeout=QUERY_TIMEOUT,
                              creationflags=CREATE_NO_WINDOW).stdout

    query = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
             "Get-NetConnectionProfile -ErrorAction Stop | Select-Object -ExpandProperty Name")
    try:
        raw = capture(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query])
        profiles = raw.decode("utf-8-sig")
        names = [name.strip() for name in profiles.splitlines() if name.strip()]
        if names and "\ufffd" not in profiles:
            return _drop_placeholders(names)
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        pass

    try:
        raw = capture(["netsh.exe", "wlan", "show", "interfaces"])
        try:
            output = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            output = raw.decode("gbk")
        if "\ufffd" in output:
            return []
        names = []
        for line in output.splitlines():
            field, sep, value = line.partition(":")
            if sep and field.strip() == "SSID" and value.strip():
                names.append(value.strip())
        return _drop_placeholders(names)
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return []


def _read_names(path):
    with open(path, encoding="utf-8-sig") as source:
        names = (line.strip() for line in source)
        return {name.casefold() for name in names if name and not name.startswith("#")}


def is_blacklisted(names, deny_file):
    """是否明确命中黑名单。返回 True/False/None。

    和 decide_networks 的区别：这里只回答「是不是黑名单」，不回答「允不允许建
    隧道」。防火墙整机阻断只该在黑名单命中时做——陌生网络（咖啡厅）只是不建
    隧道，不该把用户整机断网。None 表示判不清（名字取不到或名单读失败），
    调用方应保持现状，不要动手。
    """
    if not names:
        return None
    try:
        deny = _read_names(deny_file)
    except (OSError, UnicodeError):
        return None
    if not deny:
        # 2026-12-03 第二轮审计改：空名单不能产生"不在黑名单"的结论。
        # 文件被截断成空、或只剩注释时 _read_names 会成功地返回空集合，
        # any() 随即返回 False，调用方据此撤掉 Block——那是把"没有证据"
        # 当成"证据是没有"。名单没了就等于判不清，保持现状。
        return None
    return any(name.casefold() in deny for name in names)


def decide_networks(names, allow_file, deny_file, log_fallback):
    if not names:
        return None, "网络名取不到，未获准"
    try:
        deny = _read_names(deny_file)
    except (OSError, UnicodeError) as exc:
        return None, f"黑名单读取失败：{exc}"

    try:
        allow = _read_names(allow_file)
    except FileNotFoundError:
        allow = None
        log_fallback("白名单缺失，退回黑名单模式")
        if not deny:
            return None, "黑名单模式没有有效条目"
    except (OSError, UnicodeError) as exc:
        return None, f"白名单读取失败：{exc}"

    for name in names:
        if name.casefold() in deny:
            return False, f"网络 {name!r} 在黑名单内"
    if allow is not None:
        for name in names:
            if name.casefold() not in allow:
                # 用 !r 打引号：2026-12-03 22:37 就是因为这行原来写成
                # f"网络 {name} 不在白名单内"，而真实名字本身是「正在识别...」，
                # 日志读起来像「网络 正在识别...」，两次把我引到「名字带了网络前缀」
                # 的错误方向，多花了一轮排查。名字必须能一眼看出边界。
                return False, f"网络 {name!r} 不在白名单内"
    return True, None
