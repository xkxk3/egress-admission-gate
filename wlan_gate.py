# -*- coding: utf-8 -*-
"""WLAN 过滤与关联查询（wlanapi ctypes 封装）。

为什么用 wlanapi 而不是 netsh/PowerShell：
1. 关联查询（WlanQueryInterface）毫秒级、不依赖网络识别完成，也不受
   Get-NetConnectionProfile 占位名问题影响——准入判定要的是「射频上到底
   关联着谁」，不是「Windows 给这个连接起了什么名字」。
2. 过滤列表读回（WlanGetFilterList）返回结构化 SSID 字节，不用解析本地化
   文本；netsh show filters 的中文节标题随系统语言变。
3. WlanSetFilterList 是整体覆盖语义（微软文档：New user permit and deny
   lists overwrite previous versions），所以写入前必须先读旧列表合并，
   撤销时只删本项目条目、保留他人条目。

权限：WlanSetFilterList 需要 WLAN_WRITE_ACCESS（管理员）；读接口普通权限
即可。本模块只封装 API，不做权限提升——调用方（协调者）必须在管理员进程里。

文档：https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlansetfilterlist
"""
import ctypes
import ctypes.wintypes as wt

wlanapi = ctypes.WinDLL("wlanapi", use_last_error=True)

# WLAN_FILTER_LIST_TYPE
GP_PERMIT = 0
GP_DENY = 1
USER_PERMIT = 2
USER_DENY = 3

# WLAN_INTERFACE_STATE
STATE_NOT_READY = 0
STATE_CONNECTED = 1
STATE_DISCONNECTING = 3
STATE_DISCONNECTED = 4
STATE_ASSOCIATING = 5
STATE_DISCOVERING = 6
STATE_AUTHENTICATING = 7

# wlan_intf_opcode_current_connection
OPCODE_CURRENT_CONNECTION = 7

DOT11_BSS_INFRASTRUCTURE = 1


class WlanError(RuntimeError):
    def __init__(self, api, code):
        self.api = api
        self.code = code
        super().__init__("%s 失败：Win32 错误 %d" % (api, code))


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wt.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class DOT11_NETWORK(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID), ("dot11BssType", ctypes.c_int)]


class DOT11_NETWORK_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wt.DWORD), ("dwIndex", wt.DWORD),
                ("network", DOT11_NETWORK * 1)]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_int)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wt.DWORD), ("dwIndex", wt.DWORD),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID), ("dot11BssType", ctypes.c_int),
                ("dot11Bssid", ctypes.c_ubyte * 6), ("dot11PhyType", ctypes.c_int),
                ("uDot11PhyIndex", wt.ULONG), ("wlanSignalQuality", wt.ULONG),
                ("ulRxRate", wt.ULONG), ("ulTxRate", wt.ULONG)]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("bSecurityEnabled", wt.BOOL), ("bOneXEnabled", wt.BOOL),
                ("dot11AuthAlgorithm", ctypes.c_int), ("dot11CipherAlgorithm", ctypes.c_int)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("isState", ctypes.c_int), ("wlanConnectionMode", ctypes.c_int),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES)]


wlanapi.WlanOpenHandle.argtypes = [wt.DWORD, ctypes.c_void_p,
                                   ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.HANDLE)]
wlanapi.WlanCloseHandle.argtypes = [wt.HANDLE, ctypes.c_void_p]
wlanapi.WlanEnumInterfaces.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                       ctypes.POINTER(ctypes.POINTER(WLAN_INTERFACE_INFO_LIST))]
wlanapi.WlanQueryInterface.argtypes = [wt.HANDLE, ctypes.POINTER(GUID), ctypes.c_int,
                                       ctypes.c_void_p, ctypes.POINTER(wt.DWORD),
                                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
wlanapi.WlanGetFilterList.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                      ctypes.POINTER(ctypes.POINTER(DOT11_NETWORK_LIST))]
wlanapi.WlanSetFilterList.argtypes = [wt.HANDLE, ctypes.c_int,
                                      ctypes.POINTER(DOT11_NETWORK_LIST), ctypes.c_void_p]
wlanapi.WlanFreeMemory.argtypes = [ctypes.c_void_p]


def _ssid_bytes(ssid):
    """SSID 是 802.11 信息元素里的原始字节；Windows 对非 ASCII SSID 用 UTF-8。"""
    raw = ssid.encode("utf-8") if isinstance(ssid, str) else bytes(ssid)
    if len(raw) > 32:
        raise ValueError("SSID 超过 32 字节：%r" % (ssid,))
    return raw


def _ssid_text(dot11_ssid):
    raw = bytes(dot11_ssid.ucSSID[:dot11_ssid.uSSIDLength])
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


class WlanSession:
    """一次 WlanOpenHandle 会话。with 语句保证句柄释放。"""

    def __init__(self):
        self.handle = wt.HANDLE()
        version = wt.DWORD()
        code = wlanapi.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(self.handle))
        if code:
            raise WlanError("WlanOpenHandle", code)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        wlanapi.WlanCloseHandle(self.handle, None)
        return False

    def interfaces(self):
        """[(guid, 描述, 状态)]。"""
        ptr = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        code = wlanapi.WlanEnumInterfaces(self.handle, None, ctypes.byref(ptr))
        if code:
            raise WlanError("WlanEnumInterfaces", code)
        if not ptr:
            return []
        try:
            lst = ptr.contents
            out = []
            for i in range(lst.dwNumberOfItems):
                info = lst.InterfaceInfo[i]
                out.append((info.InterfaceGuid, info.strInterfaceDescription, info.isState))
            return out
        finally:
            wlanapi.WlanFreeMemory(ptr)

    def current_connection(self, guid):
        """接口当前关联：(状态, SSID 或 None)。未连接时 SSID 为 None。"""
        size = wt.DWORD()
        data = ctypes.c_void_p()
        opcode_type = ctypes.c_int()
        code = wlanapi.WlanQueryInterface(self.handle, ctypes.byref(guid),
                                          OPCODE_CURRENT_CONNECTION, None,
                                          ctypes.byref(size), ctypes.byref(data),
                                          ctypes.byref(opcode_type))
        if code:
            raise WlanError("WlanQueryInterface", code)
        if not data:
            # 成功但无数据＝当前无连接属性，按未连接处理。
            return 0, None
        try:
            attrs = ctypes.cast(data, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
            ssid = None
            if attrs.isState == STATE_CONNECTED:
                ssid = _ssid_text(attrs.wlanAssociationAttributes.dot11Ssid)
            return attrs.isState, ssid
        finally:
            wlanapi.WlanFreeMemory(data)

    def associations(self):
        """所有 WLAN 接口的关联快照：[{guid, desc, state, ssid}]。

        查询失败的接口记 error 字段——调用方必须把「查不清」当不安全，
        不能当成「没关联校园网」。
        """
        out = []
        for guid, desc, state in self.interfaces():
            item = {"guid": str(guid.Data1), "desc": desc, "state": state, "ssid": None}
            try:
                cstate, ssid = self.current_connection(guid)
                item["state"] = cstate
                item["ssid"] = ssid
            except WlanError as e:
                item["error"] = str(e)
            out.append(item)
        return out

    def get_filter_list(self, list_type):
        """读过滤列表，返回 SSID 字符串列表（仅 infrastructure 条目也一并返回，
        由调用方按 BSS 类型区分；这里保留原始 (ssid, bss) 元组）。"""
        ptr = ctypes.POINTER(DOT11_NETWORK_LIST)()
        code = wlanapi.WlanGetFilterList(self.handle, list_type, None, ctypes.byref(ptr))
        if code:
            raise WlanError("WlanGetFilterList", code)
        # 实测（2026-12-04 本机）：列表为空时返回 ERROR_SUCCESS 且指针为 NULL，
        # 直接 .contents 会抛 ValueError('NULL pointer access')。
        if not ptr:
            return []
        try:
            lst = ptr.contents
            return [(_ssid_text(lst.network[i].dot11Ssid), lst.network[i].dot11BssType)
                    for i in range(lst.dwNumberOfItems)]
        finally:
            wlanapi.WlanFreeMemory(ptr)

    def set_filter_list(self, list_type, entries):
        """整体写入过滤列表。entries: [(ssid, bss_type)]；空列表＝清空。

        覆盖语义：调用方负责先读旧列表合并。写入后必须 get_filter_list 回读。
        """
        if list_type not in (USER_PERMIT, USER_DENY):
            raise ValueError("只能写用户列表，组策略列表不可写：%r" % (list_type,))
        count = len(entries)
        if count == 0:
            code = wlanapi.WlanSetFilterList(self.handle, list_type, None, None)
            if code:
                raise WlanError("WlanSetFilterList", code)
            return
        buf = ctypes.create_string_buffer(ctypes.sizeof(DOT11_NETWORK_LIST)
                                          + (count - 1) * ctypes.sizeof(DOT11_NETWORK))
        lst = DOT11_NETWORK_LIST.from_buffer(buf)
        lst.dwNumberOfItems = count
        lst.dwIndex = 0
        arr = (DOT11_NETWORK * count).from_buffer(buf, DOT11_NETWORK_LIST.network.offset)
        for i, (ssid, bss) in enumerate(entries):
            raw = _ssid_bytes(ssid)
            arr[i].dot11Ssid.uSSIDLength = len(raw)
            ctypes.memmove(arr[i].dot11Ssid.ucSSID, raw, len(raw))
            arr[i].dot11BssType = bss
        code = wlanapi.WlanSetFilterList(self.handle, list_type, ctypes.byref(lst), None)
        if code:
            raise WlanError("WlanSetFilterList", code)


def merge_entries(existing, wanted):
    """把 wanted（ssid 集合）并入 existing（(ssid,bss) 列表），返回新列表。

    只补 infrastructure 条目；同名但 BSS 类型不同的旧条目原样保留。
    """
    out = list(existing)
    have = {s for s, b in out if b == DOT11_BSS_INFRASTRUCTURE}
    for ssid in sorted(wanted):
        if ssid not in have:
            out.append((ssid, DOT11_BSS_INFRASTRUCTURE))
    return out


def remove_entries(existing, unwanted):
    """从 existing 里删掉 unwanted（ssid 集合）的 infrastructure 条目，其余保留。"""
    return [(s, b) for s, b in existing
            if not (b == DOT11_BSS_INFRASTRUCTURE and s in unwanted)]


def deny_effective(session, ssids):
    """判断用户拒绝过滤对这些 SSID 是否有效。

    返回 (effective, detail)：组策略允许列表会覆盖用户拒绝列表（微软文档），
    命中即无效；组策略拒绝列表命中则额外加固。读不到组策略列表时按「查不清」
    处理——返回 None 让调用方拒绝启动，不猜。
    """
    try:
        gp_permit = {s for s, _ in session.get_filter_list(GP_PERMIT)}
        gp_deny = {s for s, _ in session.get_filter_list(GP_DENY)}
    except WlanError as e:
        return None, "组策略列表读取失败：%s" % e
    overridden = sorted(set(ssids) & gp_permit)
    if overridden:
        return False, "组策略允许列表覆盖用户拒绝：%s" % ", ".join(overridden)
    return True, "组策略无覆盖（GP 拒绝命中：%s）" % (sorted(set(ssids) & gp_deny) or "无")