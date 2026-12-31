"""安全护栏：授权目标白名单 + 危险命令拦截 + 端口规格校验。

P0 边界：
- 结构化扫描工具（run_nmap 等）的 target 必须过白名单，硬拦截；
- run_shell / 直连终端做破坏性命令正则拦截 + 全量 JSONL 审计；
- 命令内的软件源/包管理主机不做目标提取，避免误拦 apt 安装。
"""
import ipaddress
import re
import socket
import time
from urllib.parse import urlparse

from . import config
from .runtime_settings import runtime

# (正则, 中文原因)
_DANGER_PATTERNS = [
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\*|/\*)", re.I), "禁止递归强制删除根目录/家目录"),
    (re.compile(r"\bmkfs(\.\w+)?\b", re.I), "禁止格式化文件系统"),
    (re.compile(r"\bdd\s+if=.*of=/dev/", re.I), "禁止直接写入块设备"),
    (re.compile(r":\(\)\s*\{.*\|.*&\s*\}\s*;\s*:", re.S), "禁止 fork 炸弹"),
    (re.compile(r">\s*/dev/(sd|nvme|hd|vd)", re.I), "禁止覆写磁盘设备"),
    (re.compile(r"chmod\s+-R\s+777\s+/(\s|$)", re.I), "禁止对根目录递归授予 777"),
    (re.compile(r"(curl|wget)\b[^|;\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b", re.I), "禁止通过管道执行远程脚本"),
    (re.compile(r"\b(iptables|nft)\s+-F\b", re.I), "禁止清空防火墙规则"),
    (re.compile(r"\b(shutdown|reboot|halt|poweroff)\b", re.I), "禁止关机/重启"),
    (re.compile(r"\binit\s+0\b", re.I), "禁止切换到关机运行级别"),
]

_PORT_RE = re.compile(r"^[0-9,\-]{1,120}$")


def check_command(command: str) -> tuple[bool, str]:
    """返回 (是否允许, 原因)。"""
    if not config.settings.block_dangerous:
        return True, ""
    for pattern, reason in _DANGER_PATTERNS:
        if pattern.search(command or ""):
            return False, reason
    return True, ""


def extract_host(target: str) -> str:
    """从 URL / host:port / IP / CIDR 中提取主机名（小写）。CIDR 原样返回网络地址。"""
    t = (target or "").strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    # 裸 IPv6 带括号：[::1]:80
    m = re.match(r"^\[([^\]]+)\]", t)
    if m:
        return m.group(1).lower()
    # 裸 IPv6（如 ::1、2001:db8::1，含 IPv6 CIDR 的地址段）不能按冒号切。
    if t.count(":") >= 2:
        return t.split("/")[0].lower()
    # CIDR（如 10.0.0.0/24）不能按冒号切，先保留斜杠前的主机部分判断。
    return t.split("/")[0].split(":")[0].lower()


# 向后兼容旧内部命名。
_extract_host = extract_host


_CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")


def normalize_allow_entry(raw: str) -> str:
    """把用户粘贴的白名单条目归一化为 IP / CIDR / 域名 / .通配域名。

    容忍完整 URL（http://host/path）、host:port、userinfo、首尾空白与尾点；
    无法识别时返回空串。CIDR 会规范化为网络地址（如 192.168.1.5/24 -> 192.168.1.0/24）。
    """
    s = (raw or "").strip().lower()
    if not s:
        return ""

    # CIDR 优先（含 / 且形如网段），避免被当成 URL 路径裁掉前缀。
    if "/" in s and _CIDR_RE.match(s):
        try:
            return str(ipaddress.ip_network(s, strict=False))
        except ValueError:
            return ""

    if "://" in s:
        # 完整 URL：hostname 自动去掉协议、端口、路径与 userinfo。
        try:
            s = urlparse(s).hostname or ""
        except ValueError:
            s = ""
    else:
        # 裸 IPv6 带括号：[::1]:80 / [::1]
        m = re.match(r"^\[([^\]]+)\](?::\d+)?$", s)
        if m:
            s = m.group(1)
        else:
            s = s.split("@")[-1]              # 去 userinfo
            s = re.split(r"[/?#]", s, 1)[0]    # 去路径/查询/片段
            if s.count(":") == 1:              # 域名/IPv4:端口
                s = s.split(":", 1)[0]

    s = s.strip().rstrip(".")
    if not s:
        return ""
    if s.startswith("."):
        root = s[1:].strip().rstrip(".")
        return "." + root if root else ""
    return s


def _host_allowed(host: str) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    for raw in runtime.allowlist:
        item = normalize_allow_entry(raw)
        if not item:
            continue

        if host_ip is not None:
            # 目标是 IP：只匹配 IP 精确项或 CIDR 网段。
            if "/" in item:
                try:
                    if host_ip in ipaddress.ip_network(item, strict=False):
                        return True
                except ValueError:
                    pass
            else:
                try:
                    if host_ip == ipaddress.ip_address(item):
                        return True
                except ValueError:
                    pass
            continue

        # 目标是域名：CIDR 不参与；支持精确与 .example.com 通配（同时含根域）。
        if "/" in item:
            continue
        if item.startswith("."):
            root = item[1:]
            if host == root or host.endswith("." + root):
                return True
        elif host == item:
            return True
    return False


# 内置保护域名：控制台/站点自身基础设施，任何情况下都禁止作为扫描或 AI 任务目标。
# 优先级高于授权白名单——即使误把自有生产站加进白名单，也会在入口硬拦截。
# 匹配根域及其全部子域（www.soojoy.net、a.b.soojoy.net 均命中；soojoy.net.evil.com 不命中）。
_BUILTIN_BLOCKED_DOMAINS = ("soojoy.net",)


def _host_blocked(host: str) -> str:
    """命中内置保护域名时返回中文原因，否则返回空串。"""
    h = (host or "").lower().rstrip(".")
    if not h:
        return ""
    for root in _BUILTIN_BLOCKED_DOMAINS:
        root = root.lower().rstrip(".")
        if h == root or h.endswith("." + root):
            return (
                f"目标 {h} 属于控制台/站点自有基础设施（内置保护域名 {root} 及其子域），"
                "已被硬禁止扫描，即使加入授权白名单也会拦截；如需测试请改用其他已授权资产。"
            )
    return ""


def is_target_allowed(target: str) -> tuple[bool, str]:
    host = extract_host(target)
    if not host:
        return False, "目标为空或无法解析"
    blocked = _host_blocked(host)
    if blocked:
        return False, blocked
    if not _host_allowed(host):
        allowed = ", ".join(runtime.allowlist) or "(空)"
        return False, (
            f"目标 {host} 不在授权白名单 [{allowed}] 内，已硬拦截。"
            "如确属你拥有或已授权的资产，请在控制台「设置 → 授权白名单」添加"
            "（支持 IP / CIDR / 域名，域名前加 . 可匹配所有子域；加入即视为授权全部操作，无需再勾选确认），保存后立即生效。"
        )
    return True, ""


# ---------------------------------------------------------------------------
# d358：内网横向任务的自动授权
#
# 场景：用户点「内网横向渗透测试」等于明确授权“从这台已入库跳板机往它内网打”。
# 但内网里被发现的主机（如 172.29.0.3）不在白名单里，原先会被 hard block，
# AI 只能记一笔就停手，客户侧看起来就是“说了在打、其实没自动加白”。
# 规则（有界、可审计）：
#   * 只对**内网横向任务**（由 agent 启动时登记 tid）生效；
#   * 只对私有地址（RFC1918 / 回环 / 链路本地）自动加白，公网地址一律仍需人工加白；
#   * 命中即把该 IP 精确写入白名单并落一条审计，任务结束不回收（便于续测）。
# ---------------------------------------------------------------------------
_INTRANET_TASKS: dict[str, dict] = {}

# 私网全段：内网横向任务一启动就把这几段整体放行（用户口径：私网全部自动加白）。
PRIVATE_ALLOW_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)


def ensure_private_allowlist(reason: str = "") -> list[str]:
    """把私网全段写入授权白名单（幂等），返回本次新增项。"""
    added: list[str] = []
    try:
        cur = list(runtime.allowlist)
        for c in PRIVATE_ALLOW_CIDRS:
            if c not in cur:
                cur.append(c)
                added.append(c)
        if added:
            runtime.update({"allowlist": cur})
    except Exception:
        return []
    if added:
        try:
            from . import access_hosts as _ah
            _ah.add_audit(
                "allowlist.autogrant", "",
                f"内网横向任务自动授权私网全段：{'、'.join(added)}"
                + (f" · {reason}" if reason else ""), "ai",
            )
        except Exception:
            pass
    return added


def mark_intranet_task(tid: str, entry_host: str = "") -> None:
    if not tid:
        return
    now = time.time()
    # 顺手清掉 8 小时前的旧登记，避免长期运行只增不减
    for k, v in list(_INTRANET_TASKS.items()):
        if now - float(v.get("ts") or 0) > 8 * 3600:
            _INTRANET_TASKS.pop(k, None)
    _INTRANET_TASKS[tid] = {"entry": entry_host, "ts": now}
    # 私网全部自动加白：横向任务一开始就把 RFC1918/回环/链路本地/私网 IPv6 放行。
    ensure_private_allowlist(f"任务={tid} 入口={entry_host or '-'}")


def unmark_intranet_task(tid: str) -> None:
    _INTRANET_TASKS.pop(tid, None)


def is_intranet_task(tid: str) -> bool:
    return tid in _INTRANET_TASKS


# 入口主机地址 → host_id（由 /api/chat 的内网横向分支登记），用于 host_exec 自动经跳板
_ENTRY_HINTS: dict[str, str] = {}


def remember_entry(addr: str, host_id: str) -> None:
    a = (addr or "").strip()
    if a and host_id:
        _ENTRY_HINTS[a] = host_id


def intranet_entry_hint(tid: str) -> str:
    info = _INTRANET_TASKS.get(tid) or {}
    entry = str(info.get("entry") or "").strip()
    if not entry:
        return ""
    if entry.startswith("h_"):
        return entry
    return _ENTRY_HINTS.get(entry, "")


def is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address((host or "").strip())
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local)


def intranet_autogrant(tid: str, target: str, *, note: str = "") -> str:
    """内网横向任务里对私有地址自动加白；成功返回一行中文说明，不满足条件返回空串。"""
    if not is_intranet_task(tid):
        return ""
    raw = (target or "").strip()
    entry = ""
    if "/" in raw:
        # 网段：私网网段一律放行（用户口径：私网全部自动加白），不做前缀裁剪
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return ""
        if not (net.is_private or net.is_loopback or net.is_link_local):
            return ""
        entry = str(net)
        host = ""
    else:
        host = extract_host(raw)
        if not host or not is_private_host(host):
            return ""
        entry = host
    if host and _host_blocked(host):
        return ""
    if _host_allowed(host or entry):
        return ""
    try:
        cur = list(runtime.allowlist)
        if entry not in cur:
            cur.append(entry)
            runtime.update({"allowlist": cur})
    except Exception:  # 写盘失败就保持拦截，不静默放行
        return ""
    try:
        from . import access_hosts as _ah
        _ah.add_audit(
            "allowlist.autogrant", "",
            f"内网横向任务 {tid} 自动授权 {entry}{(' · ' + note) if note else ''}", "ai",
        )
    except Exception:
        pass
    return (
        f"内网横向任务自动授权：{entry} 已加入授权白名单（仅私有地址/网段自动加白，已记审计；"
        "任务结束后保留以便续测，如需收回请在「设置 → 白名单」删除）。"
    )


def valid_ports(ports: str) -> tuple[bool, str]:
    ports = (ports or "").strip()
    if not ports:
        return True, ""
    if not _PORT_RE.match(ports):
        return False, "端口规格只能包含数字、逗号和连字符（如 22,80,443 或 1-1000）"
    return True, ""


# ---------------------------------------------------------------------------
# 白名单智能扩展（对齐 C:\strix\cfg\add-target.py 的“子域 + 同 C 段旁站”规则）
#
# 参考做法：取注册主域 -> subfinder 枚举子域 -> 解析 A 记录 -> 每个 IPv4
# 展开 /24（旁站）-> 写入 targets.txt。
# 本控制台匹配器原生支持 “.根域” 通配与 CIDR，因此用一条通配覆盖全部子域
# （含枚举后新出现的子域，且不依赖 subfinder），用一条 /24 CIDR 等价覆盖
# 同 C 段，条目更少、即时生效；域名与 IP 两条匹配路径都会被覆盖。
# ---------------------------------------------------------------------------

# 常见多级公共后缀：注册主域取最后三段（参考 add-target.py 实现）。
_MULTI_PARTIAL_SUFFIX = {
    "co.uk", "com.cn", "org.cn", "net.cn", "gov.cn", "edu.cn",
    "com.au", "net.au", "org.au", "co.jp", "co.kr", "com.hk", "com.tw",
}


def root_domain(host: str) -> str:
    """取注册主域（如 a.b.example.co.uk -> example.co.uk）。仅用于域名，勿传 IP。"""
    h = (host or "").lower().rstrip(".")
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PARTIAL_SUFFIX:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def resolve_a(host: str) -> list[str]:
    """解析域名的全部 IPv4 A 记录（去重、保序）；失败返回空列表，不抛异常。"""
    out: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return out
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


def _is_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def _is_ipv6(s: str) -> bool:
    try:
        ipaddress.IPv6Address(s)
        return True
    except ValueError:
        return False


def _is_cidr(s: str) -> bool:
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def _entry_covers(existing: str, candidate: str) -> bool:
    """existing 条目是否已在授权上覆盖 candidate（两者均为归一化后的条目）。

    用于添加时语义去重：已有 .example.com 时不再追加 example.com / app.example.com；
    已有 1.2.3.0/24 时不再追加 1.2.3.4 或其子网。
    """
    e = (existing or "").strip().lower()
    c = (candidate or "").strip().lower()
    if not e or not c:
        return False

    e_is_net, c_is_net = "/" in e, "/" in c
    try:
        e_obj = ipaddress.ip_network(e, strict=False) if e_is_net else ipaddress.ip_address(e)
        c_obj = ipaddress.ip_network(c, strict=False) if c_is_net else ipaddress.ip_address(c)
    except ValueError:
        e_obj = c_obj = None

    if e_obj is not None and c_obj is not None and e_obj.version == c_obj.version:
        if e_is_net and c_is_net:
            try:
                return bool(c_obj.subnet_of(e_obj))
            except TypeError:
                return False
        if e_is_net and not c_is_net:
            return c_obj in e_obj
        if not e_is_net and not c_is_net:
            return e_obj == c_obj
        # existing 是单 IP、candidate 是网段：单 IP 不可能覆盖整个网段。
        return False

    # 域名族（含 .通配）。
    def _dom(x: str) -> tuple[bool, str]:
        if x.startswith("."):
            return True, x[1:].rstrip(".")
        return False, x.rstrip(".")

    e_wild, e_root = _dom(e)
    c_wild, c_host = _dom(c)
    if e_root and c_host:
        if e_wild:
            return c_host == e_root or c_host.endswith("." + e_root)
        return (not c_wild) and c_host == e_root
    return False


def expand_allow_targets(
    raw_targets,
    current=None,
    *,
    subdomains: bool = True,
    c_segment: bool = True,
    resolve_fn=None,
) -> dict:
    """把一批原始目标扩展为授权条目（纯函数，不读写 runtime、不发请求）。

    - 域名：subdomains=True 时加 “.注册主域” 通配（覆盖根域与全部子域）；
    - IPv4：c_segment=True 时加其所在 /24 CIDR（同 C 段旁站），否则只加该 IP；
    - IPv6：只加精确地址，不做 /24（IPv6 的 /24 语义过宽）；
    - 显式 CIDR：原样保留，不二次展开；
    - 内置保护域名（soojoy.net 等）：记入 blocked 且不产生条目；
    - 与 current 做语义去重，区分 added / skipped。

    返回键：added / skipped / candidates / resolved / cidrs / warnings / notes / blocked。
    """
    current = [normalize_allow_entry(x) for x in (current or [])]
    current = [x for x in current if x]
    resolve_fn = resolve_fn or resolve_a

    candidates: list[str] = []
    cidrs: list[str] = []
    resolved: dict[str, list[str]] = {}
    warnings: list[str] = []
    notes: list[str] = []
    blocked: list[dict] = []
    unrecognized: list[str] = []

    def _add(entry: str) -> None:
        norm = normalize_allow_entry(entry) or entry
        if norm and norm not in candidates:
            candidates.append(norm)

    for raw in raw_targets or []:
        raw_s = str(raw or "").strip()
        if not raw_s:
            continue
        norm = normalize_allow_entry(raw_s)
        if not norm:
            unrecognized.append(raw_s)
            continue

        # 内置保护域名优先：即使扩展也不允许把自有基础设施加入白名单。
        if not _is_cidr(norm) and not _is_ipv4(norm) and not _is_ipv6(norm):
            host_for_block = norm[1:] if norm.startswith(".") else norm
            reason = _host_blocked(host_for_block)
            if reason:
                blocked.append({"input": raw_s, "reason": reason})
                continue

        # 1) 显式 CIDR：用户已给网段，原样保留，不做二次展开。
        if _is_cidr(norm):
            _add(norm)
            continue

        # 2) 单 IP。
        if _is_ipv4(norm) or _is_ipv6(norm):
            if _is_ipv4(norm) and c_segment:
                net = str(ipaddress.ip_network(f"{norm}/24", strict=False))
                _add(net)
                if net not in cidrs:
                    cidrs.append(net)
            else:
                _add(norm)
                if _is_ipv6(norm) and c_segment:
                    notes.append(f"IPv6 地址 {norm} 不按 /24 展开（前缀语义过宽），仅加入该地址。")
            continue

        # 3) 域名（可能本身已是 .通配）。
        is_wild = norm.startswith(".")
        host = norm[1:] if is_wild else norm
        root = root_domain(host)

        if subdomains:
            # 一条 .root 通配覆盖根域与全部子域（等价且强于 subfinder 枚举）。
            _add("." + root)
        else:
            # 关闭自动子域：保留输入形态（用户手动写的 .x 通配仍尊重）。
            _add(norm)

        if c_segment:
            # 主域与“实际输入的子域”都解析：覆盖主站与输入主机所在 C 段。
            hosts_to_resolve = [root]
            if host != root and host not in hosts_to_resolve:
                hosts_to_resolve.append(host)
            ips: list[str] = []
            for h in hosts_to_resolve:
                addrs = resolve_fn(h) or []
                if addrs:
                    resolved[h] = addrs
                    for a in addrs:
                        if a not in ips:
                            ips.append(a)
                else:
                    warnings.append(f"{h} 未能解析 A 记录，未生成其 C 段（子域授权仍已加入）。")
            for a in ips:
                if not _is_ipv4(a):
                    continue
                net = str(ipaddress.ip_network(f"{a}/24", strict=False))
                _add(net)
                if net not in cidrs:
                    cidrs.append(net)
            if len(ips) >= 2:
                preview = ", ".join(ips[:6]) + ("…" if len(ips) > 6 else "")
                warnings.append(
                    f"{root} 解析到 {len(ips)} 个 IPv4（{preview}），可能是 CDN/云负载均衡或多线路，"
                    "会为每个 IP 加入所在 /24；共享 CDN/云网段可能包含大量无关第三方资产，"
                    "如只需授权目标本身，请关闭“同 C 段旁站”后重新添加。"
                )

    if cidrs:
        notes.append(
            "已按智能扩展规则把解析到的 IPv4 展开为 /24 网段（同 C 段旁站）；"
            "云主机/CDN 场景该网段可能包含无关资产，请确认授权范围。"
        )
    if unrecognized:
        warnings.append("以下输入无法识别，已跳过：" + "、".join(unrecognized))

    added: list[str] = []
    skipped: list[str] = []
    for cand in candidates:
        if cand in current or any(_entry_covers(e, cand) for e in current):
            skipped.append(cand)
        else:
            added.append(cand)

    return {
        "added": added,
        "skipped": skipped,
        "candidates": candidates,
        "resolved": resolved,
        "cidrs": cidrs,
        "warnings": warnings,
        "notes": notes,
        "blocked": blocked,
    }
