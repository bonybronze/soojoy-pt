"""安全护栏：授权目标白名单 + 危险命令拦截 + 端口规格校验。

P0 边界：
- 结构化扫描工具（run_nmap 等）的 target 必须过白名单，硬拦截；
- run_shell / 直连终端做破坏性命令正则拦截 + 全量 JSONL 审计；
- 命令内的软件源/包管理主机不做目标提取，避免误拦 apt 安装。
"""
import ipaddress
import re
import socket
from urllib.parse import urlparse

from . import config
from .runtime_settings import runtime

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
    m = re.match(r"^\[([^\]]+)\]", t)
    if m:
        return m.group(1).lower()
    if t.count(":") >= 2:
        return t.split("/")[0].lower()
    return t.split("/")[0].split(":")[0].lower()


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

    if "/" in s and _CIDR_RE.match(s):
        try:
            return str(ipaddress.ip_network(s, strict=False))
        except ValueError:
            return ""

    if "://" in s:
        try:
            s = urlparse(s).hostname or ""
        except ValueError:
            s = ""
    else:
        m = re.match(r"^\[([^\]]+)\](?::\d+)?$", s)
        if m:
            s = m.group(1)
        else:
            s = s.split("@")[-1]
            s = re.split(r"[/?#]", s, 1)[0]
            if s.count(":") == 1:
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

        if "/" in item:
            continue
        if item.startswith("."):
            root = item[1:]
            if host == root or host.endswith("." + root):
                return True
        elif host == item:
            return True
    return False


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


def valid_ports(ports: str) -> tuple[bool, str]:
    ports = (ports or "").strip()
    if not ports:
        return True, ""
    if not _PORT_RE.match(ports):
        return False, "端口规格只能包含数字、逗号和连字符（如 22,80,443 或 1-1000）"
    return True, ""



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
        return False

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

        if not _is_cidr(norm) and not _is_ipv4(norm) and not _is_ipv6(norm):
            host_for_block = norm[1:] if norm.startswith(".") else norm
            reason = _host_blocked(host_for_block)
            if reason:
                blocked.append({"input": raw_s, "reason": reason})
                continue

        if _is_cidr(norm):
            _add(norm)
            continue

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

        is_wild = norm.startswith(".")
        host = norm[1:] if is_wild else norm
        root = root_domain(host)

        if subdomains:
            _add("." + root)
        else:
            _add(norm)

        if c_segment:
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
