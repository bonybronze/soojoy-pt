import ipaddress
import os
import re
import socket
import time
from pathlib import Path
from urllib.parse import urlparse

from . import config
from .runtime_settings import runtime

_DANGER_PATTERNS = [
    (re.compile(r"\brm\s+-[a-z]*(?:r[a-z]*f?|f[a-z]*r)\s+(?:/|~|\*|/\*)(?=[\s;&|)`'\"\n]|$)", re.I), "禁止递归强制删除根目录/家目录"),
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

_CTRL_STRICT_RE = re.compile(r"\b(eval|bash\s+-c|sh\s+-c|zsh\s+-c|source\s+/dev)\b", re.I)

def _data_context(command: str, m: re.Match) -> bool:

    s = m.start()
    prev = command[s - 1] if s else ""
    if prev and prev in "/.-_=:@%":
        return True
    if command.count("'", 0, s) % 2 == 1:
        return True
    return command.count('"', 0, s) % 2 == 1

def check_command(command: str) -> tuple[bool, str]:

    if not config.settings.block_dangerous:
        return True, ""
    cmd = command or ""
    strict = bool(_CTRL_STRICT_RE.search(cmd))
    for pattern, reason in _DANGER_PATTERNS:
        for m in pattern.finditer(cmd):
            if not strict and _data_context(cmd, m):
                continue
            return False, reason
    return True, ""

def extract_host(target: str) -> str:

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

def _self_guard_off() -> bool:

    v = (os.getenv("PT_ALLOW_SELF") or "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    try:
        return (Path(config.settings.data_dir) / ".allow-self").is_file()
    except Exception:
        return False

def _host_blocked(host: str) -> str:

    h = (host or "").lower().rstrip(".")
    if not h:
        return ""
    if _self_guard_off():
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

_INTRANET_TASKS: dict[str, dict] = {}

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

    for k, v in list(_INTRANET_TASKS.items()):
        if now - float(v.get("ts") or 0) > 8 * 3600:
            _INTRANET_TASKS.pop(k, None)
    _INTRANET_TASKS[tid] = {"entry": entry_host, "ts": now}

    ensure_private_allowlist(f"任务={tid} 入口={entry_host or '-'}")

def unmark_intranet_task(tid: str) -> None:
    _INTRANET_TASKS.pop(tid, None)

def is_intranet_task(tid: str) -> bool:
    return tid in _INTRANET_TASKS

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

    if not is_intranet_task(tid):
        return ""
    raw = (target or "").strip()
    entry = ""
    if "/" in raw:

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
    except Exception:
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

_MULTI_PARTIAL_SUFFIX = {
    "co.uk", "com.cn", "org.cn", "net.cn", "gov.cn", "edu.cn",
    "com.au", "net.au", "org.au", "co.jp", "co.kr", "com.hk", "com.tw",
}

def root_domain(host: str) -> str:

    h = (host or "").lower().rstrip(".")
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PARTIAL_SUFFIX:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h

def resolve_a(host: str) -> list[str]:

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
