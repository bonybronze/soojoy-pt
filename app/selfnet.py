from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from . import config

_LOOPBACK_NAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}

_CONN_FAIL_RE = re.compile(
    r"failed to connect|connection refused|could not connect|connection timed out|"
    r"timed out|couldn'?t resolve host|name or service not known|no route to host|"
    r"网络不可达|连接被拒绝|连接超时|无法连接",
    re.I,
)

_OPEN_PORT_RE = re.compile(r"\b\d{1,5}/tcp\s+open\b", re.I)

_HTTP_PROBE_RE = re.compile(r"\b(curl|wget)\b", re.I)
_LOOPBACK_HOST_RE = re.compile(
    r"(?:https?://)?(?:\[::1\]|127(?:\.\d{1,3}){3}|localhost)(?::(\d+))?",
    re.I,
)

def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return False
    if h in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def split_host_port(target: str) -> tuple[str, int | None]:

    t = (target or "").strip()
    if not t:
        return "", None

    if "://" in t:
        try:
            u = urlparse(t)
            return (u.hostname or "").lower().rstrip("."), u.port
        except ValueError:
            pass

    m = re.match(r"^\[([^\]]+)\](?::(\d+))?(?:[/?#].*)?$", t)
    if m:
        return m.group(1).lower(), int(m.group(2)) if m.group(2) else None

    if t.count(":") >= 2:
        return t.split("/", 1)[0].lower().rstrip("."), None

    head = re.split(r"[/?#]", t, 1)[0]
    if ":" in head:
        host, _, p = head.rpartition(":")
        host = host.lower().rstrip(".")
        if p.isdigit():
            return host, int(p)
        return host, None
    return head.lower().rstrip("."), None

def _map_port_token(tok: str, web_port: int, orch_port: int) -> str:

    tok = tok.strip()
    if not tok:
        return tok
    if "-" in tok:
        a, _, b = tok.partition("-")
        a, b = a.strip(), b.strip()

        if a.isdigit() and b.isdigit() and a == b and int(a) == web_port:
            return str(orch_port)
        return tok
    if tok.isdigit() and int(tok) == web_port:
        return str(orch_port)
    return tok

def _ports_mentions_console(spec: str, web_port: int, orch_port: int) -> bool:

    for tok in (spec or "").split(","):
        t = tok.strip()
        if not t:
            continue
        if "-" in t:
            a, _, b = t.partition("-")
            a, b = a.strip(), b.strip()
            if a.isdigit() and b.isdigit() and a == b and int(a) in (web_port, orch_port):
                return True
            continue
        if t.isdigit() and int(t) in (web_port, orch_port):
            return True
    return False

def adapt_nmap_target(target: str, ports: str = "") -> dict:

    raw_target = (target or "").strip()
    raw_ports = (ports or "").strip()
    try:
        web_port = int(config.settings.web_port)
        orch_port = int(config.settings.self_orch_port)
        orch_host = (config.settings.self_orch_host or "orchestrator").strip() or "orchestrator"

        host, target_port = split_host_port(raw_target)
        if not host or not is_loopback_host(host):
            return {"changed": False, "exec_host": raw_target,
                    "exec_ports": raw_ports or None, "note": ""}

        if raw_ports:
            spec = raw_ports
        elif target_port:
            spec = str(target_port)
        else:
            spec = ""

        console_in_target = target_port in (web_port, orch_port)
        console_in_ports = bool(spec) and _ports_mentions_console(spec, web_port, orch_port)

        if not (console_in_target or console_in_ports):
            return {"changed": False, "exec_host": raw_target,
                    "exec_ports": spec or None, "note": ""}

        if spec:
            mapped = ",".join(_map_port_token(t, web_port, orch_port)
                              for t in spec.split(","))
            mapped = mapped.strip(",")
        else:
            mapped = str(orch_port)

        seen: set[str] = set()
        uniq: list[str] = []
        for t in mapped.split(","):
            t = t.strip()
            if t and t not in seen:
                seen.add(t)
                uniq.append(t)
        mapped = ",".join(uniq)

        port_desc = mapped or "常用端口"
        note = (
            f"[自检适配] 扫描器运行在独立的 Kali 容器，命令里的 {host} 指向 Kali 自身，"
            f"浏览器访问的宿主端口 {web_port} 在 Kali 内不可达；已把对控制台自身的本次扫描"
            f"透明路由到容器内网 {orch_host}:{orch_port}（同一控制台后端），"
            f"实际扫描 {orch_host}:{port_desc}；任务目标与客户报告仍记录为 {raw_target}。"
        )
        return {"changed": True, "exec_host": orch_host,
                "exec_ports": mapped or None, "note": note}
    except Exception:
        return {"changed": False, "exec_host": raw_target,
                "exec_ports": raw_ports or None, "note": ""}

def empty_loopback_hint(raw_target: str, output: str) -> str:

    try:
        host, _port = split_host_port(raw_target)
        if not host or not is_loopback_host(host):
            return ""
        if _OPEN_PORT_RE.search(output or ""):
            return ""
        web_port = int(config.settings.web_port)
        orch_port = int(config.settings.self_orch_port)
        orch_host = (config.settings.self_orch_host or "orchestrator").strip() or "orchestrator"
        return (
            f"[网络诊断] 未在 {host} 上发现开放端口。扫描器位于独立 Kali 容器，"
            f"其 loopback 是 Kali 自身，不是运行控制台的主机：浏览器访问的 "
            f"127.0.0.1:{web_port} 是宿主映射口，Kali 容器经网关也无法访问该 loopback 绑定端口。"
            f"若要扫描控制台后端，请改用容器内网地址 {orch_host}:{orch_port}（同 compose 网络已验证可达）；"
            f"若要扫描宿主机上的其他服务，需让该服务监听 0.0.0.0 或把端口发布到 Docker 网桥，"
            f"再用宿主网关 / host.docker.internal 访问。"
        )
    except Exception:
        return ""

def shell_self_hint(command: str, rc: int | None, output: str) -> str:

    try:
        cmd = command or ""
        if not _HTTP_PROBE_RE.search(cmd):
            return ""
        m = _LOOPBACK_HOST_RE.search(cmd)
        if not m:
            return ""
        port = int(m.group(1)) if m.group(1) else None
        web_port = int(config.settings.web_port)
        orch_port = int(config.settings.self_orch_port)
        if port not in (None, web_port, orch_port):
            return ""
        text = output or ""
        failed = (not text.strip()) or bool(_CONN_FAIL_RE.search(text))
        if not failed or "[网络诊断]" in text:
            return ""
        orch_host = (config.settings.self_orch_host or "orchestrator").strip() or "orchestrator"
        return (
            "[网络诊断] 该请求没有拿到响应（常见为连接被拒绝；curl -s 会静默错误，"
            "管道后的 head 也会掩盖 curl 的退出码）。扫描在独立 Kali 容器内执行，"
            f"127.0.0.1 指向 Kali 自身；控制台后端请改用 http://{orch_host}:{orch_port}/ ，"
            f"例如：curl -sS -i -m 5 http://{orch_host}:{orch_port}/ | head -40"
        )
    except Exception:
        return ""
