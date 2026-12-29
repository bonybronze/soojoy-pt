"""容器化部署下“扫描控制台自身”的地址适配与空结果诊断。

为什么需要：
- run_nmap / run_shell 实际在独立的 kali 容器内执行（kali.py 经 SSH 连 kali:22）；
- 控制台后端 orchestrator 是另一个容器，浏览器/向导里的默认地址
  http://127.0.0.1:8090 是发布在【宿主 loopback】上的端口（docker-compose 固定
  127.0.0.1:8090->8000），在 kali 容器的 loopback 上并不存在；经 docker 网关访问
  宿主 loopback 绑定口同样会被拒绝；
- 同 compose 网络内，kali 可用服务名 orchestrator 直接访问后端 8000 端口。

安全边界：
- 适配只在 guard 用【用户原始目标】通过白名单之后进行，不绕过、不替代白名单；
- 仅当目标是 loopback 且端口指向控制台（宿主 WEB_PORT 或容器 ORCH_PORT）时，
  才把实际执行地址路由到 orchestrator；扫描 kali 自身其他端口、或任何外部目标，
  一律原样执行；
- 适配只改变 kali 内实际执行的主机/端口，任务目标、事件与客户报告仍保留用户
  输入的原始地址；适配过程通过工具输出/事件透明告知并随事件流留痕。
"""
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

# 连接失败的常见英文/中文特征（curl/nmap/ssh 等）。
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
    """从 URL / host:port / [ipv6]:port 提取 (host, port)；无法解析端口时 port=None。

    与 guard.extract_host 不同，这里额外保留端口；host 统一小写、去括号与尾点。
    """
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

    # 裸 IPv6（含多个冒号且无括号）无法可靠区分 host 与端口，按无端口处理；
    # 端口应由 run_nmap 的 ports 参数传入。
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
    """把单个端口项里的宿主控制台端口映射为容器端口；真实范围不平移。"""
    tok = tok.strip()
    if not tok:
        return tok
    if "-" in tok:
        a, _, b = tok.partition("-")
        a, b = a.strip(), b.strip()
        # 仅 a==b 的单端口范围（如 8090-8090）等价于单端口，可映射。
        if a.isdigit() and b.isdigit() and a == b and int(a) == web_port:
            return str(orch_port)
        return tok
    if tok.isdigit() and int(tok) == web_port:
        return str(orch_port)
    return tok


def _ports_mentions_console(spec: str, web_port: int, orch_port: int) -> bool:
    """显式端口规格里是否有精确单端口命中控制台端口（大范围 1-1000 不算）。"""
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
    """把“扫描控制台自身 loopback 端口”的目标适配为 kali 可达的容器内网地址。

    返回：
      changed    是否发生适配；
      exec_host  实际传给 nmap 的主机（未适配时为原始 target）；
      exec_ports 实际端口规格（None 表示不传 -p，用 nmap 默认常用端口）；
      note       给前端/AI 的透明说明（空串表示无适配）。
    任何异常都退化为“不改写”，绝不因适配问题阻断扫描。
    """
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

        # 最终端口规格：显式 ports 参数优先；否则用 target URL/host:port 内端口。
        if raw_ports:
            spec = raw_ports
        elif target_port:
            spec = str(target_port)
        else:
            spec = ""

        console_in_target = target_port in (web_port, orch_port)
        console_in_ports = bool(spec) and _ports_mentions_console(spec, web_port, orch_port)

        # 不能确定是控制台端口时（如扫 kali 自身 22、或未指定端口的常用端口扫描），
        # 不改写主机，避免把“扫 kali 自身服务”误路由到 orchestrator。
        if not (console_in_target or console_in_ports):
            return {"changed": False, "exec_host": raw_target,
                    "exec_ports": spec or None, "note": ""}

        if spec:
            mapped = ",".join(_map_port_token(t, web_port, orch_port)
                              for t in spec.split(","))
            mapped = mapped.strip(",")
        else:
            mapped = str(orch_port)

        # 去重保序（如 8090,8000 映射后出现两个 8000）。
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
    """loopback 目标 nmap 未发现任何 open 端口时，给出容器网络诊断。"""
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
    """curl/wget 探测 loopback 控制台端口但失败/无输出时的兜底提示（只追加文本，不改命令）。"""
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
