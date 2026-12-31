"""网络代理 / 全局出口管理（d348）。

能力：
- 统一管理 orchestrator 进程的出口：通过 ``HTTP_PROXY/HTTPS_PROXY/ALL_PROXY``
  环境变量，让之后新建的 httpx / openai(基于 httpx) / requests / urllib 客户端
  默认走代理（httpx ``trust_env=True``、openai 默认同样读取环境变量）。
- 手动代理（HTTP/HTTPS/SOCKS5，可带账号密码）与免费代理源：拉取 -> 并发校验
  （经候选代理请求 IP 回显）-> 按延迟排序 -> 一键选用 / 自动选最快。
- 出口 IP 双检：始终用“显式直连、不读环境变量”的客户端取真实 IP，再用候选/当前
  代理取出口 IP；两者相同即判定代理未生效，避免“以为走了代理其实没走”。
- 故障策略（用户已确认）：
  * 默认 fail-open：代理失效自动回退真实出口并在前端红色告警，可用性优先；
  * ``strict=True`` 严格防泄露（kill-switch）：代理失效时把出口指向黑洞，
    代理断即断网，绝不回退真实 IP，同时尝试切换到其它可用候选。
- 免费源定时刷新、自动选优、故障切换。
- 对 kali 容器：``kali_env_prefix()`` 给 SSH 执行的命令注入代理环境变量；
  ``wrap_command()`` 对 nmap 做 ``-sT`` 降级（原始 SYN/ICMP/UDP 包无法走 HTTP/SOCKS
  代理），并可选经 proxychains-ng 包装 TCP 工具。

技术边界（需在 UI 如实告知）：
- HTTP/SOCKS5 只能转发 TCP 连接；nmap 的 SYN/ICMP/UDP 原始扫描、ping 等无代理通道，
  需 proxychains(仅 TCP connect) 或 VPN/透明网关（WireGuard 等）才能隐藏。
- 免费公开代理存活率低、延迟高、可能篡改/窃取明文流量，禁止在免费代理上发送
  登录密码、API Key、客户数据等敏感凭据。
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import shlex
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import APIRouter, Body

from .runtime_settings import DATA_DIR

PROXY_PATH = DATA_DIR / "proxy.json"

# 内网 / 本机旁路：代理只用于访问公网，容器间 SSH（kali）与本地服务绝不走代理。
BYPASS = (
    "localhost,127.0.0.1,::1,kali,"
    "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,"
    ".local,.internal,"
    # 自有站点（OTA 更新 / 安装上报 / 反馈）永远直连，避免失效免费代理把更新通道打死
    ".soojoy.net,soojoy.net"
)
_PROXY_ENV_KEYS = [
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
]
# strict 模式下的“黑洞代理”：连接本机丢弃端口，快速失败，杜绝直连泄露。
BLACKHOLE_URL = "http://127.0.0.1:9"

# IP 回显源：顺序尝试，任一成功即可。json 与纯文本两种解析。
IP_ECHO: list[tuple[str, str, str]] = [
    # 国内源优先：国内网络直连或经代理都更稳；海外源作为海外节点/代理出口时的补充
    ("3322", "http://ip.3322.net/", "text"),
    ("baidubce", "https://qifu-api.baidubce.com/ip/local/geo/v1/district", "json"),
    ("ipip", "https://myip.ipip.net/", "text"),
    ("ipify", "https://api.ipify.org?format=json", "json"),
    ("icanhazip", "https://icanhazip.com", "text"),
    ("ip.sb", "https://api.ip.sb/ip", "text"),
    ("ifconfig.me", "https://ifconfig.me/ip", "text"),
    ("ip-api", "http://ip-api.com/json/?fields=query,country,isp,org", "json"),
]

# 免费代理源：每项 (URL, 协议)。均为纯文本 ip:port（或 ip:port,country,...）。
# 国内网络访问 GitHub raw 可能失败，故同时给出 proxyscrape / proxy-list.download
# 与若干 GitHub 镜像；用户也可在“自定义源”里粘贴自己的订阅地址。
FREE_SOURCES: list[tuple[str, str]] = [
    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all", "http"),
    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all", "socks5"),
    ("https://www.proxy-list.download/api/v1/get?type=http", "http"),
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt", "http"),
    ("https://ghproxy.net/https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
    ("https://gh-proxy.com/https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
]

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_PKG_MGR_RE = re.compile(
    r"^\s*(?:sudo\s+|env\s+[A-Za-z_]+=\S+\s+)*"
    r"(apt-get|apt|dpkg|pip3?|conda|yum|dnf|apk|brew|npm|pnpm|yarn)\b"
)
_NMAP_RE = re.compile(r"(?<![\w-])nmap\b")
_NMAP_SCAN_TYPE_RE = re.compile(r"(?<![\w-])-s[STU]\b")
_NMAP_PN_RE = re.compile(r"(?<![\w-])-Pn\b")

DEFAULT_CFG: dict[str, Any] = {
    # direct=真实出口；proxy=按所选代理出网（strict 决定失效时断网还是回退）。
    "mode": "direct",
    "strict": False,
    # manual=使用手动代理；free=使用免费源选中的代理。
    "source": "manual",
    "manual": {
        "scheme": "http",          # http | https | socks5
        "host": "",
        "port": 8080,
        "username": "",
        "password": "",
    },
    "free": {
        "enabled": True,
        # 20261231：默认不后台定时扫描免费代理（旧默认 True 会在直连模式下自动抓取并自动选用，
        # 等于“装完就默认开代理”）。用户在代理页显式开启免费代理 + proxy 模式后才会自动刷新。
        "auto_refresh": False,
        "interval_min": 30,
        "timeout_s": 6,
        "concurrency": 24,
        "max_candidates": 120,
        "auto_select": True,
        "custom_sources": [],
    },
    # free 源当前选中项；manual 始终由 manual 段实时构建，不在此存密码。
    "selected": {"kind": "", "url": "", "label": ""},
    # kali 容器命令注入代理环境变量；nmap 自动降级 -sT（配合 proxychains 才走代理）。
    "kali_inject": True,
    "proxychains": False,
    "nmap_tcp_fallback": True,
    "check_interval_s": 120,
    "updated_at": 0.0,
}


def _valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def _safe_err(e: Any) -> str:
    """异常信息可能含代理 URL 里的账号密码，统一脱敏。"""
    msg = f"{type(e).__name__}: {e}"
    try:
        parts = urlsplit(msg)
        if parts.username or parts.password:
            msg = msg.replace(parts.netloc, _mask_netloc(parts.netloc))
    except Exception:
        pass
    # 兜底：把任何 userinfo:pass@ 替换掉。
    msg = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@", r"\1***:***@", msg)
    return msg[:300]


def _mask_netloc(netloc: str) -> str:
    if "@" in netloc:
        host = netloc.rsplit("@", 1)[-1]
        return "***:***@" + host
    return netloc


def mask_url(url: str) -> str:
    if not url:
        return ""
    try:
        p = urlsplit(url)
        if p.username or p.password:
            return f"{p.scheme}://***:***@{p.hostname or ''}" + (f":{p.port}" if p.port else "") + (p.path or "")
    except Exception:
        pass
    return url


def build_url(scheme: str, host: str, port: Any, username: str = "", password: str = "") -> str:
    scheme = (scheme or "http").lower().strip()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        scheme = "http"
    host = (host or "").strip()
    if not host:
        raise ValueError("代理主机不能为空")
    if ":" in host and not host.startswith("["):  # IPv6
        host = f"[{host}]"
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        raise ValueError("代理端口必须是数字")
    if not (1 <= port_i <= 65535):
        raise ValueError("代理端口范围 1-65535")
    from urllib.parse import quote

    userinfo = ""
    if username:
        userinfo = quote(username, safe="")
        if password:
            userinfo += ":" + quote(password, safe="")
        userinfo += "@"
    return f"{scheme}://{userinfo}{host}:{port_i}"


def split_url(url: str) -> dict[str, Any]:
    p = urlsplit(url)
    return {
        "scheme": (p.scheme or "http").lower(),
        "host": p.hostname or "",
        "port": p.port or 0,
        "username": p.username or "",
        "password": p.password or "",
    }


def _socks5h(url: str) -> str:
    """SOCKS5 让代理解析 DNS（socks5h），避免本地 DNS 泄露。"""
    if url.startswith("socks5://"):
        return "socks5h://" + url[len("socks5://"):]
    return url


async def fetch_ip_via(proxy_url: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """经指定代理（proxy_url=None 且 trust_env=False = 强制直连）取出口 IP。

    显式 trust_env=False 是为了：检测“代理出口”时不会被进程当前环境变量二次劫持，
    代理连不上就如实报错，而不是偷偷回退直连造成误判。
    """
    started = time.perf_counter()
    last_err = "所有 IP 回显源均失败"
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        trust_env=False,
        proxy=proxy_url or None,
        headers={
            "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
            "Accept": "text/plain,application/json,text/html,*/*",
        },
    ) as cli:
        for name, url, kind in IP_ECHO:
            try:
                r = await cli.get(url)
                if r.status_code != 200:
                    last_err = f"{name} 返回 HTTP {r.status_code}"
                    continue
                text = r.text.strip()
                ip = country = isp = ""
                if kind == "json":
                    try:
                        j = r.json()
                        ip = str(j.get("ip") or j.get("query") or "")
                        if not ip and isinstance(j.get("data"), dict):
                            ip = str(j["data"].get("ip") or j["data"].get("address") or "")
                        country = str(j.get("country") or "")
                        isp = str(j.get("isp") or j.get("org") or "")
                    except Exception:
                        pass
                    if not ip:
                        m = _IPV4_RE.search(text) or _IPV6_RE.search(text)
                        ip = m.group(0) if m else ""
                else:
                    m = _IPV4_RE.search(text) or _IPV6_RE.search(text)
                    ip = m.group(0) if m else text.splitlines()[0].strip() if text else ""
                if ip and _valid_ip(ip):
                    return {
                        "ip": ip,
                        "country": country,
                        "isp": isp,
                        "source": name,
                        "latency_ms": round((time.perf_counter() - started) * 1000),
                    }
                last_err = f"{name} 未解析出有效 IP：{text[:60]}"
            except Exception as e:
                last_err = f"{name}: {_safe_err(e)}"
    raise ProxyCheckError(last_err)


class ProxyCheckError(RuntimeError):
    pass


class ProxyManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cfg: dict[str, Any] = json.loads(json.dumps(DEFAULT_CFG))
        self._env_snapshot: dict[str, str] = {}
        self._vpn_egress_url = ""
        self._bg_started = False
        self._failover_lock = asyncio.Lock()
        self.state: dict[str, Any] = {
            "direct_ip": "",
            "proxy_ip": "",
            "exit_ip": "",
            "country": "",
            "isp": "",
            "healthy": None,          # True/False/None(直连模式)
            "reason": "",
            "latency_ms": None,
            "checked_at": None,
            "degraded": False,         # fail-open：已回退真实出口
            "blocked": False,          # strict：黑洞断网
            "last_refresh_at": None,
            "pool_count": 0,
            "proxychains_installed": False,
            "proxychains_ready": False,
            "vpn_egress": False,
            "vpn_egress_url": "",
            "refresh": {
                "running": False, "progress": "尚未刷新", "total": 0,
                "tested": 0, "ok": 0, "error": "", "started_at": None,
                "finished_at": None, "items": [],
            },
        }
        self._load()
        self._migrate_proxy_off_default()
        self._snapshot_env()
        # 启动即按已存配置应用环境变量（在任何新建 httpx/openai 客户端之前）。
        self.apply_env()

    def _migrate_proxy_off_default(self) -> None:
        """一次性修正「默认开启代理」（20261231）。

        旧版默认 free.enabled/auto_refresh=True，后台循环会在直连模式下自动抓免费代理、
        再自动选优，把 mode 切成 proxy —— 表现就是全新装好就默认开着代理。
        升级遇到这种「非用户手填、由自动选优产生」的代理状态时复位成直连；
        用户手动填写过代理（manual.host 有值）的配置保持不动。
        """
        try:
            if self._cfg.get("proxy_off_default_migrated"):
                return
            manual = self._cfg.get("manual", {}) or {}
            auto_only = (
                self._cfg.get("mode") == "proxy"
                and self._cfg.get("source") == "free"
                and not str(manual.get("host") or "").strip()
            )
            with self._lock:
                if auto_only:
                    self._cfg["mode"] = "direct"
                    free_cfg = self._cfg.setdefault("free", {})
                    free_cfg["auto_refresh"] = False
                    self.state["healthy"] = True
                    self.state["reason"] = "直连模式：使用本机真实出口 IP"
                    self.state["exit_ip"] = self.state.get("direct_ip", "")
                self._cfg["proxy_off_default_migrated"] = True
                self._save_locked()
        except Exception:
            pass

    # ---------------- 配置持久化 ----------------
    def _load(self) -> None:
        try:
            if PROXY_PATH.exists():
                data = json.loads(PROXY_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._merge(self._cfg, data)
        except Exception:
            # 配置损坏不致命：保留默认并备份。
            try:
                if PROXY_PATH.exists():
                    PROXY_PATH.rename(PROXY_PATH.with_suffix(".corrupt.json"))
            except Exception:
                pass

    @staticmethod
    def _merge(base: dict[str, Any], incoming: dict[str, Any]) -> None:
        for k, v in incoming.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                ProxyManager._merge(base[k], v)
            else:
                base[k] = v

    def _save_locked(self) -> None:
        self._cfg["updated_at"] = time.time()
        tmp = PROXY_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, PROXY_PATH)
        try:
            os.chmod(PROXY_PATH, 0o600)
        except Exception:
            pass

    def save(self) -> None:
        with self._lock:
            self._save_locked()

    def config(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._cfg))

    def public_config(self) -> dict[str, Any]:
        cfg = self.config()
        m = cfg.get("manual", {})
        pwd = m.get("password") or ""
        m["has_password"] = bool(pwd)
        m["password"] = "********" if pwd else ""
        sel = cfg.get("selected", {})
        if sel.get("url"):
            sel["url_masked"] = mask_url(sel["url"])
        else:
            sel["url_masked"] = ""
        # 免费源（内置 + 自定义）一并回给前端展示。
        f = cfg.get("free", {})
        f["builtin_sources"] = [u for u, _ in FREE_SOURCES]
        f["source_count"] = len(FREE_SOURCES) + len(f.get("custom_sources") or [])
        return cfg

    # ---------------- 代理 URL 与环境变量 ----------------
    def manual_url(self) -> str:
        m = self._cfg.get("manual", {})
        if not m.get("host"):
            return ""
        try:
            return build_url(
                m.get("scheme", "http"), m.get("host"), m.get("port", 8080),
                m.get("username", ""), m.get("password", ""),
            )
        except ValueError:
            return ""

    def selected_url(self) -> str:
        sel = self._cfg.get("selected", {})
        return sel.get("url") or ""

    def desired_url(self) -> str:
        """配置期望使用的代理（不考虑降级/黑洞）。"""
        if self._cfg.get("source") == "manual":
            return self.manual_url()
        return self.selected_url()

    def effective_url(self) -> str | None:
        """当前进程实际应使用的代理；None=直连。

        - VPN egress 接管中：优先返回 Kali 上的 VPN 转发代理（生命周期由 vpn_manager 管理）；
        - strict 且代理失效（blocked）：返回黑洞（断网）；
        - fail-open 降级（degraded）：返回 None（真实出口）；
        - 正常 proxy：返回期望代理；
        - direct：None。
        """
        if self._vpn_egress_url:
            return self._vpn_egress_url
        if self._cfg.get("mode") != "proxy":
            return None
        if self.state.get("blocked"):
            return BLACKHOLE_URL
        if self.state.get("degraded"):
            return None
        return self.desired_url() or None

    def set_vpn_egress(self, url: str | None) -> None:
        """VPN 连接后让 orch 经 Kali 上的转发代理出网；传 None 清除并恢复原代理策略。

        仅运行态、不落盘：VPN 断开 / 控制台重启后自动回到用户配置的直连或代理，
        避免残留一个不可达的代理把控制台锁死。
        """
        with self._lock:
            self._vpn_egress_url = (url or "").strip()
        self.state["vpn_egress"] = bool(self._vpn_egress_url)
        self.state["vpn_egress_url"] = mask_url(self._vpn_egress_url)
        self.apply_env()

    def vpn_egress_url(self) -> str:
        return self._vpn_egress_url

    def _snapshot_env(self) -> None:
        for k in _PROXY_ENV_KEYS + ["NO_PROXY", "no_proxy"]:
            if k in os.environ:
                self._env_snapshot[k] = os.environ[k]

    def apply_env(self) -> None:
        url = self.effective_url()
        # 先恢复/清除我们管理的代理变量。
        for k in _PROXY_ENV_KEYS:
            if url:
                os.environ[k] = url
            elif k in self._env_snapshot:
                os.environ[k] = self._env_snapshot[k]
            else:
                os.environ.pop(k, None)
        # NO_PROXY：保留用户原有值并追加内网旁路。
        old_np = self._env_snapshot.get("NO_PROXY") or self._env_snapshot.get("no_proxy") or ""
        merged = ",".join([x for x in [old_np, BYPASS] if x])
        os.environ["NO_PROXY"] = merged
        os.environ["no_proxy"] = merged

    def socks_supported(self) -> bool:
        try:
            import socksio  # noqa: F401
            return True
        except Exception:
            return False

    # ---------------- 出口检测 ----------------
    async def check_exit(self, timeout: float = 8.0, *, trigger_failover: bool = True) -> dict[str, Any]:
        """直连真实 IP + 当前代理出口 IP 双检，并更新 state。"""
        direct_info: dict[str, Any] | None = None
        direct_err = ""
        try:
            direct_info = await fetch_ip_via(None, timeout)
        except Exception as e:
            direct_err = _safe_err(e)

        using_egress = bool(self._vpn_egress_url)
        if using_egress:
            url = self._vpn_egress_url
        else:
            url = self.desired_url() if self._cfg.get("mode") == "proxy" else ""
        proxy_info: dict[str, Any] | None = None
        proxy_err = ""
        if url and not self.state.get("blocked"):
            if url.startswith("socks5") and not self.socks_supported():
                proxy_err = "当前后端缺少 socksio 组件，HTTP/SOCKS 代理请改用 HTTP 类型，或在容器安装 httpx[socks]。"
            else:
                try:
                    proxy_info = await fetch_ip_via(url, timeout)
                except Exception as e:
                    proxy_err = _safe_err(e)

        now = time.time()
        st = self.state
        st["direct_ip"] = (direct_info or {}).get("ip", "")
        st["country"] = (proxy_info or direct_info or {}).get("country", "")
        st["isp"] = (proxy_info or direct_info or {}).get("isp", "")
        st["latency_ms"] = (proxy_info or direct_info or {}).get("latency_ms")
        st["checked_at"] = now

        if self._cfg.get("mode") != "proxy" and not using_egress:
            st["healthy"] = True
            st["proxy_ip"] = ""
            st["exit_ip"] = st["direct_ip"]
            st["reason"] = "直连模式：使用本机真实出口 IP"
            st["degraded"] = False
            st["blocked"] = False
            self.apply_env()
            return self.snapshot()

        # proxy 模式（含 VPN egress 接管）
        st["proxy_ip"] = (proxy_info or {}).get("ip", "")
        tag = "VPN 出口代理" if using_egress else "代理"
        if not proxy_info:
            st["healthy"] = False
            st["reason"] = f"{tag}连接失败：" + (proxy_err or "未知错误")
        elif direct_info and proxy_info["ip"] == direct_info["ip"]:
            st["healthy"] = False
            st["reason"] = f"{tag}出口 IP 与真实 IP 相同，可能未生效（流量仍走真实出口）"
        else:
            st["healthy"] = True
            st["exit_ip"] = proxy_info["ip"]
            st["reason"] = ("VPN 出口已接管：控制台流量经 Kali 隧道出站"
                            if using_egress else "代理生效：出口 IP 与真实 IP 不同")
            st["degraded"] = False
            st["blocked"] = False
            self.apply_env()

        if not st["healthy"] and trigger_failover and not using_egress:
            # VPN egress 失效由 vpn_manager 负责重连/回退，不套用免费代理故障切换。
            asyncio.create_task(self._handle_unhealthy())
        return self.snapshot()

    # ---------------- 故障切换 ----------------
    async def _handle_unhealthy(self) -> None:
        if self._failover_lock.locked():
            return
        async with self._failover_lock:
            if self._cfg.get("mode") != "proxy":
                return
            # 先尝试免费池里的候选（重新实测前 5 个）。
            pool = (self.state.get("refresh", {}).get("items") or [])[:5]
            for item in pool:
                u = item.get("url")
                if not u or u == self.desired_url():
                    continue
                try:
                    info = await fetch_ip_via(u, timeout=5)
                    if info.get("ip"):
                        await self.select(u, kind="free", label=item.get("label", ""), silent=True)
                        self.state["degraded"] = False
                        self.state["blocked"] = False
                        self.apply_env()
                        return
                except Exception:
                    continue
            # 没有可用候选。
            if self._cfg.get("strict"):
                # 严格防泄露：黑洞断网，绝不回退真实 IP。
                self.state["blocked"] = True
                self.state["degraded"] = False
                self.state["reason"] = "严格模式：代理失效且无可用备用，已阻断全部外部出网（kill-switch），未使用真实 IP。"
                self.apply_env()
            else:
                # 默认 fail-open：回退真实出口，红色告警，等待免费源刷新/手动恢复。
                self.state["degraded"] = True
                self.state["blocked"] = False
                self.state["exit_ip"] = self.state.get("direct_ip", "")
                self.state["reason"] = "代理失效，已自动回退到真实出口 IP（fail-open）；请更换代理或等待免费源刷新。"
                self.apply_env()

    # ---------------- 免费源 ----------------
    def _all_sources(self) -> list[tuple[str, str]]:
        out = list(FREE_SOURCES)
        for u in (self._cfg.get("free", {}).get("custom_sources") or []):
            u = str(u).strip()
            if u:
                out.append((u, "http"))
        return out

    @staticmethod
    def _parse_line(line: str, default_scheme: str) -> tuple[str, str] | None:
        s = line.strip()
        if not s or s.startswith("#"):
            return None
        scheme = default_scheme
        # 先剥掉可选的 scheme 前缀（如 socks5://ip:port），再按 ip:port 解析。
        m = re.match(r"^([a-z0-9]+)://", s, re.I)
        if m:
            scheme = m.group(1).lower()
            if scheme == "socks5h":
                scheme = "socks5"
            if scheme not in ("http", "https", "socks5", "socks4"):
                scheme = default_scheme
            s = s[m.end():]
        # 兼容 "ip:port,country,..." 与 "ip:port:user:pass"。
        first = s.split(",", 1)[0].strip()
        parts = first.split(":")
        if len(parts) < 2:
            return None
        host = parts[0].strip()
        port = parts[1].strip()
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return None
        if not _valid_ip(host) and not re.match(r"^[A-Za-z0-9.\-]+$", host):
            return None
        url = f"{scheme}://{host}:{port}"
        return url, scheme

    async def refresh_free(self) -> dict[str, Any]:
        rf = self.state["refresh"]
        if rf.get("running"):
            return {"started": False, "reason": "免费源正在刷新中", "state": self.snapshot()}
        rf.update({
            "running": True, "error": "", "items": [], "ok": 0, "tested": 0,
            "total": 0, "progress": "正在拉取免费代理源…", "started_at": time.time(),
            "finished_at": None,
        })
        self.state["last_refresh_at"] = time.time()
        try:
            fcfg = self._cfg.get("free", {})
            max_candidates = int(fcfg.get("max_candidates", 120))
            timeout_s = float(fcfg.get("timeout_s", 6))
            concurrency = int(fcfg.get("concurrency", 24))

            # 1) 直连拉取所有源（拉源本身不走可能失效的当前代理）。
            raw_lines: list[str] = []
            async with httpx.AsyncClient(timeout=12, follow_redirects=True, trust_env=False) as cli:
                async def _pull(src: tuple[str, str]) -> list[str]:
                    url, _scheme = src
                    try:
                        r = await cli.get(url)
                        if r.status_code != 200:
                            return []
                        return r.text.splitlines()
                    except Exception:
                        return []

                results = await asyncio.gather(*[_pull(s) for s in self._all_sources()])
            seen: set[str] = set()
            candidates: list[tuple[str, str]] = []
            for (_, scheme), lines in zip(self._all_sources(), results):
                for ln in lines:
                    parsed = self._parse_line(ln, scheme)
                    if not parsed:
                        continue
                    url, sch = parsed
                    if url in seen:
                        continue
                    seen.add(url)
                    candidates.append((url, sch))
            # HTTP 代理兼容性最好，优先校验；总量截断避免校验过久。
            candidates.sort(key=lambda x: 0 if x[1] == "http" else 1)
            candidates = candidates[:max_candidates]
            rf["total"] = len(candidates)
            rf["progress"] = f"已解析 {len(candidates)} 个候选，正在并发校验…"

            # 2) 并发校验：经候选代理请求 IP 回显（显式 proxy，不读环境）。
            sem = asyncio.Semaphore(max(4, concurrency))
            items: list[dict[str, Any]] = []

            async def _check(url: str, scheme: str) -> None:
                async with sem:
                    rf["tested"] += 1
                    try:
                        info = await fetch_ip_via(url, timeout=timeout_s)
                        items.append({
                            "url": url,
                            "scheme": scheme,
                            "exit_ip": info.get("ip", ""),
                            "country": info.get("country", ""),
                            "isp": info.get("isp", ""),
                            "latency_ms": info.get("latency_ms"),
                            "label": f"{scheme.upper()} {urlsplit(url).hostname}:{urlsplit(url).port}",
                        })
                        rf["ok"] = len(items)
                    except Exception:
                        pass
                    if rf["tested"] % 10 == 0:
                        rf["progress"] = f"校验中 {rf['tested']}/{rf['total']}，可用 {len(items)}"

            await asyncio.gather(*[_check(u, s) for u, s in candidates])
            items.sort(key=lambda x: (x.get("latency_ms") or 99999))
            items = items[:30]
            rf["items"] = items
            rf["progress"] = f"完成：{rf['total']} 个候选，{len(items)} 个可用（按延迟排序）"
            self.state["pool_count"] = len(items)

            # 3) 自动选最快：仅在用户已显式启用「免费代理 + proxy 模式」时做故障切换/更新；
            #    直连模式下用户手动刷新只更新候选列表，不擅自把 mode 切成 proxy。
            if (
                items
                and fcfg.get("auto_select", True)
                and self._cfg.get("mode") == "proxy"
                and self._cfg.get("source") == "free"
            ):
                await self.select(items[0]["url"], kind="free", label=items[0]["label"], silent=True)
        except Exception as e:
            rf["error"] = _safe_err(e)
            rf["progress"] = "刷新失败：" + rf["error"]
        finally:
            rf["running"] = False
            rf["finished_at"] = time.time()
        return {"started": True, "state": self.snapshot()}

    async def _maybe_auto_refresh(self) -> None:
        # 仅当用户已显式处于「免费代理 + proxy 模式」时才后台自动刷新/故障切换；
        # direct（真实出口 IP）或手动代理模式下不做免费源扫描。
        if self._cfg.get("mode") != "proxy" or self._cfg.get("source") != "free":
            return
        f = self._cfg.get("free", {})
        if not f.get("enabled", True) or not f.get("auto_refresh", False):
            return
        interval = max(5, int(f.get("interval_min", 30))) * 60
        last = self.state.get("last_refresh_at") or 0
        if time.time() - last >= interval:
            asyncio.create_task(self.refresh_free())

    # ---------------- 选用 / 模式 ----------------
    async def select(self, url: str, kind: str = "free", label: str = "", *, silent: bool = False) -> dict[str, Any]:
        url = (url or "").strip()
        if not url:
            raise ValueError("代理地址为空")
        p = urlsplit(url)
        if p.scheme not in ("http", "https", "socks5", "socks5h") or not p.hostname or not p.port:
            raise ValueError("代理地址格式不正确，应为 http(s)://host:port 或 socks5://host:port")
        if p.scheme.startswith("socks5") and not self.socks_supported():
            # 仍允许保存（kali/proxychains 可用），但 orch 出网会提示缺组件。
            pass
        with self._lock:
            self._cfg["source"] = "free" if kind == "free" else "manual"
            self._cfg["mode"] = "proxy"
            self._cfg["selected"] = {"kind": kind, "url": url, "label": label or mask_url(url)}
            self._save_locked()
        self.state["degraded"] = False
        self.state["blocked"] = False
        self.apply_env()
        if not silent:
            asyncio.create_task(self.check_exit())
        return self.snapshot()

    async def set_mode(self, mode: str) -> dict[str, Any]:
        mode = "proxy" if mode == "proxy" else "direct"
        if mode == "proxy" and not self.desired_url():
            raise ValueError("尚未配置代理：请先填写手动代理，或刷新并选用一个免费代理")
        with self._lock:
            self._cfg["mode"] = mode
            self._save_locked()
        self.state["degraded"] = False
        self.state["blocked"] = False
        self.apply_env()
        if mode == "proxy":
            asyncio.create_task(self.check_exit())
        else:
            self.state["healthy"] = True
            self.state["reason"] = "直连模式：使用本机真实出口 IP"
            self.state["proxy_ip"] = ""
            self.state["exit_ip"] = self.state.get("direct_ip", "")
        return self.snapshot()

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "mode" in patch:
                self._cfg["mode"] = "proxy" if patch["mode"] == "proxy" else "direct"
            if "source" in patch and patch["source"] in ("manual", "free"):
                self._cfg["source"] = patch["source"]
            for k in ("strict", "kali_inject", "proxychains", "nmap_tcp_fallback"):
                if k in patch:
                    self._cfg[k] = bool(patch[k])
            if "check_interval_s" in patch:
                try:
                    self._cfg["check_interval_s"] = max(30, min(3600, int(patch["check_interval_s"])))
                except (TypeError, ValueError):
                    pass

            if isinstance(patch.get("manual"), dict):
                m = self._cfg.setdefault("manual", {})
                inc = patch["manual"]
                if inc.get("scheme") in ("http", "https", "socks5"):
                    m["scheme"] = inc["scheme"]
                if "host" in inc:
                    m["host"] = str(inc["host"] or "").strip()[:255]
                if "port" in inc:
                    try:
                        m["port"] = int(inc["port"])
                    except (TypeError, ValueError):
                        pass
                if "username" in inc:
                    m["username"] = str(inc["username"] or "").strip()[:255]
                # 密码：空串或掩码表示不修改；只有新明文才覆盖。
                pwd = inc.get("password")
                if isinstance(pwd, str) and pwd.strip() and "****" not in pwd:
                    m["password"] = pwd.strip()[:255]

            if isinstance(patch.get("free"), dict):
                f = self._cfg.setdefault("free", {})
                inc = patch["free"]
                for k in ("enabled", "auto_refresh", "auto_select"):
                    if k in inc:
                        f[k] = bool(inc[k])
                for k, lo, hi in (("interval_min", 5, 1440), ("timeout_s", 3, 30),
                                   ("concurrency", 4, 80), ("max_candidates", 20, 500)):
                    if k in inc:
                        try:
                            f[k] = max(lo, min(hi, int(inc[k])))
                        except (TypeError, ValueError):
                            pass
                if isinstance(inc.get("custom_sources"), list):
                    cleaned = []
                    for u in inc["custom_sources"]:
                        u = str(u or "").strip()
                        if u and u.startswith(("http://", "https://")) and len(u) <= 500 and u not in cleaned:
                            cleaned.append(u)
                    f["custom_sources"] = cleaned[:20]

            if isinstance(patch.get("selected"), dict) and patch["selected"].get("url"):
                url = str(patch["selected"]["url"]).strip()
                if urlsplit(url).scheme in ("http", "https", "socks5", "socks5h"):
                    self._cfg["selected"] = {
                        "kind": "free", "url": url,
                        "label": str(patch["selected"].get("label") or mask_url(url))[:120],
                    }
            self._save_locked()

        self.apply_env()
        if self._cfg.get("mode") == "proxy":
            asyncio.create_task(self.check_exit())
        return self.snapshot()

    # ---------------- kali 命令包装 ----------------
    def _kali_proxy_url(self) -> str:
        """kali 侧实际使用的代理（blocked 时黑洞；fail-open 时为空=直连）。"""
        if self._cfg.get("mode") != "proxy" or not self._cfg.get("kali_inject", True):
            return ""
        if self.state.get("blocked"):
            return BLACKHOLE_URL
        if self.state.get("degraded"):
            return ""
        return self.desired_url() or ""

    def kali_env_prefix(self) -> str:
        url = self._kali_proxy_url()
        if not url:
            return ""
        u = _socks5h(url)
        q = shlex.quote
        return (
            f"export http_proxy={q(u)} https_proxy={q(u)} HTTP_PROXY={q(u)} HTTPS_PROXY={q(u)} "
            f"all_proxy={q(u)} ALL_PROXY={q(u)} no_proxy={q(BYPASS)} NO_PROXY={q(BYPASS)}; "
        )

    def wrap_command(self, command: str) -> str:
        """给 kali SSH 命令注入代理环境变量，并做 nmap/proxychains 兼容处理。

        direct 模式、包管理命令、未启用注入时原样返回（零影响）。
        """
        # VPN 三层隧道已在 Kali 建立时，路由已全局接管（含 SYN/ICMP/UDP 原始包），
        # 不再叠加 HTTP 代理环境变量，也不做 nmap -sT 降级。
        try:
            from . import vpn_manager

            if vpn_manager.is_kali_vpn_active():
                return command
        except Exception:
            pass
        if not command or self._cfg.get("mode") != "proxy" or not self._cfg.get("kali_inject", True):
            return command
        # apt/pip 等包管理走系统自身代理配置，避免免费代理不稳定导致装包失败。
        if _PKG_MGR_RE.match(command):
            return command

        cmd = command
        # nmap：默认 root 下为 SYN 扫描（raw socket，代理无法转发）；代理模式降级为
        # TCP connect(-sT)，并确保跳过 ICMP 主机发现(-Pn)。配合 proxychains 才能真正走代理。
        if self._cfg.get("nmap_tcp_fallback", True) and _NMAP_RE.search(cmd):
            if not _NMAP_SCAN_TYPE_RE.search(cmd):
                cmd = _NMAP_RE.sub("nmap -sT", cmd)
            if not _NMAP_PN_RE.search(cmd):
                cmd = _NMAP_RE.sub("nmap -Pn", cmd)

        prefix = self.kali_env_prefix()
        if not prefix:
            # fail-open 回退直连：不注入，kali 也走真实出口。
            return cmd

        if self._cfg.get("proxychains") and self.state.get("proxychains_ready"):
            # 复合命令（; && 管道）整体放进 bash -c，确保 proxychains 覆盖整条命令。
            return "proxychains4 -q bash -c " + shlex.quote(prefix + cmd)
        return prefix + cmd

    def proxychains_conf_text(self, url: str) -> str:
        p = split_url(url)
        ptype = "socks5" if p["scheme"].startswith("socks5") else ("http" if p["scheme"] in ("http", "https") else "socks5")
        line = f"{ptype} {p['host']} {p['port']}"
        if p["username"]:
            line += f" {p['username']} {p['password']}"
        return (
            "# soojoy-pt 自动生成：proxychains-ng 配置（d348）\n"
            "strict_chain\n"
            "proxy_dns\n"
            "tcp_read_time_out 15000\n"
            "tcp_connect_time_out 8000\n"
            "[ProxyList]\n"
            + line + "\n"
        )

    # ---------------- 后台循环 ----------------
    def start_background(self) -> None:
        if self._bg_started:
            return
        self._bg_started = True
        asyncio.create_task(self._monitor_loop())

    async def _monitor_loop(self) -> None:
        await asyncio.sleep(8)
        while True:
            try:
                await self._maybe_auto_refresh()
                if self._cfg.get("mode") == "proxy":
                    await self.check_exit(timeout=8, trigger_failover=True)
            except Exception:
                pass
            try:
                interval = max(30, int(self._cfg.get("check_interval_s", 120)))
            except Exception:
                interval = 120
            await asyncio.sleep(interval)

    # ---------------- 快照 ----------------
    def snapshot(self) -> dict[str, Any]:
        cfg = self.public_config()
        st = json.loads(json.dumps(self.state, ensure_ascii=False))
        # egress 为运行态，统一在快照里给前端（URL 脱敏）。
        st["vpn_egress"] = bool(self._vpn_egress_url)
        st["vpn_egress_url"] = mask_url(self._vpn_egress_url)
        # 免费候选里的 URL 不含密码（公开代理），直接返回；进度与列表分开。
        return {
            "ok": True,
            "config": cfg,
            "state": st,
            "socks_supported": self.socks_supported(),
            "server_time": time.time(),
        }


proxy_manager = ProxyManager()


def start_background() -> None:
    """模块级包装，供 main.py startup 调用（模块名与单例同名）。"""
    proxy_manager.start_background()


def wrap_command(command: str) -> str:
    """模块级包装，供 ``from . import proxy_manager`` 的调用方（如 kali.py）使用。

    ``wrap_command`` 是 ``ProxyManager`` 的实例方法，而模块名与单例同名；
    这里转发到单例，兼容 ``proxy_manager.wrap_command(...)`` 的模块级写法，
    修复 d348 起 ``module 'app.proxy_manager' has no attribute 'wrap_command'``
    导致 Kali SSH 终端命令（含 apt 安装）全部失败、连接结束的问题。
    """
    return proxy_manager.wrap_command(command)


# ---------------- HTTP API ----------------
router = APIRouter(prefix="/api/proxy", tags=["proxy"])


@router.get("")
async def proxy_get():
    return proxy_manager.snapshot()


@router.put("/config")
async def proxy_update_config(body: dict = Body(default={})):
    try:
        proxy_manager.update_config(body or {})
    except ValueError as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))
    return proxy_manager.snapshot()


@router.post("/mode")
async def proxy_set_mode(body: dict = Body(default={})):
    try:
        return await proxy_manager.set_mode(str((body or {}).get("mode", "direct")))
    except ValueError as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/check")
async def proxy_check():
    return await proxy_manager.check_exit(timeout=9)


@router.post("/test")
async def proxy_test(body: dict = Body(default={})):
    url = str((body or {}).get("url") or "").strip()
    if not url and isinstance((body or {}).get("manual"), dict):
        try:
            mm = (body or {})["manual"]
            url = build_url(
                mm.get("scheme", "http"), mm.get("host", ""), mm.get("port", 8080),
                mm.get("username", ""), mm.get("password", ""),
            )
        except ValueError as e:
            return {"ok": False, "error": str(e)}
    if not url:
        url = proxy_manager.desired_url()
    if not url:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail="请先填写或选择一个代理")
    if url.startswith("socks5") and not proxy_manager.socks_supported():
        return {"ok": False, "error": "后端缺少 socksio 组件，暂不支持 SOCKS5 测试；可改用 HTTP 代理。"}
    t0 = time.perf_counter()
    try:
        info = await fetch_ip_via(url, timeout=float((body or {}).get("timeout_s") or 8))
        return {"ok": True, "url_masked": mask_url(url), **info,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000)}
    except Exception as e:
        return {"ok": False, "url_masked": mask_url(url), "error": _safe_err(e),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000)}


@router.post("/refresh-free")
async def proxy_refresh_free():
    return await proxy_manager.refresh_free()


@router.post("/select")
async def proxy_select(body: dict = Body(default={})):
    url = str((body or {}).get("url") or "").strip()
    label = str((body or {}).get("label") or "")
    try:
        return await proxy_manager.select(url, kind="free", label=label)
    except ValueError as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/kali-proxychains")
async def proxy_kali_proxychains(body: dict = Body(default={})):
    """在 kali 容器安装 proxychains4 并下发当前代理配置，然后实测 kali 出口。"""
    from fastapi import HTTPException
    from .kali import kali

    url = proxy_manager.desired_url()
    if not url:
        raise HTTPException(status_code=400, detail="请先配置并选用一个代理，再下发 proxychains")
    install = bool((body or {}).get("install", True))
    logs: list[str] = []
    try:
        if install:
            logs.append("安装 proxychains4 …")
            from .kali import MIRROR_SH  # d355：先自愈软件源，避免 tuna 源拉索引几分钟无输出
            out = await kali.run_simple(
                f"{MIRROR_SH}; timeout 120 apt-get update -o Acquire::http::Timeout=25 "
                "&& DEBIAN_FRONTEND=noninteractive apt-get install -y -qq proxychains4",
                timeout=420, _wrap=False,
            )
            logs.append((out or "")[-800:])
        conf = proxy_manager.proxychains_conf_text(url)
        # 写配置（绕过代理包装，避免递归/污染）。
        write_cmd = "cat > /etc/proxychains4.conf <<'SOOJOY_EOF'\n" + conf + "SOOJOY_EOF"
        await kali.run_simple(write_cmd, timeout=20, _wrap=False)
        proxy_manager.state["proxychains_installed"] = True
        proxy_manager.state["proxychains_ready"] = True
        with proxy_manager._lock:
            proxy_manager._cfg["proxychains"] = True
            proxy_manager._save_locked()
        # 实测：经 proxychains 访问 IP 回显。
        test = await kali.run_simple(
            "proxychains4 -q curl -s --max-time 10 http://ip.3322.net || "
            "proxychains4 -q curl -s --max-time 10 https://api.ipify.org || "
            "proxychains4 -q curl -s --max-time 10 http://ip-api.com/json",
            timeout=30, _wrap=False,
        )
        logs.append("kali 出口测试：" + (test or "(无输出)").strip()[:500])
        return {"ok": True, "logs": logs, "test": (test or "").strip()[:500],
                "state": proxy_manager.snapshot()}
    except Exception as e:
        return {"ok": False, "error": _safe_err(e), "logs": logs,
                "state": proxy_manager.snapshot()}
