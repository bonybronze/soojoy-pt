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

BYPASS = (
    "localhost,127.0.0.1,::1,kali,"
    "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,"
    ".local,.internal,"

    ".soojoy.net,soojoy.net"
)
_PROXY_ENV_KEYS = [
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
]

BLACKHOLE_URL = "http://127.0.0.1:9"

IP_ECHO: list[tuple[str, str, str]] = [

    ("3322", "http://ip.3322.net/", "text"),
    ("baidubce", "https://qifu-api.baidubce.com/ip/local/geo/v1/district", "json"),
    ("ipip", "https://myip.ipip.net/", "text"),
    ("ipify", "https://api.ipify.org?format=json", "json"),
    ("icanhazip", "https://icanhazip.com", "text"),
    ("ip.sb", "https://api.ip.sb/ip", "text"),
    ("ifconfig.me", "https://ifconfig.me/ip", "text"),
    ("ip-api", "http://ip-api.com/json/?fields=query,country,isp,org", "json"),
]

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

    "mode": "direct",
    "strict": False,

    "source": "manual",
    "manual": {
        "scheme": "http",
        "host": "",
        "port": 8080,
        "username": "",
        "password": "",
    },
    "free": {
        "enabled": True,

        "auto_refresh": False,
        "interval_min": 30,
        "timeout_s": 6,
        "concurrency": 24,
        "max_candidates": 120,
        "auto_select": True,
        "custom_sources": [],
    },

    "selected": {"kind": "", "url": "", "label": ""},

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

    msg = f"{type(e).__name__}: {e}"
    try:
        parts = urlsplit(msg)
        if parts.username or parts.password:
            msg = msg.replace(parts.netloc, _mask_netloc(parts.netloc))
    except Exception:
        pass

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
    if ":" in host and not host.startswith("["):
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

    if url.startswith("socks5://"):
        return "socks5h://" + url[len("socks5://"):]
    return url

async def fetch_ip_via(proxy_url: str | None = None, timeout: float = 8.0) -> dict[str, Any]:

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
            "healthy": None,
            "reason": "",
            "latency_ms": None,
            "checked_at": None,
            "degraded": False,
            "blocked": False,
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

        self.apply_env()

    def _migrate_proxy_off_default(self) -> None:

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

    def _load(self) -> None:
        try:
            if PROXY_PATH.exists():
                data = json.loads(PROXY_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._merge(self._cfg, data)
        except Exception:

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

        f = cfg.get("free", {})
        f["builtin_sources"] = [u for u, _ in FREE_SOURCES]
        f["source_count"] = len(FREE_SOURCES) + len(f.get("custom_sources") or [])
        return cfg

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

        if self._cfg.get("source") == "manual":
            return self.manual_url()
        return self.selected_url()

    def effective_url(self) -> str | None:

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

        for k in _PROXY_ENV_KEYS:
            if url:
                os.environ[k] = url
            elif k in self._env_snapshot:
                os.environ[k] = self._env_snapshot[k]
            else:
                os.environ.pop(k, None)

        old_np = self._env_snapshot.get("NO_PROXY") or self._env_snapshot.get("no_proxy") or ""
        merged = ",".join([x for x in [old_np, BYPASS] if x])
        os.environ["NO_PROXY"] = merged
        os.environ["no_proxy"] = merged

    def socks_supported(self) -> bool:
        try:
            import socksio
            return True
        except Exception:
            return False

    async def check_exit(self, timeout: float = 8.0, *, trigger_failover: bool = True) -> dict[str, Any]:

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

            asyncio.create_task(self._handle_unhealthy())
        return self.snapshot()

    async def _handle_unhealthy(self) -> None:
        if self._failover_lock.locked():
            return
        async with self._failover_lock:
            if self._cfg.get("mode") != "proxy":
                return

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

            if self._cfg.get("strict"):

                self.state["blocked"] = True
                self.state["degraded"] = False
                self.state["reason"] = "严格模式：代理失效且无可用备用，已阻断全部外部出网（kill-switch），未使用真实 IP。"
                self.apply_env()
            else:

                self.state["degraded"] = True
                self.state["blocked"] = False
                self.state["exit_ip"] = self.state.get("direct_ip", "")
                self.state["reason"] = "代理失效，已自动回退到真实出口 IP（fail-open）；请更换代理或等待免费源刷新。"
                self.apply_env()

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

        m = re.match(r"^([a-z0-9]+)://", s, re.I)
        if m:
            scheme = m.group(1).lower()
            if scheme == "socks5h":
                scheme = "socks5"
            if scheme not in ("http", "https", "socks5", "socks4"):
                scheme = default_scheme
            s = s[m.end():]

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

            candidates.sort(key=lambda x: 0 if x[1] == "http" else 1)
            candidates = candidates[:max_candidates]
            rf["total"] = len(candidates)
            rf["progress"] = f"已解析 {len(candidates)} 个候选，正在并发校验…"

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

        if self._cfg.get("mode") != "proxy" or self._cfg.get("source") != "free":
            return
        f = self._cfg.get("free", {})
        if not f.get("enabled", True) or not f.get("auto_refresh", False):
            return
        interval = max(5, int(f.get("interval_min", 30))) * 60
        last = self.state.get("last_refresh_at") or 0
        if time.time() - last >= interval:
            asyncio.create_task(self.refresh_free())

    async def select(self, url: str, kind: str = "free", label: str = "", *, silent: bool = False) -> dict[str, Any]:
        url = (url or "").strip()
        if not url:
            raise ValueError("代理地址为空")
        p = urlsplit(url)
        if p.scheme not in ("http", "https", "socks5", "socks5h") or not p.hostname or not p.port:
            raise ValueError("代理地址格式不正确，应为 http(s)://host:port 或 socks5://host:port")
        if p.scheme.startswith("socks5") and not self.socks_supported():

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

    def _kali_proxy_url(self) -> str:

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

        try:
            from . import vpn_manager

            if vpn_manager.is_kali_vpn_active():
                return command
        except Exception:
            pass
        if not command or self._cfg.get("mode") != "proxy" or not self._cfg.get("kali_inject", True):
            return command

        if _PKG_MGR_RE.match(command):
            return command

        cmd = command

        if self._cfg.get("nmap_tcp_fallback", True) and _NMAP_RE.search(cmd):
            if not _NMAP_SCAN_TYPE_RE.search(cmd):
                cmd = _NMAP_RE.sub("nmap -sT", cmd)
            if not _NMAP_PN_RE.search(cmd):
                cmd = _NMAP_RE.sub("nmap -Pn", cmd)

        prefix = self.kali_env_prefix()
        if not prefix:

            return cmd

        if self._cfg.get("proxychains") and self.state.get("proxychains_ready"):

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

    def snapshot(self) -> dict[str, Any]:
        cfg = self.public_config()
        st = json.loads(json.dumps(self.state, ensure_ascii=False))

        st["vpn_egress"] = bool(self._vpn_egress_url)
        st["vpn_egress_url"] = mask_url(self._vpn_egress_url)

        return {
            "ok": True,
            "config": cfg,
            "state": st,
            "socks_supported": self.socks_supported(),
            "server_time": time.time(),
        }

proxy_manager = ProxyManager()

def start_background() -> None:

    proxy_manager.start_background()

def wrap_command(command: str) -> str:

    return proxy_manager.wrap_command(command)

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
            from .kali import MIRROR_SH
            out = await kali.run_simple(
                f"{MIRROR_SH}; timeout 120 apt-get update -o Acquire::http::Timeout=25 "
                "&& DEBIAN_FRONTEND=noninteractive apt-get install -y -qq proxychains4",
                timeout=420, _wrap=False,
            )
            logs.append((out or "")[-800:])
        conf = proxy_manager.proxychains_conf_text(url)

        write_cmd = "cat > /etc/proxychains4.conf <<'SOOJOY_EOF'\n" + conf + "SOOJOY_EOF"
        await kali.run_simple(write_cmd, timeout=20, _wrap=False)
        proxy_manager.state["proxychains_installed"] = True
        proxy_manager.state["proxychains_ready"] = True
        with proxy_manager._lock:
            proxy_manager._cfg["proxychains"] = True
            proxy_manager._save_locked()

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
