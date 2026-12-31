"""VPN 虚拟专网：客户自行配置 WireGuard / OpenVPN（d348）。

定位
----
HTTP/SOCKS 代理只能转发 TCP；nmap 的 SYN/ICMP/UDP 等原始包、ping 无法经代理。
VPN 在 **Kali 执行容器**内建立三层隧道后，扫描工具的全部 IP 流量（含原始包，
取决于 VPN 提供商是否放行）都从 VPN 节点出口，是“真正全局 + 隐藏真实 IP”的口子。

部署前提（当前 docker-compose 的 kali 已具备 NET_ADMIN/NET_RAW，但默认未映射
``/dev/net/tun``）：
- kali 服务需要 ``devices: - /dev/net/tun`` 与 ``cap_add: NET_ADMIN``；
- 客户端 ``wireguard`` / ``openvpn`` 可由本模块 apt 安装，并写入
  ``kali-packages.list``，容器重建后由 entrypoint 自动重装。

架构边界
--------
隧道建立在 kali 容器，主要接管 Kali 扫描/工具流量；orchestrator 自身的 AI/在线
接口出网仍由 ``proxy_manager`` 的环境变量控制。若要让 orch 也走 VPN，需要把 orch
默认路由指向 kali，或新增独立 egress 网关容器（后续增强，需同步客户部署包）。

配置与密钥保存在数据卷 ``/data/vpn/``（权限 600），不上传、不内置任何服务商。
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body

from .runtime_settings import DATA_DIR, PKG_LIST_PATH

VPN_DIR = DATA_DIR / "vpn"
VPN_DIR.mkdir(parents=True, exist_ok=True)
META_PATH = VPN_DIR / "vpn.json"
WG_CONF = VPN_DIR / "wg0.conf"
OVPN_CONF = VPN_DIR / "client.ovpn"
AUTH_FILE = VPN_DIR / "auth.txt"
WG_NAME = "wg0"
OVPN_PID = VPN_DIR / "openvpn.pid"
OVPN_LOG = VPN_DIR / "openvpn.log"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

DEFAULT_META: dict[str, Any] = {
    "type": "wireguard",      # wireguard | openvpn
    "auto_connect": False,
    "username": "",
    # 连接后让 orch（AI/在线接口）经 Kali 上的 squid 转发代理走 VPN（仅 TCP/HTTP(S)）。
    "egress_orch": False,
    "egress_port": 3128,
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
    msg = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@", r"\1***:***@", msg)
    return msg[:400]


class VpnManager:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._thread_lock = threading.RLock()
        self._meta: dict[str, Any] = json.loads(json.dumps(DEFAULT_META))
        self._detect_cache: dict[str, Any] = {}
        self._detect_ts = 0.0
        self._active = False          # 同步可读的活跃标志（供 proxy_manager.wrap_command）
        self._active_ts = 0.0
        self._exit_ip = ""
        self._logs: list[str] = []
        self._phase = "idle"          # idle | connecting | connected | error
        self._reason = ""
        self._egress: dict[str, Any] = {"running": False, "enabled": False, "url": "",
                                        "exit_ip": "", "bind_ip": "", "error": ""}
        self._load()

    # ---------------- 元数据 ----------------
    def _load(self) -> None:
        try:
            if META_PATH.exists():
                data = json.loads(META_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._meta.update(data)
        except Exception:
            pass

    def _save_meta(self) -> None:
        self._meta["updated_at"] = time.time()
        tmp = META_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._meta, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, META_PATH)
        try:
            os.chmod(META_PATH, 0o600)
        except Exception:
            pass

    def meta(self) -> dict[str, Any]:
        with self._thread_lock:
            return json.loads(json.dumps(self._meta))

    def is_kali_vpn_active(self) -> bool:
        """同步接口：proxy_manager 包装 kali 命令时判断是否应跳过代理。"""
        return bool(self._active)

    def public_config(self) -> dict[str, Any]:
        m = self.meta()
        m["has_wg_conf"] = WG_CONF.exists() and WG_CONF.stat().st_size > 0
        m["has_ovpn_conf"] = OVPN_CONF.exists() and OVPN_CONF.stat().st_size > 0
        m["has_password"] = AUTH_FILE.exists() and AUTH_FILE.stat().st_size > 0
        return m

    def reveal(self) -> dict[str, Any]:
        """登录后读取完整配置（客户本人查看/编辑）。"""
        m = self.public_config()
        return {
            "type": m.get("type", "wireguard"),
            "auto_connect": m.get("auto_connect", False),
            "username": m.get("username", ""),
            "wg": {"conf": WG_CONF.read_text(encoding="utf-8", errors="replace") if WG_CONF.exists() else ""},
            "ovpn": {
                "conf": OVPN_CONF.read_text(encoding="utf-8", errors="replace") if OVPN_CONF.exists() else "",
                "username": m.get("username", ""),
            },
        }

    async def save_config(self, body: dict[str, Any]) -> dict[str, Any]:
        body = body or {}
        typ = "openvpn" if body.get("type") == "openvpn" else "wireguard"
        with self._thread_lock:
            self._meta["type"] = typ
            self._meta["auto_connect"] = bool(body.get("auto_connect", False))
            self._meta["username"] = str(body.get("username") or "").strip()[:128]
            if "egress_orch" in body:
                self._meta["egress_orch"] = bool(body.get("egress_orch"))
            if body.get("egress_port") is not None:
                try:
                    self._meta["egress_port"] = max(1024, min(65535, int(body.get("egress_port"))))
                except (TypeError, ValueError):
                    pass

        try:
            if typ == "wireguard":
                conf = str((body.get("wg") or {}).get("conf") or "").strip()
                if conf:
                    if "[Interface]" not in conf or "[Peer]" not in conf or "PrivateKey" not in conf:
                        return {"ok": False, "error": "WireGuard 配置需包含 [Interface]、[Peer] 段与 PrivateKey。",
                                "status": await self.status()}
                    WG_CONF.write_text(conf + "\n", encoding="utf-8")
                    os.chmod(WG_CONF, 0o600)
                elif not WG_CONF.exists():
                    return {"ok": False, "error": "请粘贴完整 WireGuard 配置（首次保存不能为空）。",
                            "status": await self.status()}
            else:
                conf = str((body.get("ovpn") or {}).get("conf") or "").strip()
                if conf:
                    if "remote" not in conf and "dev tun" not in conf and "client" not in conf:
                        return {"ok": False, "error": "OpenVPN 配置内容看起来不完整（缺少 remote / dev tun / client）。",
                                "status": await self.status()}
                    OVPN_CONF.write_text(conf + "\n", encoding="utf-8")
                    os.chmod(OVPN_CONF, 0o600)
                elif not OVPN_CONF.exists():
                    return {"ok": False, "error": "请粘贴完整 OpenVPN 配置（首次保存不能为空）。",
                            "status": await self.status()}
                pwd = str((body.get("ovpn") or {}).get("password") or "")
                if pwd.strip() and "****" not in pwd:
                    user = self._meta.get("username", "")
                    AUTH_FILE.write_text(f"{user}\n{pwd}\n", encoding="utf-8")
                    os.chmod(AUTH_FILE, 0o600)
        except Exception as e:
            return {"ok": False, "error": "写入配置失败：" + _safe_err(e), "status": await self.status()}

        self._save_meta()
        self._logs.append(f"[vpn] 配置已保存（{typ}）")
        return {"ok": True, "status": await self.status()}

    # ---------------- 环境检测 ----------------
    async def detect(self, force: bool = False) -> dict[str, Any]:
        now = time.time()
        if not force and self._detect_cache and now - self._detect_ts < 60:
            return self._detect_cache
        from .kali import kali

        cmd = (
            "echo TUN:$([ -c /dev/net/tun ] && echo yes || echo no); "
            "echo WG:$(command -v wg-quick >/dev/null 2>&1 && echo yes || echo no); "
            "echo OVPN:$(command -v openvpn >/dev/null 2>&1 && echo yes || echo no); "
            "echo ROOT:$(id -u)"
        )
        info = {"tun": None, "wg": None, "openvpn": None, "root": None, "raw": ""}
        try:
            out = await kali.run_simple(cmd, timeout=20, _wrap=False)
            info["raw"] = out.strip()
            for line in out.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k, v = k.strip().upper(), v.strip().lower()
                if k == "TUN":
                    info["tun"] = (v == "yes")
                elif k == "WG":
                    info["wg"] = (v == "yes")
                elif k == "OVPN":
                    info["openvpn"] = (v == "yes")
                elif k == "ROOT":
                    info["root"] = (v == "0")
        except Exception as e:
            info["error"] = _safe_err(e)
        self._detect_cache = info
        self._detect_ts = now
        return info

    async def is_active(self, force: bool = False) -> bool:
        now = time.time()
        if not force and now - self._active_ts < 5:
            return self._active
        from .kali import kali

        typ = self.meta().get("type", "wireguard")
        try:
            if typ == "openvpn":
                cmd = (
                    'if [ -f /data/vpn/openvpn.pid ] && kill -0 "$(cat /data/vpn/openvpn.pid 2>/dev/null)" 2>/dev/null; '
                    'then echo UP; else echo DOWN; fi'
                )
            else:
                cmd = "wg show wg0 >/dev/null 2>&1 && echo UP || echo DOWN"
            out = await kali.run_simple(cmd, timeout=15, _wrap=False)
            self._active = "UP" in (out or "")
        except Exception:
            self._active = False
        self._active_ts = now
        return self._active

    async def tail_logs(self) -> list[str]:
        from .kali import kali

        typ = self.meta().get("type", "wireguard")
        try:
            if typ == "openvpn":
                out = await kali.run_simple("tail -n 40 /data/vpn/openvpn.log 2>&1 || true", timeout=15, _wrap=False)
            else:
                out = await kali.run_simple("wg show wg0 2>&1 || true", timeout=15, _wrap=False)
            lines = (out or "").splitlines()[-40:]
            self._logs = lines
            return lines
        except Exception as e:
            return [_safe_err(e)]

    async def check_exit(self) -> str:
        from .kali import kali

        cmd = (
            "curl --noproxy '*' -s --max-time 12 https://api.ipify.org || "
            "curl --noproxy '*' -s --max-time 12 http://ip-api.com/json"
        )
        try:
            out = await kali.run_simple(cmd, timeout=22, _wrap=False)
            m = _IPV4_RE.search(out or "")
            if m and _valid_ip(m.group(0)):
                self._exit_ip = m.group(0)
                return self._exit_ip
            return (out or "").strip()[:200]
        except Exception as e:
            return "检测失败：" + _safe_err(e)

    # ---------------- 安装客户端 ----------------
    async def install(self) -> dict[str, Any]:
        from .kali import kali, MIRROR_SH

        self._phase = "connecting"
        self._reason = "正在安装 wireguard / openvpn …"
        try:
            out = await kali.run_simple(
                f"{MIRROR_SH}; timeout 120 apt-get update -o Acquire::http::Timeout=25 "
                "&& DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard openvpn",
                timeout=480, _wrap=False,
            )
            # 写入持久化包清单，kali 容器重建后 entrypoint 自动重装。
            try:
                existing: set[str] = set()
                if PKG_LIST_PATH.exists():
                    existing = {x.strip() for x in PKG_LIST_PATH.read_text(encoding="utf-8").splitlines() if x.strip()}
                added = [p for p in ("wireguard", "openvpn") if p not in existing]
                if added:
                    with PKG_LIST_PATH.open("a", encoding="utf-8", newline="\n") as f:
                        f.write("\n".join(added) + "\n")
            except Exception:
                pass
            det = await self.detect(force=True)
            self._phase = "idle"
            self._reason = "客户端安装完成" if det.get("wg") and det.get("openvpn") else "安装完成但部分组件未就绪，请看日志"
            self._logs = (out or "").splitlines()[-30:]
            return {"ok": bool(det.get("wg") and det.get("openvpn")), "detect": det,
                    "output": (out or "")[-1200:], "status": await self.status()}
        except Exception as e:
            self._phase = "error"
            self._reason = "安装失败：" + _safe_err(e)
            return {"ok": False, "error": self._reason, "status": await self.status()}

    # ---------------- 连接 / 断开 ----------------
    async def connect(self) -> dict[str, Any]:
        async with self._lock:
            typ = self.meta().get("type", "wireguard")
            self._phase = "connecting"
            self._reason = "正在建立隧道…"
            det = await self.detect(force=True)

            if det.get("tun") is False:
                self._phase = "error"
                self._reason = "Kali 缺少 /dev/net/tun，无法建立 VPN（需在 docker-compose 的 kali 服务映射 devices:/dev/net/tun 并重建容器）。"
                return {"ok": False, "error": self._reason, "detect": det, "status": await self.status()}
            if typ == "wireguard" and det.get("wg") is False:
                self._phase = "error"
                self._reason = "未安装 wireguard 客户端，请先点“安装 VPN 客户端”。"
                return {"ok": False, "error": self._reason, "detect": det, "status": await self.status()}
            if typ == "openvpn" and det.get("openvpn") is False:
                self._phase = "error"
                self._reason = "未安装 openvpn 客户端，请先点“安装 VPN 客户端”。"
                return {"ok": False, "error": self._reason, "detect": det, "status": await self.status()}

            from .kali import kali
            try:
                if typ == "wireguard":
                    if not WG_CONF.exists():
                        return {"ok": False, "error": "尚未保存 WireGuard 配置。", "status": await self.status()}
                    cmd = (
                        "mkdir -p /etc/wireguard && "
                        "cp /data/vpn/wg0.conf /etc/wireguard/wg0.conf && chmod 600 /etc/wireguard/wg0.conf && "
                        "wg-quick down wg0 >/dev/null 2>&1 || true; "
                        "wg-quick up wg0"
                    )
                    await kali.run_simple(cmd, timeout=45, _wrap=False)
                    await asyncio.sleep(5)
                else:
                    if not OVPN_CONF.exists():
                        return {"ok": False, "error": "尚未保存 OpenVPN 配置。", "status": await self.status()}
                    await kali.run_simple(
                        "pkill -f 'openvpn --config /data/vpn/client.ovpn' 2>/dev/null; sleep 1; "
                        "rm -f /data/vpn/openvpn.pid /data/vpn/openvpn.log",
                        timeout=15, _wrap=False,
                    )
                    cmd = (
                        "openvpn --config /data/vpn/client.ovpn --daemon "
                        "--writepid /data/vpn/openvpn.pid --log /data/vpn/openvpn.log"
                    )
                    if AUTH_FILE.exists() and AUTH_FILE.stat().st_size > 0:
                        cmd += " --auth-user-pass /data/vpn/auth.txt"
                    await kali.run_simple(cmd, timeout=20, _wrap=False)
                    await asyncio.sleep(8)

                active = await self.is_active(force=True)
                if not active:
                    logs = await self.tail_logs()
                    self._phase = "error"
                    self._reason = "隧道未建立，请检查配置、账号密码、端点与防火墙（见日志）。"
                    self._active = False
                    return {"ok": False, "error": self._reason, "logs": logs, "status": await self.status()}

                self._active = True
                self._phase = "connected"
                self._reason = "VPN 已连接，Kali 扫描流量经隧道出口"
                self._exit_ip = await self.check_exit()
                await self.tail_logs()
                egress = None
                if self.meta().get("egress_orch"):
                    egress = await self._start_egress()
                return {"ok": True, "exit_ip": self._exit_ip, "egress": egress,
                        "status": await self.status()}
            except Exception as e:
                self._active = False
                self._phase = "error"
                self._reason = "连接异常：" + _safe_err(e)
                logs = await self.tail_logs()
                return {"ok": False, "error": self._reason, "logs": logs, "status": await self.status()}

    async def disconnect(self) -> dict[str, Any]:
        async with self._lock:
            # 先把 orch 流量从 VPN 转发代理切回，再拆隧道，避免指向已失效的代理。
            await self._stop_egress()
            typ = self.meta().get("type", "wireguard")
            from .kali import kali
            try:
                if typ == "openvpn":
                    await kali.run_simple(
                        'if [ -f /data/vpn/openvpn.pid ]; then kill "$(cat /data/vpn/openvpn.pid)" 2>/dev/null || true; fi; '
                        "pkill -f 'openvpn --config /data/vpn/client.ovpn' 2>/dev/null || true",
                        timeout=20, _wrap=False,
                    )
                else:
                    await kali.run_simple("wg-quick down wg0 2>&1 || true", timeout=25, _wrap=False)
            except Exception as e:
                self._reason = "断开异常：" + _safe_err(e)
            self._active = False
            self._active_ts = 0.0
            self._phase = "idle"
            self._reason = "VPN 已断开，Kali 恢复直连 / HTTP 代理"
            self._exit_ip = ""
            return {"ok": True, "status": await self.status()}

    # ---------------- 控制台 egress（orch 经 Kali 转发代理走 VPN） ----------------
    def _egress_port(self) -> int:
        try:
            return max(1024, min(65535, int(self._meta.get("egress_port") or 3128)))
        except (TypeError, ValueError):
            return 3128

    def _squid_conf_path(self) -> Path:
        return VPN_DIR / "squid-egress.conf"

    async def _ensure_squid(self) -> bool:
        """按需在 Kali 安装 squid（可选 egress 依赖）；不写入持久化包清单，重建后按需重装。"""
        from .kali import kali, MIRROR_SH
        try:
            chk = await kali.run_simple(
                "command -v squid >/dev/null 2>&1 && echo yes || echo no",
                timeout=15, _wrap=False,
            )
            if "yes" in (chk or ""):
                return True
            await kali.run_simple(
                f"{MIRROR_SH}; timeout 120 apt-get update -o Acquire::http::Timeout=25 "
                "&& DEBIAN_FRONTEND=noninteractive apt-get install -y -qq squid",
                timeout=480, _wrap=False,
            )
            chk2 = await kali.run_simple(
                "command -v squid >/dev/null 2>&1 && echo yes || echo no",
                timeout=15, _wrap=False,
            )
            return "yes" in (chk2 or "")
        except Exception:
            return False

    async def _detect_tun_ip(self) -> str:
        from .kali import kali
        if self.meta().get("type", "wireguard") == "openvpn":
            iface = "tun0"
        else:
            iface = "wg0"
        cmd = f"ip -4 -o addr show {iface} 2>/dev/null | awk '{{print $4}}' | cut -d/ -f1 | head -n1"
        try:
            out = (await kali.run_simple(cmd, timeout=15, _wrap=False) or "").strip()
            return out if _valid_ip(out) else ""
        except Exception:
            return ""

    def _write_squid_conf(self, bind_ip: str = "") -> None:
        port = self._egress_port()
        lines = [
            "# soojoy-pt 自动生成：VPN egress 转发代理（d348），仅允许 docker 内网。",
            f"http_port 0.0.0.0:{port}",
            "cache deny all",
            # pid 放 Kali 本地 tmpfs（共享卷 /data 上的 pid 可能因降权/同步缺失，导致 -k shutdown 失败）
            "pid_filename /run/squid-egress.pid",
            "access_log none",
            f"cache_log {VPN_DIR}/squid-cache.log",
            "cache_store_log none",
            "logfile_rotate 0",
            "acl dockernet src 172.16.0.0/12 10.0.0.0/8 192.168.0.0/16 127.0.0.0/8",
            "http_access allow dockernet",
            "http_access deny all",
            "forwarded_for delete",
            "via off",
            "request_header_access X-Forwarded-For deny all",
            "request_header_access Via deny all",
            "request_header_access X-Cache deny all",
        ]
        if bind_ip:
            # 强制出站源 IP 为 VPN 接口地址，确保转发流量进入隧道。
            lines.append(f"tcp_outgoing_address {bind_ip}")
        self._squid_conf_path().write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(self._squid_conf_path(), 0o600)
        except Exception:
            pass

    async def _start_egress(self) -> dict[str, Any]:
        from .kali import kali
        from . import proxy_manager as pm_mod

        pm = pm_mod.proxy_manager
        port = self._egress_port()
        self._egress.update({"running": False, "error": "", "started_at": time.time()})
        if not await self._ensure_squid():
            self._egress.update({"error": "squid 安装失败，控制台 egress 未启用（Kali 扫描侧 VPN 不受影响）。"})
            return {"ok": False, "error": self._egress["error"], "egress": dict(self._egress)}

        bind_ip = await self._detect_tun_ip()
        self._write_squid_conf(bind_ip)
        conf = str(self._squid_conf_path())
        try:
            await kali.run_simple(f"mkdir -p {VPN_DIR} /run", timeout=15, _wrap=False)
            parse = await kali.run_simple(
                f"squid -k parse -f {conf} 2>&1 | tail -n 5", timeout=30, _wrap=False,
            )
            if "FATAL" in (parse or ""):
                raise RuntimeError("squid 配置校验失败：" + (parse or "")[-300:])
            # 先优雅关停旧实例，再按精确进程名兜底（pkill -x 只匹配进程名，不会匹配执行命令的 shell；
            # 切勿用 pkill -f 'squid -f ...'，模式串会命中 SSH 远程 shell 自身而中断启动）。
            await kali.run_simple(
                f"squid -k shutdown -f {conf} 2>/dev/null; sleep 2; "
                f"pkill -x squid 2>/dev/null; pkill -x squid-1 2>/dev/null; sleep 1; "
                f"pkill -9 -x squid 2>/dev/null; pkill -9 -x squid-1 2>/dev/null; sleep 1; "
                f"rm -f /run/squid-egress.pid; "
                f"squid -f {conf} 2>&1 | tail -n 5; sleep 3",
                timeout=45, _wrap=False,
            )

            def _pick_ip(txt: str) -> str:
                m = pm_mod._IPV4_RE.search(txt or "")
                return m.group(0) if m else ""

            # 国内回显源优先（http 3322 最稳），海外源兜底；正则提取，兼容纯文本/JSON/带说明文本。
            local_cmd = (
                f"curl -s -x http://127.0.0.1:{port} --max-time 8 http://ip.3322.net "
                f"|| curl -s -x http://127.0.0.1:{port} --max-time 10 https://api.ipify.org || true"
            )
            local = await kali.run_simple(local_cmd, timeout=24, _wrap=False)
            local_ip = _pick_ip((local or "").strip())
            if not _valid_ip(local_ip):
                # 隧道路由 / DNS 收敛可能需要几秒，重试一次。
                await asyncio.sleep(4)
                local = await kali.run_simple(local_cmd, timeout=24, _wrap=False)
                local_ip = _pick_ip((local or "").strip())

            url = f"http://kali:{port}"
            pm.set_vpn_egress(url)
            exit_ip = ""
            try:
                info = await pm_mod.fetch_ip_via(url, timeout=12)
                exit_ip = info.get("ip", "")
            except Exception:
                exit_ip = ""
            ok_ip = exit_ip or (_valid_ip(local_ip) and local_ip) or ""
            self._egress.update({
                "running": True,
                "url": url,
                "bind_ip": bind_ip,
                "exit_ip": ok_ip,
                "error": "" if ok_ip else "代理已启动，但出口检测失败（VPN 可能未放行 TCP/443 或隧道未完全就绪）。",
            })
            return {"ok": bool(ok_ip), "egress": dict(self._egress), "exit_ip": ok_ip}
        except Exception as e:
            err = _safe_err(e)
            self._egress.update({"running": False, "error": err})
            pm.set_vpn_egress(None)
            return {"ok": False, "error": err, "egress": dict(self._egress)}

    async def _stop_egress(self) -> None:
        from .kali import kali
        from .proxy_manager import proxy_manager as pm

        conf = str(self._squid_conf_path())
        try:
            await kali.run_simple(
                f"squid -k shutdown -f {conf} 2>/dev/null; sleep 2; "
                f"pkill -x squid 2>/dev/null; pkill -x squid-1 2>/dev/null; sleep 1; "
                f"pkill -9 -x squid 2>/dev/null; pkill -9 -x squid-1 2>/dev/null; true",
                timeout=25, _wrap=False,
            )
        except Exception:
            pass
        pm.set_vpn_egress(None)
        self._egress.update({
            "running": False, "url": "", "exit_ip": "", "bind_ip": "", "error": "",
            "stopped_at": time.time(),
        })

    async def set_egress(self, enabled: bool) -> dict[str, Any]:
        with self._thread_lock:
            self._meta["egress_orch"] = bool(enabled)
            self._save_meta()
        self._egress["enabled"] = bool(enabled)
        if enabled:
            active = await self.is_active(force=True)
            if not active:
                return {"ok": False, "error": "请先连接 VPN，再开启控制台 egress。",
                        "status": await self.status()}
            r = await self._start_egress()
            return {"ok": bool(r.get("ok")), "error": r.get("error", ""),
                    "egress": r.get("egress"), "status": await self.status()}
        await self._stop_egress()
        return {"ok": True, "status": await self.status()}

    async def status(self) -> dict[str, Any]:
        # 活跃状态做一次轻量实时探测（内部 5s 缓存）；失败不影响返回。
        try:
            active = await self.is_active()
        except Exception:
            active = self._active
        if active and self._phase != "connecting":
            self._phase = "connected"
        elif not active and self._phase == "connected":
            self._phase = "idle"
        return {
            "ok": True,
            "active": bool(active),
            "phase": self._phase,
            "reason": self._reason,
            "exit_ip": self._exit_ip,
            "logs": self._logs[-40:],
            "detect": self._detect_cache or await self.detect(),
            "config": self.public_config(),
            "egress": dict(self._egress),
        }

    async def auto_connect_if_enabled(self) -> None:
        try:
            await asyncio.sleep(15)
            if self.meta().get("auto_connect") and (WG_CONF.exists() or OVPN_CONF.exists()):
                await self.connect()
        except Exception:
            pass


vpn_manager = VpnManager()


async def auto_connect_if_enabled() -> None:
    """模块级异步包装，供 main.py startup 用 create_task 调用。"""
    await vpn_manager.auto_connect_if_enabled()


def is_kali_vpn_active() -> bool:
    """模块级同步包装，供 proxy_manager 包装 kali 命令时判断 VPN 是否接管。"""
    return vpn_manager.is_kali_vpn_active()


router = APIRouter(prefix="/api/vpn", tags=["vpn"])


@router.get("/status")
async def vpn_status():
    return await vpn_manager.status()


@router.get("/config")
async def vpn_config():
    return {"ok": True, "config": vpn_manager.reveal()}


@router.put("/config")
async def vpn_save(body: dict = Body(default={})):
    return await vpn_manager.save_config(body or {})


@router.post("/connect")
async def vpn_connect():
    return await vpn_manager.connect()


@router.post("/disconnect")
async def vpn_disconnect():
    return await vpn_manager.disconnect()


@router.post("/install")
async def vpn_install():
    return await vpn_manager.install()


@router.post("/check-exit")
async def vpn_check_exit():
    ip = await vpn_manager.check_exit()
    return {"ok": bool(_valid_ip(ip)), "exit_ip": ip}


@router.post("/egress")
async def vpn_egress(body: dict = Body(default={})):
    return await vpn_manager.set_egress(bool((body or {}).get("enabled")))
