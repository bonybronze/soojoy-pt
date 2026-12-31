"""Kali 执行容器的 SSH 客户端 + 工具目录与按需/批量安装。

- 单连接复用，每个命令开一个 channel；
- run_stream 逐块回调 stdout/stderr，供 SSE 实时推送；
- ensure_tool 在二进制缺失时按需 apt 安装（安装过程同样流式可见）；
- TOOL_CATALOG 按类别组织全部工具，供前端折叠展示；
- start_install 走 kali 容器内 setsid 后台 apt，状态写共享卷 /data/apt-job.json，
  日志 /data/apt-install.log，orch 重启也能轮询；成功安装的包写入
  /data/kali-packages.list，kali 容器重建后由 entrypoint 自动重装。
"""
from __future__ import annotations

import asyncio
import base64
import shlex
import time
from typing import Awaitable, Callable

import asyncssh

from . import config, proxy_manager

# ---------------------------------------------------------------------------
# 工具目录：category -> 工具列表。每个工具唯一 bin；pkg 为 apt 包名（可与 bin 不同）。
# 新增工具只需在这里加一行，前端折叠、安装、状态探测都会自动覆盖。
# ---------------------------------------------------------------------------
CATEGORIES: list[dict] = [
    {
        "id": "recon", "name": "信息收集", "icon": "◎",
        "tools": [
            {"bin": "nmap", "pkg": "nmap", "name": "Nmap", "desc": "端口/服务/版本扫描，支持 NSE 脚本"},
            {"bin": "naabu", "pkg": "naabu", "name": "Naabu", "desc": "高速端口发现（ProjectDiscovery），可与 httpx 串联"},
            {"bin": "masscan", "pkg": "masscan", "name": "Masscan", "desc": "超高速端口扫描（大范围）"},
            {"bin": "rustscan", "pkg": "rustscan", "name": "RustScan", "desc": "快速端口发现，可对接 nmap"},
            {"bin": "subfinder", "pkg": "subfinder", "name": "Subfinder", "desc": "被动子域名枚举"},
            {"bin": "amass", "pkg": "amass", "name": "Amass", "desc": "资产发现与子域收集"},
            {"bin": "whatweb", "pkg": "whatweb", "name": "WhatWeb", "desc": "Web 指纹识别（CMS/框架/中间件）"},
            {"bin": "dig", "pkg": "dnsutils", "name": "dig", "desc": "DNS 查询（A/NS/MX/TXT 等）"},
            {"bin": "whois", "pkg": "whois", "name": "whois", "desc": "域名注册信息查询"},
            {"bin": "theharvester", "pkg": "theharvester", "name": "theHarvester", "desc": "邮箱/子域/主机收集"},
            {"bin": "traceroute", "pkg": "traceroute", "name": "traceroute", "desc": "路由路径追踪"},
        ],
    },
    {
        "id": "web", "name": "Web 扫描与利用", "icon": "◈",
        "tools": [
            {"bin": "ffuf", "pkg": "ffuf", "name": "ffuf", "desc": "目录/参数/虚拟主机模糊测试"},
            {"bin": "gobuster", "pkg": "gobuster", "name": "Gobuster", "desc": "目录、DNS、VHost 爆破"},
            {"bin": "dirb", "pkg": "dirb", "name": "Dirb", "desc": "经典 Web 目录扫描"},
            {"bin": "nikto", "pkg": "nikto", "name": "Nikto", "desc": "Web 服务器漏洞扫描"},
            {"bin": "wfuzz", "pkg": "wfuzz", "name": "Wfuzz", "desc": "Web 模糊测试（参数/目录）"},
            {"bin": "sqlmap", "pkg": "sqlmap", "name": "SQLMap", "desc": "SQL 注入检测与利用"},
            {"bin": "nuclei", "pkg": "nuclei", "name": "Nuclei", "desc": "模板化漏洞扫描（POC 丰富）"},
            {"bin": "httpx", "pkg": "httpx-toolkit", "alt": "httpx-toolkit", "name": "httpx", "desc": "HTTP 探测、状态码与标题批量识别（Kali 包名/二进制为 httpx-toolkit，自动补 httpx 软链）"},
            {"bin": "katana", "pkg": "katana", "name": "Katana", "desc": "下一代 Web 爬虫"},
            {"bin": "dalfox", "pkg": "dalfox", "name": "Dalfox", "desc": "XSS 扫描与参数挖掘（含盲 XSS 回调）"},
            {"bin": "arjun", "pkg": "arjun", "name": "Arjun", "desc": "HTTP 隐藏参数发现"},
            {"bin": "feroxbuster", "pkg": "feroxbuster", "name": "Feroxbuster", "desc": "递归目录/文件暴力枚举（多线程）"},
            {"bin": "dirsearch", "pkg": "dirsearch", "name": "Dirsearch", "desc": "Web 路径与文件爆破"},
            {"bin": "wafw00f", "pkg": "wafw00f", "name": "WAFW00F", "desc": "识别目标 WAF/防护设备"},
            {"bin": "wpscan", "pkg": "wpscan", "name": "WPScan", "desc": "WordPress 漏洞/用户/插件扫描"},
        ],
    },
    {
        "id": "brute", "name": "口令与哈希", "icon": "⚿",
        "tools": [
            {"bin": "hydra", "pkg": "hydra", "name": "Hydra", "desc": "在线服务口令爆破（SSH/FTP/HTTP 等）"},
            {"bin": "medusa", "pkg": "medusa", "name": "Medusa", "desc": "并行在线口令爆破"},
            {"bin": "john", "pkg": "john", "name": "John the Ripper", "desc": "离线哈希破解"},
            {"bin": "hashcat", "pkg": "hashcat", "name": "Hashcat", "desc": "GPU/CPU 哈希破解"},
            {"bin": "hash-identifier", "pkg": "hash-identifier", "name": "Hash Identifier", "desc": "识别哈希类型（MD5/SHA/NTLM 等）"},
            {"bin": "cewl", "pkg": "cewl", "name": "CeWL", "desc": "从网页爬取生成自定义密码字典"},
            {"bin": "crunch", "pkg": "crunch", "name": "Crunch", "desc": "自定义字典生成"},
        ],
    },
    {
        "id": "exploit", "name": "漏洞利用与检索", "icon": "⚠",
        "tools": [
            {"bin": "searchsploit", "pkg": "exploitdb", "name": "SearchSploit", "desc": "Exploit-DB 本地漏洞库检索"},
            {"bin": "msfconsole", "pkg": "metasploit-framework", "name": "Metasploit", "desc": "渗透测试框架（体积较大）"},
        ],
    },
    {
        "id": "post", "name": "后渗透与运维", "icon": "⇄",
        "tools": [
            {"bin": "nc", "pkg": "netcat-openbsd", "name": "netcat", "desc": "TCP/UDP 连接、端口监听与数据传输"},
            {"bin": "socat", "pkg": "socat", "name": "Socat", "desc": "双向数据转发/反弹通道"},
            {"bin": "impacket-smbclient", "pkg": "impacket-scripts", "name": "Impacket", "desc": "SMB/WMI/Kerberos 等协议工具集"},
            {"bin": "enum4linux-ng", "pkg": "enum4linux-ng", "name": "enum4linux-ng", "desc": "Windows/Samba 枚举（用户/共享/策略）"},
            {"bin": "smbclient", "pkg": "smbclient", "name": "smbclient", "desc": "SMB/CIFS 共享访问与枚举"},
            {"bin": "ldapsearch", "pkg": "ldap-utils", "name": "ldapsearch", "desc": "LDAP/AD 查询（用户、组、SPN）"},
            {"bin": "responder", "pkg": "responder", "name": "Responder", "desc": "LLMNR/NBT-NS/mDNS 投毒与哈希捕获（仅授权内网）"},
            {"bin": "evil-winrm", "pkg": "evil-winrm", "name": "Evil-WinRM", "desc": "Windows WinRM 交互式利用"},
            {"bin": "python3", "pkg": "python3", "name": "Python 3", "desc": "脚本运行时"},
            {"bin": "curl", "pkg": "curl", "name": "curl", "desc": "HTTP/HTTPS 客户端"},
            {"bin": "wget", "pkg": "wget", "name": "wget", "desc": "文件下载工具"},
        ],
    },
    {
        "id": "wireless", "name": "无线与抓包", "icon": "⌁",
        "tools": [
            {"bin": "aircrack-ng", "pkg": "aircrack-ng", "name": "Aircrack-ng", "desc": "WiFi 审计与握手破解（含 airodump-ng / airmon-ng）"},
            {"bin": "iw", "pkg": "iw", "name": "iw", "desc": "无线接口查询与扫描（iw dev / iw list，WiFi 模块自检依赖）"},
            {"bin": "hcxdumptool", "pkg": "hcxdumptool", "name": "hcxdumptool", "desc": "抓 PMKID / 握手包（比 airodump-ng 更省事，适合无客户端 AP）"},
            {"bin": "hcxpcapngtool", "pkg": "hcxtools", "name": "hcxtools", "desc": "把抓包转成 hashcat 22000（PMKID/EAPOL），WiFi 握手破解前置"},
            {"bin": "lsusb", "pkg": "usbutils", "name": "USB 总线查看", "desc": "确认 USB 无线网卡是否已直通进容器（lsusb）"},
            {"bin": "reaver", "pkg": "reaver", "name": "Reaver", "desc": "WPS PIN 攻击"},
            {"bin": "tshark", "pkg": "tshark", "name": "TShark", "desc": "命令行网络协议分析（Wireshark CLI）"},
        ],
    },
    {
        "id": "base", "name": "基础与系统", "icon": "⚙",
        "tools": [
            {"bin": "ping", "pkg": "iputils-ping", "name": "ping", "desc": "ICMP 连通性测试"},
            {"bin": "ip", "pkg": "iproute2", "name": "ip", "desc": "网卡/路由/地址管理"},
            {"bin": "ss", "pkg": "iproute2", "name": "ss", "desc": "套接字与连接查看"},
            {"bin": "netstat", "pkg": "net-tools", "name": "netstat", "desc": "网络连接/路由表（经典）"},
            {"bin": "ssh", "pkg": "openssh-client", "name": "ssh", "desc": "SSH 客户端"},
            {"bin": "xxd", "pkg": "xxd", "name": "xxd", "desc": "十六进制查看与编辑"},
            {"bin": "git", "pkg": "git", "name": "Git", "desc": "版本控制"},
        ],
    },
]

# d355：软件源自愈片段。旧镜像 baked 的 tuna、旧 .env 的 aliyun、上游 http.kali.org 都会让
# 22MB 索引拉两分钟不动；装任何工具前先把源换成 USTC（备份原文件，幂等）。
MIRROR_SH = r"""
for f in /etc/apt/sources.list.d/kali.sources /etc/apt/sources.list; do
  [ -f "$f" ] || continue
  if grep -qE 'mirrors\.tuna\.tsinghua\.edu\.cn/kali|http\.kali\.org/kali|mirrors\.aliyun\.com/kali' "$f"; then
    cp -f "$f" "/etc/apt/$(basename "$f").bak-ptmirror" 2>/dev/null || true
    sed -i -E 's#https?://(mirrors\.tuna\.tsinghua\.edu\.cn|http\.kali\.org|mirrors\.aliyun\.com)/kali#http://mirrors.ustc.edu.cn/kali#g' "$f"
    grep -qE 'mirrors\.ustc\.edu\.cn/kali' "$f" && echo "[pt] 软件源已切到 USTC（原源备份 /etc/apt/$(basename "$f").bak-ptmirror）" || echo "[pt] 软件源改写失败，请检查 $f"
  fi
done
""".strip()

# bin -> (apt 包名, 二进制名)，供旧逻辑（ensure_tool / tools.py）复用。
TOOL_PACKAGES: dict[str, tuple[str, str]] = {}
for _cat in CATEGORIES:
    for _t in _cat["tools"]:
        TOOL_PACKAGES[_t["bin"]] = (_t["pkg"], _t["bin"])

ALL_BINS = list(TOOL_PACKAGES.keys())
ALL_PKGS = sorted({p for p, _ in TOOL_PACKAGES.values()})

# 主命令名 -> 实际备用二进制名（如新版 Kali 的 httpx-toolkit 包只提供 httpx-toolkit）。
# 探测时二者任一存在即视为已安装；缺失主命令时由 ensure_alias / 状态脚本补兼容软链。
ALT_BINS: dict[str, str] = {}
for _cat in CATEGORIES:
    for _t in _cat["tools"]:
        if _t.get("alt"):
            ALT_BINS[_t["bin"]] = _t["alt"]

# 后台安装 worker（在 kali 容器内运行；/data 为共享持久化卷）。
_WORKER_SH = r'''#!/usr/bin/env bash
set -u
JOB=/data/apt-job.json
LOG=/data/apt-install.log
PKGLIST=/data/kali-packages.list
LABEL="$1"; shift
PKGS=("$@")
mkdir -p /data
STARTED=$(date +%s)
printf '{"state":"running","label":"%s","started":%s,"total":%d,"ok":0,"fail":0,"current":"%s"}\n' \
  "$LABEL" "$STARTED" "${#PKGS[@]}" "${PKGS[0]:-}" > "$JOB"
: > "$LOG"
export DEBIAN_FRONTEND=noninteractive
# d355：先自愈软件源（旧镜像/旧 .env 的 tuna、aliyun、http.kali.org 一律换 USTC），否则
# 22MB 索引在 tuna 上能两分钟零字节，后台任务看起来永远不动。
for f in /etc/apt/sources.list.d/kali.sources /etc/apt/sources.list; do
  [ -f "$f" ] || continue
  if grep -qE 'mirrors\.tuna\.tsinghua\.edu\.cn/kali|http\.kali\.org/kali|mirrors\.aliyun\.com/kali' "$f"; then
    cp -f "$f" "/etc/apt/$(basename "$f").bak-ptmirror" 2>/dev/null || true
    sed -i -E 's#https?://(mirrors\.tuna\.tsinghua\.edu\.cn|http\.kali\.org|mirrors\.aliyun\.com)/kali#http://mirrors.ustc.edu.cn/kali#g' "$f"
    echo "== 软件源已切到 USTC ==" >> "$LOG"
  fi
done
echo "== apt-get update ==" >> "$LOG"
timeout 120 apt-get update -o Acquire::http::Timeout=25 -o Acquire::Retries=1 >> "$LOG" 2>&1
OK=0; FAIL=0; CURRENT=""
FAILED=()
for p in "${PKGS[@]}"; do
  CURRENT="$p"
  echo "== install $p ==" >> "$LOG"
  if apt-get install -y --no-install-recommends "$p" >> "$LOG" 2>&1; then
    OK=$((OK+1)); echo "$p" >> "$PKGLIST"
  else
    FAIL=$((FAIL+1)); FAILED+=("$p")
  fi
  FAIL_JSON=""
  if [ "${#FAILED[@]}" -gt 0 ]; then
    FAIL_JSON=$(printf '"%s",' "${FAILED[@]}" | sed 's/,$//')
  fi
  printf '{"state":"running","label":"%s","started":%s,"total":%d,"ok":%d,"fail":%d,"current":"%s","failed":[%s]}\n' \
    "$LABEL" "$STARTED" "${#PKGS[@]}" "$OK" "$FAIL" "$CURRENT" "$FAIL_JSON" > "$JOB"
done
FAIL_JSON=""
if [ "${#FAILED[@]}" -gt 0 ]; then
  FAIL_JSON=$(printf '"%s",' "${FAILED[@]}" | sed 's/,$//')
fi
printf '{"state":"done","label":"%s","started":%s,"finished":%s,"total":%d,"ok":%d,"fail":%d,"failed":[%s]}\n' \
  "$LABEL" "$STARTED" "$(date +%s)" "${#PKGS[@]}" "$OK" "$FAIL" "$FAIL_JSON" > "$JOB"
'''

OutputCallback = Callable[[str, str], Awaitable[None]]


class KaliClient:
    def __init__(self):
        self._conn: asyncssh.SSHClientConnection | None = None
        self._lock = asyncio.Lock()
        self._installed: set[str] = set()

    async def connect(self) -> asyncssh.SSHClientConnection:
        if self._conn is not None and not self._conn.is_closed():
            return self._conn
        async with self._lock:
            if self._conn is not None and not self._conn.is_closed():
                return self._conn
            last_err = None
            for attempt in range(1, 4):
                try:
                    self._conn = await asyncssh.connect(
                        host=config.settings.kali_host,
                        port=config.settings.kali_port,
                        username=config.settings.kali_user,
                        password=config.settings.kali_password,
                        known_hosts=None,
                        connect_timeout=config.settings.kali_ssh_timeout,
                        login_timeout=config.settings.kali_ssh_timeout,
                    )
                    return self._conn
                except Exception as e:
                    last_err = e
                    self._conn = None
                    if attempt < 3:
                        await asyncio.sleep(2)
            raise last_err

    async def run_simple(self, command: str, timeout: int = 15, *, _wrap: bool = True) -> str:
        # d348：代理模式下统一注入代理环境变量 / nmap -sT 降级 / proxychains 包装。
        if _wrap:
            command = proxy_manager.wrap_command(command)
        conn = await self.connect()
        result = await asyncio.wait_for(conn.run(command, check=False), timeout=timeout)
        return (result.stdout or "") + (result.stderr or "")

    async def run_stream(
        self,
        command: str,
        on_output: OutputCallback,
        timeout: int | None = None,
        stop_event: asyncio.Event | None = None,
        pty: bool = False,
        idle_timeout: float | None = None,
        on_idle: Callable[..., Awaitable[None]] | None = None,
        _wrap: bool = True,
    ) -> dict:
        # d348：代理模式下统一包装（与 run_simple 同一注入点）。
        if _wrap:
            command = proxy_manager.wrap_command(command)
        conn = await self.connect()
        timeout = timeout or config.settings.tool_timeout
        started = time.time()
        # pty=True：分配伪终端。多数命令在管道（非 TTY）下会块缓冲 stdout，
        # 且 nmap/whatweb 等进度类工具在非 TTY 不刷新进度；PTY 下按行输出、
        # 可接收 Ctrl+C 让前台进程优雅退出（如 nmap 中断时仍打印已发现结果）。
        create_kwargs: dict = {}
        if pty:
            create_kwargs.update(term_type="xterm-256color", term_size=(240, 50))
        proc = await conn.create_process(command, **create_kwargs)

        last_output = time.time()
        total_bytes = 0

        async def pump(stream, name: str):
            nonlocal last_output, total_bytes
            if stream is None:
                return
            try:
                while True:
                    chunk = await stream.read(4096)
                    if not chunk:
                        break
                    last_output = time.time()
                    total_bytes += len(chunk)
                    await on_output(name, chunk)
            except (asyncssh.Error, ConnectionError, asyncio.IncompleteReadError):
                pass

        t_out = asyncio.create_task(pump(proc.stdout, "stdout"))
        t_err = asyncio.create_task(pump(proc.stderr, "stderr"))
        wait_task = asyncio.create_task(proc.wait())
        stop_task = asyncio.create_task(stop_event.wait()) if stop_event is not None else None

        async def idle_loop():
            # 长命令（爆破/扫描）长时间无输出时周期性回调，供前端提示“仍在运行”，
            # 避免 tail 缓冲或脚本不打印进度时界面像卡死。
            last_beat = time.time()
            while True:
                await asyncio.sleep(1.0)
                if wait_task.done():
                    return
                now = time.time()
                if (on_idle and idle_timeout and (now - last_output) >= idle_timeout
                        and (now - last_beat) >= idle_timeout):
                    last_beat = now
                    try:
                        await on_idle(round(now - started, 1), total_bytes)
                    except Exception:
                        pass

        t_idle = asyncio.create_task(idle_loop()) if (on_idle and idle_timeout) else None

        timed_out = False
        killed = False
        try:
            waiters = {wait_task}
            if stop_task is not None:
                waiters.add(stop_task)
            done, _pending = await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)

            if stop_task is not None and stop_task in done and not wait_task.done():
                killed = True
                # PTY 下先送 Ctrl+C（SIGINT 给前台进程组），给 3 秒优雅退出，再强杀。
                if pty and getattr(proc, "stdin", None) is not None:
                    try:
                        proc.stdin.write(b"\x03")
                        await asyncio.wait_for(asyncio.shield(wait_task), timeout=3.0)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                else:
                    proc.kill()
            elif wait_task not in done:
                timed_out = True
                proc.kill()

            await asyncio.gather(*[t for t in (t_out, t_err) if t is not None], return_exceptions=True)
            try:
                rc = proc.exit_status
            except Exception:
                rc = -1
        finally:
            for t in (t_out, t_err, wait_task, t_idle):
                if t is not None and not t.done():
                    t.cancel()
            if stop_task is not None and not stop_task.done():
                stop_task.cancel()

        return {
            "rc": rc,
            "timed_out": timed_out,
            "killed": killed,
            "duration": round(time.time() - started, 2),
        }

    async def is_installed(self, binary: str) -> bool:
        if binary in self._installed:
            return True
        alt = ALT_BINS.get(binary)
        try:
            cmd = f"command -v {shlex.quote(binary)}"
            if alt:
                cmd += f" || command -v {shlex.quote(alt)}"
            out = await self.run_simple(cmd, timeout=10)
            ok = bool(out.strip())
        except Exception:
            ok = False
        if ok:
            self._installed.add(binary)
        return ok

    async def ensure_alias(self, binary: str) -> bool:
        """主命令缺失但备用二进制存在时，在 /usr/local/bin 补兼容软链（httpx -> httpx-toolkit）。"""
        alt = ALT_BINS.get(binary)
        if not alt:
            return False
        try:
            out = await self.run_simple(
                f'if ! command -v {shlex.quote(binary)} >/dev/null 2>&1 && '
                f'command -v {shlex.quote(alt)} >/dev/null 2>&1; then '
                f'ln -sf "$(command -v {shlex.quote(alt)})" '
                f'/usr/local/bin/{shlex.quote(binary)} && echo linked; fi',
                timeout=10,
            )
            return "linked" in out
        except Exception:
            return False

    async def normalize_mirror(self) -> bool:
        """d355：把容器里的 apt 源自愈到 USTC。

        容器镜像里 baked 的源是 tuna、部分客户 .env 仍是 aliyun/http.kali.org，而 OTA 只更新
        app/ 文件不会改 .env；每次启动跑一次，装工具前就不会再卡在 22MB 索引上。
        """
        try:
            await self.run_simple(MIRROR_SH, timeout=20, _wrap=False)
            return True
        except Exception:
            return False

    async def ensure_tool(self, binary: str, on_output: OutputCallback) -> bool:
        """缺失则按需 apt 安装；安装日志通过 on_output 实时推送。"""
        if await self.is_installed(binary):
            await self.ensure_alias(binary)
            return True
        pkg, _ = TOOL_PACKAGES.get(binary, (binary, binary))
        await on_output(
            "stdout",
            f"[pt] 未检测到 {binary}，开始按需安装：apt-get install -y {pkg}\n",
        )
        # d355：先自愈软件源再更新（tuna/aliyun/http.kali.org → USTC），update 给 120 秒上限。
        # d354：分步 + 可见进度（原来 apt-get update -qq 全程静默，加上 apt 非 TTY 缓冲，
        # 前端会长时间零输出；这里每阶段先回显一行，update 用 sed -u 逐行刷新）。
        cmd = (
            f'echo "[pt] 0/2 检查软件源后端到端（tuna 慢时自动切 USTC）"; {MIRROR_SH}; '
            f'echo "[pt] 1/2 更新软件源（镜像慢时约 20–90 秒）"; '
            '(timeout 120 apt-get update -o Acquire::http::Timeout=25 -o Acquire::Retries=1 '
            '2>&1 | sed -u "s/^/[apt] /" || echo "[pt] 软件源更新超时，改用已有索引继续"); '
            f'echo "[pt] 2/2 下载并安装 {pkg}（解包阶段可能数十秒无新行）"; '
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
            f"-o Acquire::http::Timeout=25 {shlex.quote(pkg)}"
        )
        result = await self.run_stream(cmd, on_output, timeout=900)
        if result["rc"] == 0 and await self.is_installed(binary):
            self._installed.add(binary)
            await self.ensure_alias(binary)
            await self._strip_file_caps(binary)
            await self._record_pkg(pkg)
            await on_output("stdout", f"[pt] {binary} 安装完成。\n")
            return True
        await on_output("stderr", f"[pt] {binary} 安装失败（exit={result['rc']}）。\n")
        return False

    async def _record_pkg(self, pkg: str):
        """把成功安装的包追加到共享卷清单，供 kali 容器重建后自动重装。"""
        try:
            await self.run_simple(
                f"mkdir -p /data && touch /data/kali-packages.list && "
                f"grep -qxF {shlex.quote(pkg)} /data/kali-packages.list || "
                f"echo {shlex.quote(pkg)} >> /data/kali-packages.list",
                timeout=10,
            )
        except Exception:
            pass

    async def _strip_file_caps(self, binary: str):
        try:
            out = await self.run_simple(
                f"readlink -f \"$(command -v {shlex.quote(binary)})\"", timeout=10
            )
            real = out.strip().splitlines()[-1].strip() if out.strip() else ""
            if real.startswith("/"):
                await self.run_simple(
                    f"setcap -r {shlex.quote(real)} 2>/dev/null || true", timeout=10
                )
        except Exception:
            pass

    async def installed_status(self) -> dict[str, bool]:
        binaries = ALL_BINS
        if not binaries:
            return {}
        # 每个工具一段：主命令或 alt 二进制存在即视为已安装；
        # 仅 alt 存在时顺手补 /usr/local/bin 兼容软链，保证 agent/终端直接调主命令。
        blocks = []
        for b in binaries:
            alt = ALT_BINS.get(b)
            if alt:
                blocks.append(
                    f'if command -v {shlex.quote(b)} >/dev/null 2>&1; then '
                    f'echo {shlex.quote(b)}=1; '
                    f'elif command -v {shlex.quote(alt)} >/dev/null 2>&1; then '
                    f'ln -sf "$(command -v {shlex.quote(alt)})" /usr/local/bin/{shlex.quote(b)}; '
                    f'echo {shlex.quote(b)}=1; else echo {shlex.quote(b)}=0; fi'
                )
            else:
                blocks.append(
                    f'if command -v {shlex.quote(b)} >/dev/null 2>&1; then '
                    f'echo {shlex.quote(b)}=1; else echo {shlex.quote(b)}=0; fi'
                )
        cmd = "; ".join(blocks)
        try:
            out = await self.run_simple(cmd, timeout=25)
        except Exception:
            return {b: False for b in binaries}
        status = {b: False for b in binaries}
        for line in out.splitlines():
            if "=" in line:
                name, val = line.strip().split("=", 1)
                status[name] = val == "1"
                if val == "1":
                    self._installed.add(name)
        return status

    async def catalog_status(self) -> dict:
        """分类目录 + 每个工具安装状态 + 后台安装任务状态。"""
        status = await self.installed_status()
        categories = []
        installed_count = 0
        total = 0
        for cat in CATEGORIES:
            tools = []
            for t in cat["tools"]:
                on = bool(status.get(t["bin"]))
                installed_count += 1 if on else 0
                total += 1
                tools.append({**t, "installed": on})
            categories.append({**{k: v for k, v in cat.items() if k != "tools"}, "tools": tools})
        job = await self.install_status()
        return {
            "categories": categories,
            "total": total,
            "installed": installed_count,
            "job": job,
        }

    # ---------------- 后台批量安装 ----------------
    async def _ensure_worker(self):
        b64 = base64.b64encode(_WORKER_SH.encode("utf-8")).decode("ascii")
        await self.run_simple(
            f"mkdir -p /data && echo {b64} | base64 -d > /data/apt-worker.sh && "
            "sed -i 's/\\r$//' /data/apt-worker.sh && chmod +x /data/apt-worker.sh",
            timeout=15,
        )

    async def start_install(self, packages: list[str], label: str) -> dict:
        packages = sorted({p for p in packages if p})
        if not packages:
            return {"started": False, "reason": "没有需要安装的包"}
        current = await self.install_status()
        if current and current.get("state") == "running":
            return {"started": False, "reason": "已有安装任务在进行中", "job": current}
        await self._ensure_worker()
        quoted = " ".join(shlex.quote(p) for p in packages)
        # setsid 脱离 SSH 会话；stdio 全部重定向，channel 关闭后 apt 继续跑。
        cmd = (
            f"setsid bash /data/apt-worker.sh {shlex.quote(label)} {quoted} "
            "</dev/null >/dev/null 2>&1 &"
        )
        await self.run_simple(cmd, timeout=15)
        await asyncio.sleep(1.2)
        return {"started": True, "job": await self.install_status()}

    async def install_category(self, cat_id: str) -> dict:
        cat = next((c for c in CATEGORIES if c["id"] == cat_id), None)
        if not cat:
            return {"started": False, "reason": "未知分类"}
        pkgs = sorted({t["pkg"] for t in cat["tools"]})
        return await self.start_install(pkgs, f"分类安装 · {cat['name']}")

    async def install_all_curated(self) -> dict:
        return await self.start_install(ALL_PKGS, "一键安装全部精选工具")

    async def install_kali_large(self) -> dict:
        # Kali 官方完整大合集（含桌面与大量工具，体积约 10GB+）。
        return await self.start_install(["kali-linux-large"], "完整 Kali 大合集 kali-linux-large")

    async def install_status(self) -> dict | None:
        try:
            out = await self.run_simple(
                "echo '__JOB__'; cat /data/apt-job.json 2>/dev/null; "
                "echo '__LOG__'; tail -c 4000 /data/apt-install.log 2>/dev/null",
                timeout=15,
            )
        except Exception:
            return None
        if "__JOB__" not in out:
            return None
        _, rest = out.split("__JOB__", 1)
        job_part, _, log_part = rest.partition("__LOG__")
        import json
        job = None
        for line in job_part.strip().splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    job = json.loads(line)
                except Exception:
                    pass
        if job is not None:
            job["log_tail"] = log_part.strip()[-4000:]
        return job


kali = KaliClient()
