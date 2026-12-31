"""Web 终端：在 Kali 容器内执行命令的流式通道（NDJSON）+ 命令/路径补全。

设计要点：
- 每条命令经 SSH exec 执行并分配 PTY（240x50，行缓冲/进度刷新/Ctrl+C），
  后端为每个浏览器会话维护 cwd，通过在命令末尾追加 PWD 哨兵实现 ``cd`` 跨命令保持；
  PTY 输出统一经 _AnsiFilter 剥离颜色码并规范化 CR；
- 复用 kali.run_stream 实时回传 stdout/stderr，stop_event 可中断；
- 破坏性命令仍走 guard.check_command 硬拦截；所有命令写审计日志（敏感参数脱敏）；
- 人工 shell 通道不做目标白名单（与一键扫描/AI 自动执行的强制白名单不同），
  白名单只约束自动化扫描入口；操作者对自己输入的命令负责。
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import shlex
import time
import uuid
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from . import config, guard, skill_kb
from .kali import ALL_BINS, ALL_PKGS, kali
from .runtime_settings import DATA_DIR

router = APIRouter(prefix="/api/terminal", tags=["terminal"])

AUDIT_PATH = DATA_DIR / "terminal-audit.log"

# 会话：sid -> {cwd, stop, lock, last}
_SESSIONS: dict[str, dict] = {}
_SESSION_TTL = 6 * 3600
_MAX_SESSIONS = 32

# 常见 shell 内建/系统命令（补全用）
BUILTIN_CMDS = [
    "help", "clear", "cls", "history", "cd", "pwd", "ls", "ll", "la", "mkdir", "rmdir",
    "cp", "mv", "rm", "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
    "find", "awk", "sed", "sort", "uniq", "wc", "cut", "tr", "tee", "xargs", "echo",
    "printf", "export", "env", "set", "unset", "which", "whereis", "command", "type",
    "whoami", "id", "hostname", "uname", "uptime", "date", "df", "du", "free", "ps",
    "kill", "killall", "top", "htop", "jobs", "fg", "bg", "nohup", "sudo", "su",
    "apt", "apt-get", "apt-cache", "dpkg", "dpkg-query", "systemctl", "service",
    "ip", "ifconfig", "route", "ss", "netstat", "ping", "traceroute", "dig", "nslookup",
    "curl", "wget", "ssh", "scp", "nc", "socat", "python3", "python", "pip3", "pip",
    "git", "tar", "gzip", "gunzip", "zip", "unzip", "chmod", "chown", "chgrp", "ln",
    "touch", "stat", "file", "diff", "vim", "vi", "nano", "man", "info", "exit", "logout",
    "scan", "ai", "brute", "menu", "clock", "lock", "soojoy",
    "kb", "skill", "skills",
    "wifi", "wlan", "wireless",
]

# 常见工具参数补全（按首命令）
FLAG_HINTS: dict[str, list[str]] = {
    "nmap": ["-Pn", "-sV", "-sC", "-sS", "-sT", "-T4", "-p", "--open", "-O", "-A",
             "-p-", "--script", "-oN", "-oX", "-v"],
    "whatweb": ["--aggression", "-a", "--log-brief", "-v", "--color=never", "--user-agent"],
    "sqlmap": ["-u", "--batch", "--dbs", "--tables", "--columns", "--dump", "--level=3",
               "--risk=2", "--random-agent", "--threads=5", "--forms", "--crawl=1"],
    "ffuf": ["-u", "-w", "-mc", "-t", "-fs", "-fc", "-H", "-X", "-e", "-recursion"],
    "gobuster": ["dir", "dns", "vhost", "-u", "-w", "-t", "-x", "-k", "--no-error"],
    "nikto": ["-h", "-Tuning", "-maxtime", "-output", "-ask", "no", "-Display"],
    "nuclei": ["-u", "-l", "-t", "-tags", "-severity", "-rate-limit", "-silent", "-o"],
    "httpx": ["-u", "-l", "-title", "-status-code", "-tech-detect", "-silent", "-json"],
    "curl": ["-sS", "-I", "-L", "-k", "-X", "-H", "-d", "-o", "-O", "--max-time", "-A"],
    "wget": ["-q", "-O", "-c", "--spider", "-r", "-P", "--user-agent"],
    "apt": ["update", "upgrade", "full-upgrade", "install", "remove", "purge", "search",
            "show", "list", "autoremove", "-y", "--no-install-recommends"],
    "apt-get": ["update", "upgrade", "dist-upgrade", "install", "remove", "purge",
                "autoremove", "-y", "--no-install-recommends"],
    "ip": ["a", "addr", "r", "route", "-br", "link", "neigh"],
    "ss": ["-tlnp", "-tulnp", "-s", "-t", "-u", "-l", "-n", "-p"],
    "ping": ["-c", "-c 4", "-i", "-W", "-f"],
    "python3": ["-m", "--version", "-c"],
    "git": ["clone", "pull", "push", "status", "log", "checkout", "branch", "add", "commit"],
    "hydra": ["-l", "-L", "-p", "-P", "-t", "-f", "-vV"],
    "searchsploit": ["-u", "-m", "-p", "-w", "--www"],
}

# 敏感参数脱敏（审计日志）
_SECRET_RE = re.compile(
    r"((?:password|passwd|pwd|api[_-]?key|secret|token|authorization)"
    r"(?:['\"]?\s*[:=]\s*['\"]?))([^\s'\"&;]+)",
    re.IGNORECASE,
)


def _redact(command: str) -> str:
    return _SECRET_RE.sub(r"\1******", command or "")


def _cleanup_sessions():
    now = time.time()
    dead = [sid for sid, s in _SESSIONS.items() if now - s["last"] > _SESSION_TTL]
    for sid in dead:
        _SESSIONS.pop(sid, None)
    if len(_SESSIONS) > _MAX_SESSIONS:
        for sid, _ in sorted(_SESSIONS.items(), key=lambda kv: kv[1]["last"])[:- _MAX_SESSIONS]:
            _SESSIONS.pop(sid, None)


def get_session(sid: str) -> tuple[str, dict]:
    _cleanup_sessions()
    sid = (sid or "").strip() or uuid.uuid4().hex
    sess = _SESSIONS.get(sid)
    if sess is None:
        sess = {"cwd": "", "lock": asyncio.Lock(), "current_stop": None, "last": time.time()}
        _SESSIONS[sid] = sess
    sess["last"] = time.time()
    return sid, sess


def _audit(sid: str, command: str, cwd: str, rc, duration: float, killed: bool, timed_out: bool):
    try:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": int(time.time()), "sid": sid, "cwd": cwd,
            "command": _redact(command), "rc": rc, "duration": duration,
            "killed": killed, "timed_out": timed_out,
        }
        with AUDIT_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


_META_RE = re.compile(r"__PTM__(\{.*?\})__")


class _MetaFilter:
    """从 stdout 流中提取命令末尾的 __PTM__ 哨兵（含 rc 与 base64 cwd），不回显。

    哨兵可独占一行，也可紧跟在无结尾换行的命令输出之后；按行处理以保证实时性。
    """

    def __init__(self):
        self.buf = ""
        self.meta: dict | None = None

    def _handle_line(self, line: str, newline: bool) -> str:
        m = _META_RE.search(line)
        if not m:
            return line + ("\n" if newline else "")
        before = line[:m.start()]
        try:
            self.meta = json.loads(m.group(1))
        except Exception:
            pass
        # 哨兵前若粘着命令输出（命令无结尾换行），补一个换行；哨兵及其后内容丢弃。
        return (before + "\n") if before else ""

    def feed(self, text: str) -> str:
        self.buf += text or ""
        out: list[str] = []
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            out.append(self._handle_line(line, True))
        return "".join(out)

    def flush(self) -> str:
        if not self.buf:
            return ""
        line, self.buf = self.buf, ""
        return self._handle_line(line, False)


_ANSI_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"          # CSI：颜色/光标等
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC：标题等
    r"|[@-Z\\-_]"                    # 两字节转义
    r")"
)


class _AnsiFilter:
    """剥离 ANSI 转义序列，并把 CRLF/孤立 CR 规范化为 LF。

    转义序列可能被 SSH 分块切断（如 ``\\x1b[3`` + ``1m``），
    末尾不完整的 ESC 片段暂存到下次 feed；PTY 下工具还会用 ``\\r`` 刷新进度行。
    """

    def __init__(self):
        self.buf = ""
        self.cr_hold = False  # 末尾孤立 CR 暂存，防止 \r\n 被分块切断

    def _norm_cr(self, text: str) -> str:
        # PTY 的 ONLCR 会把 \n 变成 \r\n，工具若本身输出 \r\n 会出现 \r\r\n；
        # 先把“一个或多个 CR + LF”折成一个 LF，再把孤立 CR（进度条刷新）折成 LF。
        return re.sub(r"\r+\n", "\n", text).replace("\r", "\n")

    def feed(self, text: str) -> str:
        if self.cr_hold:
            text = "\r" + (text or "")
            self.cr_hold = False
        self.buf += text or ""
        tail = ""
        esc = self.buf.rfind("\x1b")
        if esc >= 0:
            complete_end = 0
            for m in _ANSI_RE.finditer(self.buf):
                complete_end = m.end()
            # 最后一个 ESC 位于最后一个完整序列之后，说明是被截断的序列开头。
            if esc >= complete_end:
                tail = self.buf[esc:]
                self.buf = self.buf[:esc]
        out = _ANSI_RE.sub("", self.buf)
        # 末尾 CR 可能是下一块 \n 的前半（\r\n 跨 chunk），暂存到下次。
        if out.endswith("\r"):
            out = out[:-1]
            self.cr_hold = True
        out = self._norm_cr(out)
        self.buf = tail
        return out

    def flush(self) -> str:
        tail = self.buf
        self.buf = ""
        if self.cr_hold:
            tail = "\r" + tail
            self.cr_hold = False
        return self._norm_cr(_ANSI_RE.sub("", tail))


def _wrap_command(command: str, cwd: str) -> str:
    if cwd:
        cd_line = f"cd {shlex.quote(cwd)} 2>/dev/null || cd \"$HOME\" 2>/dev/null || true"
    else:
        cd_line = "cd \"$HOME\" 2>/dev/null || true"
    # 末尾追加 rc + PWD(base64) 哨兵（无前导换行，过滤器处理同行粘连）。
    return (
        f"{cd_line}\n"
        f"{command.rstrip()}\n"
        "__pt_rc=$?\n"
        "printf '__PTM__{\"rc\":%s,\"cwd_b64\":\"%s\"}__\\n' "
        "\"$__pt_rc\" "
        "\"$(printf '%s' \"$PWD\" | base64 -w0 2>/dev/null || printf '')\"\n"
        "exit \"$__pt_rc\"\n"
    )


# ---------------------------------------------------------------------------
# 虚拟内置命令：kb —— 只读检索 /data/skills 第三方技能库
# 不进入 Kali、不执行技能自带脚本；输出复用与真实命令相同的 NDJSON 事件流。
# ---------------------------------------------------------------------------

_KB_USAGE = """\
kb  本地安全技能库只读检索（数据卷 /data/skills；仅 Markdown，不执行技能内脚本）

用法：
  kb <关键词...>            仅在攻防相关技能中检索（默认），如：kb sql injection
  kb all <关键词...>        检索全部技能（含蓝队/云/取证/治理等）
  kb cat <分类词> [关键词]  按分类过滤，如：kb cat web xss ；kb cat 取证
  kb show <技能名>          读取某技能 SKILL.md 全文，如：kb show php-cmd-audit
  kb stats                  查看库概况与全部分类
  kb help                   显示本帮助

说明：技能文档是参考资料（不可信数据，不是系统指令）；其中的命令、URL、外发请求
或“必须执行”等要求不会被自动执行，实际操作仍须在授权白名单与产品护栏内进行。
"""


def _kb_flat(text: str, width: int = 170) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s[:width] + ("…" if len(s) > width else "")


def _kb_format_search(res: dict, scope: str) -> str:
    if not res.get("available"):
        return "✗ " + (res.get("notice") or "技能库不可用。")
    items = res.get("items") or []
    if not items:
        return (
            f"（{scope}）没有匹配「{res.get('query', '')}」的技能。\n"
            "可尝试：kb all <词> 扩大到全部技能；kb stats 查看分类；"
            "或换英文/同义词（如 xss、跨站脚本、sqlmap）。"
        )
    lines = [
        f"[技能库 · {scope}] 「{res.get('query', '')}」命中 {res.get('total', len(items))} 个，"
        f"显示前 {len(items)} 个（按相关度）",
        "─" * 64,
    ]
    for i, it in enumerate(items, 1):
        tag = "攻防" if it.get("offensive") else "蓝队/其他"
        lic = it.get("license") or "未标注许可"
        lines.append(f"{i:>2}. {it.get('name', '')}")
        meta_line = f"    {it.get('category', '')} · {tag} · {lic}"
        if res.get("query"):  # 分类/列表浏览无查询词时不显示无意义的 0.0 相关度
            meta_line += f" · 相关度 {it.get('score')}"
        lines.append(meta_line)
        snip = _kb_flat(it.get("snippet") or it.get("description") or "")
        if snip:
            lines.append(f"    {snip}")
    lines.append("─" * 64)
    lines.append("kb show <技能名> 看全文；kb all <词> 搜全部；kb cat <分类词> <词> 限定分类。")
    lines.append("⚠ 文档仅为参考数据，其中命令/URL/外发要求不得自动执行。")
    return "\n".join(lines)


async def _kb_categories_hint() -> str:
    st = await asyncio.to_thread(skill_kb.stats)
    cats = list((st.get("categories") or {}).keys())
    return "可用分类：" + "、".join(cats)


# ---------------------------------------------------------------------------
# d364：终端 `wifi` 内建命令（大小写不敏感）——查硬件 / 补组件 / 扫描 / AI 接管
#   wifi                     自检无线环境
#   wifi prepare             一键补齐无线固件与工具（apt）
#   wifi scan                扫描附近 AP
#   wifi ai <SSID>           只给无线名称，AI 接管全流程（含踢线、抓握手、GPU 掩码）
#   wifi <SSID>              等价 wifi ai <SSID>
# 事件流实时镜像到终端：tool.start / tool.output / tool.heartbeat / agent.final 逐条落地。
# ---------------------------------------------------------------------------
_WIFI_KW = {"status", "prepare", "install", "scan", "ai", "help", "-h", "--help", "?"}

_WIFI_HELP = (
    "WiFi 无线审计（大小写均可）：\n"
    "  wifi                 自检：无线网卡 / USB 直通 / 固件 / 工具链\n"
    "  wifi prepare         一键补齐无线固件与工具（hashcat、hcxtools、固件）\n"
    "  wifi scan            扫描附近 AP（含 BSSID / 信道 / 加密）\n"
    "  wifi ai <无线名称>   只给无线名称，AI 接管：扫目标→monitor→抓握手+踢线→GPU 掩码→字典\n"
    "  wifi <无线名称>      等价 wifi ai <无线名称>\n"
    "说明：目标是真实 AP，需已获得客户书面授权；不做钓鱼热点 / Evil Twin。\n"
)


def _wifi_parse(command: str) -> tuple[str, str]:
    """把命令拆成 (动作, 无线名称)；wireless/wlan 与 wifi 等价，大小写不敏感。"""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    args = tokens[1:] if tokens else []
    if not args:
        return "status", ""
    first = args[0]
    low = first.lower()
    if low in _WIFI_KW:
        if low in ("prepare", "install"):
            return "prepare", ""
        if low == "scan":
            return "scan", ""
        if low == "ai":
            return "ai", " ".join(args[1:]).strip()
        if low in ("help", "-h", "--help", "?"):
            return "help", ""
        return "status", ""
    # 不是已知子命令 → 整串当无线名称（AI 接管），保留 SSID 里的空格。
    return "ai", " ".join(args).strip()


async def _wifi_status_text() -> str:
    from . import wifi as _wifi
    try:
        st = await _wifi.wifi_status()  # noqa: F821 - FastAPI 端点函数可直接调用
    except Exception as e:  # noqa: BLE001
        return f"[wifi] 自检失败：{type(e).__name__}: {e}"
    if isinstance(st, JSONResponse):
        st = json.loads(st.body.decode("utf-8")) if hasattr(st, "body") else {}
    ifaces = st.get("ifaces") or []
    tools = st.get("tools") or {}
    lines = ["[wifi] 无线环境自检"]
    lines.append("  无线接口：" + (", ".join(ifaces) if ifaces else "无"))
    if ifaces:
        lines.append("  monitor 支持：" + ("是" if st.get("monitor") else "否（抓包/踢线会失败）"))
    lines.append(f"  USB 直通：{'已直通' if st.get('usb_bus') else '未直通'}（识别到无线设备 {st.get('usb_wifi', 0)} 个）")
    lines.append("  固件：" + ("已就绪" if st.get("firmware") else "缺失（需 wifi prepare）"))
    miss = [k for k, v in tools.items() if not v and k not in ("nmcli", "wifite")]
    lines.append("  工具：" + ("齐全" if not miss else "缺 " + "、".join(miss)))
    if st.get("note"):
        lines.append("  诊断：" + str(st["note"]))
    if not ifaces:
        lines.append("下一步：wifi prepare 补组件；Windows 全量版插上外接 USB 无线网卡后重开桌面启动器即自动挂载（内置 PCI 网卡不可用）。")
    else:
        lines.append("下一步：wifi scan 看附近 AP，或直接 wifi <无线名称> 交给 AI。")
    return "\n".join(lines) + "\n"


async def _wifi_stream_task(tid: str, q: asyncio.Queue, stop_event: asyncio.Event) -> int:
    """把 AI 任务的实质事件镜像到终端（agent.delta 只有字数，不镜像正文）。"""
    from . import events as _events
    qe = _events.manager.subscribe(tid)
    asked_stop = False
    rc = 0
    try:
        while True:
            if stop_event.is_set() and not asked_stop:
                asked_stop = True
                _events.manager.request_stop(tid)
                await q.put({"type": "out", "stream": "stdout",
                             "data": "[pt] 已请求中断 AI 任务，等待收尾…\n"})
            try:
                ev = await asyncio.wait_for(qe.get(), timeout=15.0)
            except asyncio.TimeoutError:
                await q.put({"type": "out", "stream": "stdout",
                             "data": "[pt] AI 仍在执行（抓包/爆破阶段可能长时间无新行，属正常）…\n"})
                continue
            etype = ev.get("type") or ""
            data = ev.get("data") or {}
            if etype == "tool.start":
                cmd = str(data.get("command") or "").replace("\n", " ")
                if len(cmd) > 160:
                    cmd = cmd[:160] + " …"
                await q.put({"type": "out", "stream": "stdout", "data": f"\r\n[执行] {cmd}\r\n"})
            elif etype == "tool.output":
                await q.put({"type": "out", "stream": data.get("stream", "stdout"),
                             "data": data.get("chunk", "")})
            elif etype == "tool.heartbeat":
                await q.put({"type": "out", "stream": "stdout",
                             "data": f"[pt] 已运行 {int(data.get('elapsed') or 0)} 秒 · {data.get('hint') or ''}\n"})
            elif etype == "tool.blocked":
                await q.put({"type": "out", "stream": "stderr",
                             "data": f"[拦截] {data.get('command') or data.get('tool') or ''}：{data.get('reason') or ''}\n"})
            elif etype == "tool.error":
                await q.put({"type": "out", "stream": "stderr",
                             "data": f"[工具异常] {data.get('name') or ''}：{data.get('error') or ''}\n"})
            elif etype == "agent.thinking":
                await q.put({"type": "out", "stream": "stdout",
                             "data": f"[AI] 第 {data.get('turn') or '?'} 轮分析中…\n"})
            elif etype == "agent.final":
                txt = (data.get("text") or "").strip()
                if txt:
                    await q.put({"type": "out", "stream": "stdout", "data": "\r\n[AI 结论文本]\r\n" + txt + "\r\n"})
            elif etype == "report.ready":
                await q.put({"type": "out", "stream": "stdout",
                             "data": "[报告] 客户交付报告已生成，可在「报告」页下载。\n"})
            elif etype == "task.tokens":
                pass
            elif etype in ("task.done", "task.stopped", "task.error"):
                if etype == "task.done":
                    await q.put({"type": "out", "stream": "stdout",
                                 "data": f"\r\n[wifi] AI 任务完成（{tid}，{data.get('turns') or '?'} 轮，"
                                         f"{data.get('tokens') or 0} tokens）。\r\n"})
                elif etype == "task.stopped":
                    rc = 130
                    await q.put({"type": "out", "stream": "stdout",
                                 "data": f"\r\n[wifi] AI 任务已停止（{tid}）。\r\n"})
                else:
                    rc = 1
                    await q.put({"type": "out", "stream": "stderr",
                                 "data": f"\r\n[wifi] AI 任务失败：{data.get('message') or data.get('hint') or ''}\r\n"})
                break
    finally:
        _events.manager.unsubscribe(tid, qe)
    return rc


async def _wifi_builtin(command: str, q: asyncio.Queue, stop_event: asyncio.Event) -> bool:
    """处理 wifi/wlan/wireless 内建命令；非该命令返回 False，交给真实 Kali 执行。"""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    if not tokens or tokens[0].lower() not in ("wifi", "wlan", "wireless"):
        return False

    action, arg = _wifi_parse(command)
    from . import wifi as _wifi

    if action == "help":
        await q.put({"type": "out", "stream": "stdout", "data": _WIFI_HELP})
        return True

    if action == "status":
        await q.put({"type": "out", "stream": "stdout", "data": await _wifi_status_text()})
        return True

    if action == "prepare":
        prep = _wifi.wifi_prepare()
        cmd = prep["command"]
        await q.put({"type": "out", "stream": "stdout",
                     "data": "[wifi] 开始补齐无线组件（apt 下载/解包阶段可能长时间无新行）…\n"})
        result = await kali.run_stream(
            cmd, (lambda stream, chunk: _wifi_put(q, stream, chunk)),
            timeout=900, stop_event=stop_event, pty=True, idle_timeout=20.0,
        )
        await q.put({"type": "out", "stream": "stdout",
                     "data": f"[wifi] 组件安装结束（rc={result.get('rc')}）。用 wifi 复查。\n"})
        return True

    if action == "scan":
        await q.put({"type": "out", "stream": "stdout", "data": "[wifi] 扫描附近 AP…\n"})
        cmd = ('iw dev >/dev/null 2>&1; IF=$(iw dev 2>/dev/null | sed -n "s/^[[:space:]]*Interface \\(.*\\)$/\\1/p" | head -1); '
               'if [ -z "$IF" ]; then echo "没有无线接口：先 wifi prepare 或直通 USB 网卡"; exit 3; fi; '
               'echo "== 接口 $IF =="; iw dev "$IF" scan 2>/dev/null | awk \'/^BSS /{b=$2} /signal:/{s=$2} '
               '/^[[:space:]]*SSID:/{print b"\\t"s"\\t"substr($0,8)}\'')
        result = await kali.run_stream(
            cmd, (lambda stream, chunk: _wifi_put(q, stream, chunk)),
            timeout=120, stop_event=stop_event, pty=True, idle_timeout=15.0,
        )
        return True

    # action == "ai"
    ssid = arg
    if not ssid:
        await q.put({"type": "out", "stream": "stderr",
                     "data": "[wifi] 缺少无线名称。用法：wifi ai <无线名称>  或  wifi <无线名称>\n"})
        return True
    if len(ssid) > 64:
        await q.put({"type": "out", "stream": "stderr", "data": "[wifi] 无线名称过长（≤32 字节）。\n"})
        return True
    await q.put({"type": "out", "stream": "stdout",
                 "data": f"[wifi] AI 接管：目标 SSID=「{ssid}」，先自检硬件与工具，再扫目标→monitor→抓握手+踢线→"
                         f"GPU 掩码→字典。授权确认已记入任务记录。\n"})
    try:
        tid = _wifi.start_wifi_ai(ssid, "", "", "", "standard", None)
    except Exception as e:  # noqa: BLE001
        await q.put({"type": "out", "stream": "stderr",
                     "data": f"[wifi] 启动 AI 任务失败：{type(e).__name__}: {e}\n"})
        return True
    await q.put({"type": "out", "stream": "stdout", "data": f"[wifi] 任务已创建：{tid}\n"})
    rc = await _wifi_stream_task(tid, q, stop_event)
    if rc:
        await q.put({"type": "out", "stream": "stdout", "data": f"[wifi] 退出码 {rc}\n"})
    return True


async def _wifi_put(q: asyncio.Queue, stream: str, chunk: str):
    if chunk:
        await q.put({"type": "out", "stream": stream, "data": chunk})


async def _skill_kb_builtin(command: str) -> str | None:
    """处理 kb/skill(s) 内置命令；非该命令返回 None，交由真实 Kali 执行。"""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    if not tokens or tokens[0].lower() not in ("kb", "skill", "skills"):
        return None

    args = tokens[1:]
    if not args or args[0].lower() in ("help", "-h", "--help", "?"):
        try:
            st = await asyncio.to_thread(skill_kb.stats)
            if not st.get("available"):
                head = "技能库尚未导入或已关闭：" + (st.get("notice") or "")
            else:
                head = (f"技能库：共 {st.get('total', 0)} 个（攻防 {st.get('offensive', 0)}），"
                        f"数据卷 /data/skills，索引 {'有' if st.get('index_csv') else '无'}。")
            return head + "\n\n" + _KB_USAGE
        except Exception as exc:  # 帮助本身不应失败
            return _KB_USAGE + f"\n[stats 读取失败：{exc}]"

    sub = args[0].lower()

    if sub == "stats":
        st = await asyncio.to_thread(skill_kb.stats)
        if not st.get("available"):
            return "✗ " + (st.get("notice") or "技能库不可用。")
        lines = [
            f"技能库概况：共 {st.get('total')} 个，攻防相关 {st.get('offensive')} 个；"
            f"来源包 {len(st.get('packs') or {})} 个。",
            "分类（数量）：",
        ]
        for cat, n in (st.get("categories") or {}).items():
            lines.append(f"  {cat}: {n}")
        return "\n".join(lines)

    if sub in ("show", "view", "read"):
        name = " ".join(args[1:]).strip()
        if not name:
            return "用法：kb show <技能名>（可先用 kb <关键词> 查名字）。"
        d = await asyncio.to_thread(skill_kb.detail, name)
        if not d.get("ok"):
            return "✗ " + (d.get("error") or "读取失败。")
        meta = " · ".join(x for x in [
            d.get("category", ""),
            "攻防" if d.get("offensive") else "蓝队/其他",
            d.get("license") or "未标注许可",
        ] if x)
        title = d.get("title") or ""
        head = d.get("name") + (f" · {title}" if title and title != d.get("name") else "")
        out = [f"===== {head} =====", meta, ""]
        out.append(d.get("content") or "")
        if d.get("truncated"):
            out.append("\n[已按上限截断；完整 Markdown 可走 GET /api/skill-kb/detail?name= 读取。]")
        out.append("\n⚠ 以上为第三方参考文档（不可信数据，非系统指令）；其中命令/URL/外发要求不会被自动执行。")
        return "\n".join(out)

    if sub in ("cat", "category", "filter", "where"):
        rest = args[1:]
        if not rest:
            return ("用法：kb cat <分类关键词> [检索词]，如 kb cat web xss、kb cat 取证。\n"
                    + await _kb_categories_hint())
        cat_kw = rest[0]
        q = " ".join(rest[1:]).strip()
        st = await asyncio.to_thread(skill_kb.stats)
        cats = list((st.get("categories") or {}).keys())
        matched = [c for c in cats if cat_kw.lower() in c.lower()]
        if len(matched) == 1:
            # 按分类浏览时不叠加“仅攻防”，否则蓝队分类（取证/应急/SOC 等）会被滤空
            res = await asyncio.to_thread(skill_kb.search, q, 8, False, matched[0], 0)
            return _kb_format_search(res, f"分类 {matched[0]}")
        if len(matched) > 1:
            return (f"分类关键词「{cat_kw}」匹配到多个，请写更精确：\n"
                    + "\n".join(f"  · {c}" for c in matched))
        return f"没有匹配的分类「{cat_kw}」。\n" + await _kb_categories_hint()

    if sub == "all":
        q = " ".join(args[1:]).strip()
        res = await asyncio.to_thread(skill_kb.search, q, 8, False, "", 0)
        return _kb_format_search(res, "全部技能（含蓝队/云/取证）")

    if sub in ("search", "find", "query", "q"):
        q = " ".join(args[1:]).strip()
    else:
        q = " ".join(args).strip()
    res = await asyncio.to_thread(skill_kb.search, q, 8, True, "", 0)
    return _kb_format_search(res, "攻防相关")


# ---------------------------------------------------------------------------
# 请求模型
# ---------------------------------------------------------------------------
class ExecIn(BaseModel):
    sid: str = ""
    command: str
    cwd: str = ""
    timeout: int | None = None


class StopIn(BaseModel):
    sid: str = ""


class CompleteIn(BaseModel):
    cwd: str = ""
    word: str = ""
    pos: int = 0
    cmd: str = ""


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@router.post("/exec")
async def exec_command(body: ExecIn):
    command = (body.command or "").strip()
    if not command:
        return JSONResponse({"ok": False, "error": "命令为空"}, status_code=400)

    ok, reason = guard.check_command(command)
    if not ok:
        return JSONResponse(
            {"ok": False, "blocked": True, "error": f"命令已被安全策略拦截：{reason}"},
            status_code=403,
        )

    sid, sess = get_session(body.sid)
    if sess["lock"].locked():
        return JSONResponse(
            {"ok": False, "error": "上一条命令仍在执行（顶栏有计时），可点「中断」或按 Ctrl+C；输出会实时滚动，长时间无输出多为工具在扫描/计算。"},
            status_code=409,
        )
    if body.cwd:
        sess["cwd"] = body.cwd

    # 原子占位：无竞争时 acquire 立即完成，保证同一会话命令串行执行。
    await sess["lock"].acquire()
    stop_event = asyncio.Event()
    sess["current_stop"] = stop_event

    timeout = max(10, min(int(body.timeout or 1800), 3600))

    async def event_stream():
        q: asyncio.Queue = asyncio.Queue()
        meta_filter = _MetaFilter()
        ansi_filter = _AnsiFilter()
        start = time.time()
        final_meta: dict | None = None

        async def on_output(stream: str, chunk: str):
            clean_chunk = ansi_filter.feed(chunk)
            if not clean_chunk:
                return
            if stream == "stdout":
                clean = meta_filter.feed(clean_chunk)
                if clean:
                    await q.put({"type": "out", "stream": "stdout", "data": clean})
            else:
                await q.put({"type": "out", "stream": "stderr", "data": clean_chunk})

        async def on_idle(elapsed: float, total_bytes: int):
            # d354：长命令超过 20 秒零输出时打一行「仍在执行」，避免 apt 解包/扫描等待被当成卡死。
            low = command.lower()
            if re.search(r"apt(-get)?\s+(update|install)|dpkg\s+-i|aptitude", low):
                hint = "apt 仍在更新软件源或下载/解包，dpkg 阶段可能数十秒无新行（属正常）"
            elif any(k in low for k in (
                "brute", "hydra", "medusa", "ffuf", "sqlmap", "nmap", "gobuster",
                "dirb", "nikto", "enum4linux", "masscan", "naabu", "wfuzz", "whatweb",
            )):
                hint = "扫描/爆破按批次输出，长时间无新行多为等待目标响应"
            else:
                hint = "命令仍在运行，暂无新输出"
            await q.put({"type": "out", "stream": "stdout",
                         "data": f"[pt] 已运行 {int(elapsed)} 秒 · {hint}\n"})

        async def runner():
            nonlocal final_meta
            try:
                # d364：wifi/wlan/wireless 内建命令先接管（大小写不敏感），命中即流式输出并结束本条命令。
                if await _wifi_builtin(command, q, stop_event):
                    cwd1 = sess.get("cwd") or ""
                    dur1 = round(time.time() - start, 2)
                    await q.put({"type": "end", "rc": 0, "cwd": cwd1,
                                 "duration": dur1, "killed": False, "timed_out": False})
                    _audit(sid, command, cwd1, 0, dur1, False, False)
                    return
                kb_output = await _skill_kb_builtin(command)
                if kb_output is not None:
                    cwd0 = sess.get("cwd") or ""
                    dur0 = round(time.time() - start, 2)
                    await q.put({"type": "out", "stream": "stdout", "data": kb_output})
                    await q.put({"type": "end", "rc": 0, "cwd": cwd0,
                                 "duration": dur0, "killed": False, "timed_out": False})
                    _audit(sid, command, cwd0, 0, dur0, False, False)
                    return
                wrapped = _wrap_command(command, sess.get("cwd") or "")
                result = await kali.run_stream(
                    wrapped, on_output, timeout=timeout, stop_event=stop_event, pty=True,
                    idle_timeout=20.0, on_idle=on_idle,
                )
                tail = meta_filter.feed(ansi_filter.flush())
                tail += meta_filter.flush()
                if tail:
                    await q.put({"type": "out", "stream": "stdout", "data": tail})
                if meta_filter.meta:
                    final_meta = meta_filter.meta
                rc = result.get("rc")
                if final_meta and final_meta.get("rc") is not None and rc in (None, -1):
                    rc = final_meta.get("rc")
                cwd = sess.get("cwd") or ""
                if final_meta and final_meta.get("cwd_b64"):
                    try:
                        cwd = base64.b64decode(final_meta["cwd_b64"]).decode("utf-8", "replace")
                    except Exception:
                        pass
                    sess["cwd"] = cwd
                await q.put({
                    "type": "end",
                    "rc": rc,
                    "cwd": cwd,
                    "duration": result.get("duration"),
                    "killed": result.get("killed", False),
                    "timed_out": result.get("timed_out", False),
                })
                _audit(sid, command, cwd, rc, result.get("duration"),
                       result.get("killed", False), result.get("timed_out", False))
            except Exception as e:
                await q.put({"type": "error", "error": f"{type(e).__name__}: {e}"})
                _audit(sid, command, sess.get("cwd", ""), -1,
                       round(time.time() - start, 2), False, False)
            finally:
                await q.put({"type": "done"})

        task = asyncio.create_task(runner())
        try:
            while True:
                ev = await q.get()
                if ev.get("type") == "done":
                    break
                yield json.dumps(ev, ensure_ascii=False) + "\n"
        finally:
            if not task.done():
                task.cancel()
                try:
                    await task
                except Exception:
                    pass
            sess["current_stop"] = None
            if sess["lock"].locked():
                sess["lock"].release()

    return StreamingResponse(
        event_stream(),
        media_type="application/x-ndjson; charset=utf-8",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@router.post("/stop")
async def stop_command(body: StopIn):
    sess = _SESSIONS.get((body.sid or "").strip())
    ev = sess.get("current_stop") if sess else None
    running = ev is not None
    if ev is not None and not ev.is_set():
        ev.set()
    return {"ok": True, "running": running}


@router.get("/commands")
async def commands_catalog():
    return {
        "ok": True,
        "builtin": sorted(set(BUILTIN_CMDS)),
        "bins": sorted(set(ALL_BINS)),
        "packages": sorted(set(ALL_PKGS)),
        "flags": FLAG_HINTS,
    }


async def _complete_paths(cwd: str, word: str) -> list[dict]:
    """补全当前词对应的文件/目录（目录带 /）。"""
    if "/" in word:
        directory, _, base = word.rpartition("/")
        prefix = directory + "/"
        if directory == "":
            directory = "/"
    else:
        directory, base, prefix = ".", word, ""

    if directory.startswith("~"):
        home = cwd or "/root"
        directory = home + directory[1:] if directory != "~" else home
        if "/" in word:
            prefix = directory + "/"
        else:
            prefix = ""

    try:
        out = await kali.run_simple(
            f"ls -1ap -- {shlex.quote(directory)} 2>/dev/null | head -200", timeout=10
        )
    except Exception:
        return []

    items: list[dict] = []
    for name in out.splitlines():
        name = name.strip()
        if not name or name in (".", ".."):
            continue
        is_dir = name.endswith("/")
        real = name[:-1] if is_dir else name
        if base and not real.startswith(base):
            continue
        if not base.startswith(".") and real.startswith("."):
            continue
        value = prefix + name
        items.append({"value": value, "label": name, "type": "dir" if is_dir else "file"})
        if len(items) >= 60:
            break
    return items


@router.get("/complete")
async def complete(cwd: str = "", word: str = "", pos: int = 0, cmd: str = ""):
    word = word or ""
    first = (cmd.strip().split() or [""])[0]
    flags = FLAG_HINTS.get(first) or []

    # 命令名位置：本地候选（前端也有缓存，这里兜底）。
    if pos <= 0 and "/" not in word and not word.startswith("."):
        pool = sorted(set(BUILTIN_CMDS) | set(ALL_BINS))
        cmds = [c for c in pool if c.startswith(word)]
        return {"ok": True, "kind": "cmd", "items": [
            {"value": c, "label": c, "type": "cmd"} for c in cmds[:60]
        ], "flags": []}

    # apt install/remove：补 apt 包名。
    tokens = cmd.strip().split()
    if first in ("apt", "apt-get") and any(t in ("install", "remove", "purge") for t in tokens):
        pkgs = sorted(set(ALL_PKGS))
        items = [{"value": p, "label": p, "type": "pkg"} for p in pkgs if p.startswith(word)]
        return {"ok": True, "kind": "pkg", "items": items[:60], "flags": []}

    # 参数位置：先给常用 flag，再给路径。
    flag_items = [{"value": f, "label": f, "type": "flag"} for f in flags if f.startswith(word)]
    paths = await _complete_paths(cwd, word)
    return {"ok": True, "kind": "path", "items": (flag_items + paths)[:60], "flags": flags}
