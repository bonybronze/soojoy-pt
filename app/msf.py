"""Metasploit 集成（d357）：Kali 容器里的 msfrpcd + 编排器零依赖 RPC 客户端。

设计取舍
- 不引入 MCP 运行时：本控制台的 AI 工具就是 Python 函数，直接把 metasploit-mcp
  （https://github.com/setuidloot/MetasploitMCP ，Apache-2.0，fork 自 GH05TCREW/MetasploitMCP）
  暴露的那套能力，按我们自己的命名与安全策略做成原生工具，AI 可直接自动调用。
- 不依赖 pymetasploit3/msgpack：见 msf_rpc.py（OTA 只下发 app/ 文件，装不了 pip 包）。
- msfrpcd 只在 compose 内网监听，不映射宿主机端口；密码随机生成后落 /data 卷（0600）。
- 所有会打目标的操作先过白名单（guard.is_target_allowed），白名单外一律拒绝执行。
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import secrets
import shlex
import time
from typing import Any, Awaitable, Callable

from . import config, events, guard, noise
from .kali import kali, MIRROR_SH
from .msf_rpc import MsfError, MsfRpc

RPC_CFG = "/data/msf-rpc.json"
RPC_LOG = "/data/msf-rpcd.log"
PKG_LIST = "/data/kali-packages.list"
PKG = "metasploit-framework"

OutputCallback = Callable[[str, str], Awaitable[None]]

_STATE: dict[str, Any] = {"client": None, "ready_at": 0.0, "last_error": "", "lock": None}

# 当前任务的 tid：让「首次安装 / 拉起 msfrpcd」这类长耗时步骤也能实时回显到终端，
# 否则 AI 调用时会像卡住（与 d354/d356 的安装流式输出同一原则）。
_OUT_TID: contextvars.ContextVar[str | None] = contextvars.ContextVar("msf_out_tid", default=None)


async def _emit_default(stream: str, text: str) -> None:
    """默认输出回调：把 msf 安装/启动进度推给前端 terminal（无 tid 时静默）。"""
    tid = _OUT_TID.get()
    if not tid or tid == "api":
        return
    try:
        events.manager.emit(tid, "tool.output", {"stream": stream, "chunk": text})
    except Exception:  # noqa: BLE001 - 回显失败不能影响工具执行
        pass


# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------

def is_enabled() -> bool:
    v = (config.settings.msf_enabled or "auto").strip().lower()
    return v not in ("0", "false", "off", "no", "")


def available() -> bool:
    """auto 模式下也返回 True：首次调用会自动装 metasploit-framework 并拉起 msfrpcd。"""
    return is_enabled()


def _client_or_none() -> MsfRpc | None:
    c = _STATE.get("client")
    return c if isinstance(c, MsfRpc) else None


def _limit(text: str, cap: int | None = None) -> str:
    cap = cap or int(config.settings.msf_max_chars or 9000)
    text = text or ""
    if len(text) <= cap:
        return text
    head = int(cap * 0.65)
    tail = cap - head
    return text[:head] + f"\n…（中间省略 {len(text) - cap} 字）…\n" + text[-tail:]


async def _sh(command: str, timeout: int = 30) -> str:
    try:
        return await kali.run_simple(command, timeout=timeout, _wrap=False)
    except Exception as e:  # noqa: BLE001 - ssh 抖动不该炸工具
        return f"__ERR__ {type(e).__name__}: {e}"


async def _read_cfg() -> dict:
    raw = await _sh(f"cat {RPC_CFG} 2>/dev/null || true", timeout=15)
    raw = (raw or "").strip()
    if raw.startswith("{") and raw.endswith("}"):
        try:
            cfg = json.loads(raw)
            if cfg.get("password"):
                return cfg
        except Exception:  # noqa: BLE001
            pass
    pw = secrets.token_urlsafe(18).replace("/", "a").replace("+", "b")[:24]
    cfg = {"user": config.settings.msf_user, "password": pw, "port": config.settings.msf_port}
    body = json.dumps(cfg, ensure_ascii=False)
    await _sh(
        f"mkdir -p /data && printf '%s\\n' {shlex.quote(body)} > {RPC_CFG} && chmod 600 {RPC_CFG}",
        timeout=15,
    )
    return cfg


async def _installed() -> bool:
    out = await _sh("command -v msfrpcd >/dev/null 2>&1 && echo yes || echo no", timeout=15)
    return "yes" in (out or "")


async def _port_up(port: int) -> bool:
    out = await _sh(f"ss -ltn 2>/dev/null | grep -q ':{port} ' && echo yes || echo no", timeout=15)
    return "yes" in (out or "")


async def _install(on_output: OutputCallback | None = None) -> bool:
    """按需安装 metasploit-framework（约 650MB），进度流式回显。"""
    async def _out(stream: str, text: str):
        if on_output is not None:
            await on_output(stream, text)

    command = (
        f'echo "[msf] 1/2 拉取 Metasploit Framework（首次约 650MB，镜像已切 USTC 时 1–2 分钟）"; '
        f"{MIRROR_SH}; "
        "timeout 120 apt-get update -o Acquire::http::Timeout=25 -o Acquire::Retries=1 2>&1 "
        '| sed -u "s/^/[apt] /"; '
        'echo "[msf] 2/2 安装 metasploit-framework（解包阶段较久，请勿关闭）"; '
        f"DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
        f"-o Acquire::http::Timeout=25 {PKG}; rc=$?; "
        f'if [ "$rc" = "0" ]; then grep -qxF "{PKG}" {PKG_LIST} 2>/dev/null || echo "{PKG}" >> {PKG_LIST}; '
        f'echo "[msf] 已装入并登记，容器重建后自动重装"; fi; echo "[msf] 安装结束 rc=$rc"; test "$rc" = "0"'
    )
    try:
        res = await kali.run_stream(command, _out, timeout=900)
        return res.get("rc", 1) == 0
    except Exception as e:  # noqa: BLE001
        await _out("stderr", f"[msf] 安装失败：{type(e).__name__}: {e}\n")
        return False


async def _start_daemon(cfg: dict, on_output: OutputCallback | None = None) -> bool:
    port = int(cfg.get("port") or config.settings.msf_port)
    user = cfg.get("user") or config.settings.msf_user
    pw = cfg.get("password") or ""
    if not pw:
        return False
    cmd = (
        f"nohup msfrpcd -U {shlex.quote(user)} -P {shlex.quote(pw)} -p {port} -a 0.0.0.0 -S -f "
        f">> {RPC_LOG} 2>&1 & echo started"
    )
    await _sh("mkdir -p /data && chmod 600 " + RPC_CFG + " 2>/dev/null || true", timeout=15)
    await _sh(cmd, timeout=25)
    for _ in range(45):
        await asyncio.sleep(2)
        if await _port_up(port):
            return True
    if on_output is not None:
        tail = await _sh(f"tail -5 {RPC_LOG} 2>/dev/null || true", timeout=10)
        await on_output("stderr", f"[msf] msfrpcd 未能监听 {port}：{(tail or '').strip()[:400]}\n")
    return False


async def ensure_client(on_output: OutputCallback | None = None) -> MsfRpc:
    """返回可用 RPC 客户端；按需安装框架、拉起 msfrpcd、校验版本。失败抛 MsfError。"""
    if on_output is None:
        on_output = _emit_default
    lock = _STATE.get("lock")
    if lock is None:
        lock = asyncio.Lock()
        _STATE["lock"] = lock
    async with lock:
        cfg = await _read_cfg()
        port = int(cfg.get("port") or config.settings.msf_port)
        client = _client_or_none()
        if client and (_STATE.get("ready_at") or 0) > time.time() - 600:
            try:
                client.version()
                return client
            except MsfError:
                _STATE["client"] = None
        if not await _installed():
            if on_output is not None:
                await on_output("stdout", "[msf] 未检测到 msfrpcd，开始安装 Metasploit Framework…\n")
            if not await _install(on_output):
                raise MsfError("Metasploit 安装失败，可在「Kali 工具库」手动安装 metasploit-framework 后重试")
        if not await _port_up(port):
            if on_output is not None:
                await on_output("stdout", f"[msf] 启动 msfrpcd（{port}）…\n")
            if not await _start_daemon(cfg, on_output):
                raise MsfError("msfrpcd 启动失败，请检查 Kali 容器日志 /data/msf-rpcd.log")
        client = MsfRpc(config.settings.msf_host, port, cfg["password"],
                        username=cfg.get("user") or config.settings.msf_user,
                        timeout=config.settings.msf_timeout)
        info = await asyncio.to_thread(client.version)
        _STATE["client"] = client
        _STATE["ready_at"] = time.time()
        _STATE["last_error"] = ""
        if on_output is not None:
            await on_output("stdout", f"[msf] msfrpcd 就绪：{info.get('version', '-')}\n")
        return client


# ---------------------------------------------------------------------------
# 文本工具函数
# ---------------------------------------------------------------------------

def _fmt_options(opts: dict) -> str:
    if not opts:
        return ""
    rows = []
    for name, meta in list(opts.items())[:80]:
        if not isinstance(meta, dict):
            continue
        req = "必填" if meta.get("required") else "可选"
        default = meta.get("default")
        rows.append(
            f"- {name}（{req}{'，默认 ' + str(default) if default not in (None, '') else ''}）"
            f"{('：' + str(meta.get('desc'))) if meta.get('desc') else ''}"
        )
    return "\n".join(rows)


def _target_of(options: dict) -> str:
    for key in ("RHOSTS", "RHOST", "rhosts", "rhost", "TARGETURI", "URL"):
        v = options.get(key)
        if v:
            return str(v).split()[0].split(",")[0]
    return ""


async def _pace(target: str) -> None:
    """d358 噪声治理：对 msf 真实打目标的模块按 host 限速。"""
    try:
        await noise.pace_text(target or "")
    except Exception:
        pass


async def _guard_target(options: dict) -> tuple[bool, str]:
    target = _target_of(options)
    if not target:
        return False, "缺少 RHOSTS/RHOST 目标，未执行（网络类模块必须显式给出目标）"
    ok, reason = guard.is_target_allowed(target)
    if not ok:
        # d358：内网横向任务里对私有地址自动加白（与 run_nmap/register_access 同一策略）
        tid = _OUT_TID.get()
        if tid:
            grant = guard.intranet_autogrant(tid, target, note="msf")
            if grant:
                events.manager.emit(tid, "allowlist.auto", {"target": target, "note": grant})
                ok, reason = guard.is_target_allowed(target)
    if not ok:
        return False, f"目标 {target} 不在授权白名单内：{reason}（先在「设置 → 授权白名单」添加）"
    return True, target


# ---------------------------------------------------------------------------
# 工具实现
# ---------------------------------------------------------------------------

async def tool_status(_args: dict) -> str:
    lines = ["## Metasploit 状态"]
    try:
        client = await ensure_client()
        info = await asyncio.to_thread(client.version)
        sessions = await asyncio.to_thread(client.sessions)
        jobs = await asyncio.to_thread(client.job_list)
        lines.append(f"- msfrpcd：{config.settings.msf_host}:{config.settings.msf_port} 已连接"
                     f"（MSF {info.get('version', '-')}，Ruby {info.get('ruby', '-')}）")
        lines.append(f"- 会话数：{len(sessions)}；后台任务：{len(jobs)}")
        if sessions:
            for sid, meta in sessions.items():
                if isinstance(meta, dict):
                    lines.append(f"  - 会话 {sid}：{meta.get('type', '-')} @ {meta.get('target_host', '-')}"
                                 f"（{meta.get('via_exploit', '-')}）")
    except MsfError as e:
        lines.append(f"- 未就绪：{e}")
    lines.append("- 相关命令：msf search / msf info / msf check / msf run / msf sessions / msf shell")
    return "\n".join(lines)


async def tool_search(args: dict) -> str:
    query = str(args.get("query") or "").strip()
    mtype = str(args.get("mtype") or "all").lower()
    limit = max(1, min(int(args.get("limit") or 30), 80))
    client = await ensure_client()
    types = ["exploit", "auxiliary", "payload", "post"] if mtype in ("all", "", "any") else [mtype]
    hits: list[str] = []
    for t in types:
        try:
            mods = await asyncio.to_thread(client.module_list, t)
        except MsfError:
            continue
        for m in mods:
            if not query or query.lower() in m.lower():
                hits.append(f"{t}/{m}")
    head = f"## Metasploit 模块搜索：{query or '（全部）'}（{mtype}，命中 {len(hits)}）"
    if not hits:
        return head + "\n没有匹配模块，换个关键词（如 smb、eternalblue、tomcat、ssh、sqli）再搜。"
    body = "\n".join(f"- {h}" for h in hits[:limit])
    more = "" if len(hits) <= limit else f"\n（仅显示前 {limit} 条，用 msf info 看单个模块详情）"
    return head + "\n" + body + more


async def tool_info(args: dict) -> str:
    module = str(args.get("module") or "").strip().lstrip("/")
    mtype = str(args.get("mtype") or "").strip().lower()
    if not module:
        return "需要 module，例如 exploit/windows/smb/ms17_010_eternalblue"
    if not mtype:
        mtype = module.split("/", 1)[0] if "/" in module else "exploit"
    name = module.split("/", 1)[1] if module.startswith(mtype + "/") else module
    client = await ensure_client()
    try:
        info = await asyncio.to_thread(client.module_info, mtype, name)
        opts = await asyncio.to_thread(client.module_options, mtype, name)
    except MsfError as e:
        return f"读取模块失败：{e}"
    lines = [
        f"## {mtype}/{name}",
        f"- 名称：{info.get('name', '-')}",
        f"- 描述：{(info.get('description') or '-')[:1200]}",
        f"- 等级：{info.get('rank', '-')}；平台：{', '.join(info.get('platform') or []) or '-'}；"
        f"架构：{', '.join(info.get('arch') or []) or '-'}",
    ]
    if info.get("references"):
        refs = [str(r) for r in (info.get("references") or [])][:8]
        lines.append("- 参考：" + "；".join(refs))
    opt_txt = _fmt_options(opts)
    if opt_txt:
        lines.append("- 选项（执行时放进 options）：")
        lines.append(opt_txt)
    return _limit("\n".join(lines))


async def tool_check(args: dict) -> str:
    module = str(args.get("module") or "").strip().lstrip("/")
    mtype = str(args.get("mtype") or (module.split("/", 1)[0] if "/" in module else "exploit")).lower()
    name = module.split("/", 1)[1] if module.startswith(mtype + "/") else module
    options = {str(k): v for k, v in (args.get("options") or {}).items()}
    ok, target = await _guard_target(options)
    if not ok:
        return f"[拒绝] {target}"
    timeout = max(15, min(int(args.get("timeout") or 90), 300))
    await _pace(target)
    client = await ensure_client()
    try:
        res = await asyncio.to_thread(client.module_check, mtype, name, options, timeout)
    except MsfError as e:
        return f"check 失败：{e}（部分模块不支持 check，可直接用 msf run 并观察结果）"
    state = str(res.get("code") or res.get("check_state") or "").lower()
    meaning = {
        "vulnerable": "目标存在该漏洞（可继续利用）",
        "safe": "目标未检出该漏洞",
        "detected": "目标已探测到，需进一步确认",
        "appears": "疑似存在，需进一步确认",
        "unknown": "无法判定（服务不可达或指纹不足）",
        "unsupported": "该模块不支持非破坏性检查",
    }.get(state, state or "-")
    detail = (res.get("message") or res.get("reason") or "").strip()
    return "\n".join([
        f"## check：{mtype}/{name} @ {target}",
        f"- 结论：{state or '-'}（{meaning}）",
        f"- 说明：{detail or '无附加信息'}",
        "- 下一步：确认脆弱后用 msf run 执行；不脆弱就换模块或转人工验证。",
    ])


async def tool_run(args: dict) -> str:
    module = str(args.get("module") or "").strip().lstrip("/")
    if not module:
        return "需要 module，例如 exploit/multi/http/tomcat_mgr_upload"
    mtype = str(args.get("mtype") or (module.split("/", 1)[0] if "/" in module else "exploit")).lower()
    name = module.split("/", 1)[1] if module.startswith(mtype + "/") else module
    options = {str(k): v for k, v in (args.get("options") or {}).items()}
    ok, target = await _guard_target(options)
    if not ok:
        return f"[拒绝] {target}"
    if mtype in ("exploit", "post") and str(args.get("confirm") or "").lower() not in ("1", "true", "yes", "y"):
        # 破坏性动作要求显式确认：console 里点「执行」时前端会带 confirm，AI 也要写明理由。
        if not args.get("confirm"):
            return ("[需确认] 这是利用/后渗透动作，会把攻击流量打到目标。"
                    "确认目标在授权范围内后，用 confirm=true 重新调用（例如 {\"confirm\": true}）。")
    if mtype == "auxiliary":
        options.setdefault("RHOSTS", options.get("RHOSTS") or options.get("RHOST") or target)
    await _pace(target)
    client = await ensure_client()
    try:
        res = await asyncio.to_thread(client.module_execute, mtype, name, options, 60)
    except MsfError as e:
        return f"执行失败：{e}"
    job = res.get("job_id")
    uuid = res.get("uuid") or ""
    lines = [f"## 执行：{mtype}/{name} @ {target}"]
    if job is not None:
        lines.append(f"- 已作为后台任务运行：job_id={job}")
    if uuid:
        lines.append(f"- 执行 UUID：{uuid}")
    sid = res.get("session_id")
    if sid:
        lines.append(f"- 已获得会话：session {sid}（用 msf shell {sid} \"命令\" 继续操作）")
        lines.append("- 建议：把该会话登记进维护列表，后续横向/复测可直接复用。")
    elif job is not None:
        lines.append("- 下一步：等几秒后 msf sessions 看是否弹回会话；无会话则看 msf_console 输出定位原因。")
    if res.get("error"):
        lines.append(f"- 返回错误：{res.get('error')}")
    return "\n".join(lines)


async def tool_sessions(_args: dict) -> str:
    client = await ensure_client()
    try:
        sessions = await asyncio.to_thread(client.sessions)
    except MsfError as e:
        return f"读取会话失败：{e}"
    if not sessions:
        return "当前没有活动会话。可用 msf listener 起监听，或 msf run 触发反弹。"
    lines = ["## 活动会话"]
    for sid, meta in sessions.items():
        if not isinstance(meta, dict):
            continue
        lines.append(
            f"- session {sid}：{meta.get('type', '-')}｜{meta.get('tunnel_peer', '-')} → "
            f"{meta.get('target_host', '-')}（{meta.get('platform', '-')}/{meta.get('arch', '-')}）"
            f" via {meta.get('via_exploit', '-')}"
        )
    lines.append("- 操作：msf shell <id> \"命令\"；或让 AI 调 msf_session_cmd。")
    return "\n".join(lines)


def _collect_shell_output(chunks: list[str]) -> str:
    return "".join(chunks)


async def tool_session_cmd(args: dict) -> str:
    sid = str(args.get("session_id") or "").strip()
    command = str(args.get("command") or "").strip()
    if not sid or not command:
        return "需要 session_id 与 command"
    wait = max(1, min(int(args.get("wait") or 3), 20))
    client = await ensure_client()
    try:
        sessions = await asyncio.to_thread(client.sessions)
    except MsfError as e:
        return f"读取会话失败：{e}"
    meta = sessions.get(int(sid)) if sid.isdigit() and int(sid) in sessions else sessions.get(sid)
    if not isinstance(meta, dict):
        return f"会话 {sid} 不存在，先 msf sessions 看当前会话。"
    stype = str(meta.get("type") or "")
    buf: list[str] = []
    try:
        if "meterpreter" in stype:
            await asyncio.to_thread(client.meterpreter_write, sid, command.rstrip("\n") + "\n")
        else:
            await asyncio.to_thread(client.shell_write, sid, command.rstrip("\n") + "\n")
        deadline = time.time() + wait
        while time.time() < deadline:
            await asyncio.sleep(0.6)
            try:
                if "meterpreter" in stype:
                    r = await asyncio.to_thread(client.meterpreter_read, sid)
                else:
                    r = await asyncio.to_thread(client.shell_read, sid)
            except MsfError:
                break
            data = str(r.get("data") or "")
            if data:
                buf.append(data)
    except MsfError as e:
        return f"会话操作失败：{e}"
    out = _collect_shell_output(buf).strip()
    if not out:
        return (f"会话 {sid} 已发送命令，但 {wait}s 内没有新输出。"
                "可加大 wait 或在界面里继续看；无回显通常是被控端命令不存在或需要交互式 shell。")
    return f"## 会话 {sid} 输出\n{_limit(out)}"


async def tool_listener(args: dict) -> str:
    action = str(args.get("action") or "list").lower()
    client = await ensure_client()
    if action in ("list", "status"):
        try:
            jobs = await asyncio.to_thread(client.job_list)
        except MsfError as e:
            return f"读取任务失败：{e}"
        if not jobs:
            return "当前没有后台任务/监听。用 msf listener action=start payload=... lhost=... lport=... 起一个。"
        return "## 后台任务\n" + "\n".join(f"- job {jid}：{jname}" for jid, jname in jobs.items())
    if action in ("stop", "kill"):
        jid = str(args.get("job_id") or "").strip()
        if not jid:
            return "需要 job_id"
        try:
            await asyncio.to_thread(client.job_stop, jid)
        except MsfError as e:
            return f"停止失败：{e}"
        return f"已停止 job {jid}"
    if action != "start":
        return "action 只支持 start / list / stop"
    payload = str(args.get("payload") or "linux/x64/meterpreter/reverse_tcp")
    lhost = str(args.get("lhost") or "").strip()
    lport = str(args.get("lport") or "").strip() or "4444"
    if not lhost:
        return "需要 lhost（被控端可回连的地址；本机容器一般为控制台出口地址）"
    options = {
        "PAYLOAD": payload, "LHOST": lhost, "LPORT": lport,
        "ExitOnSession": "false", "EXITFUNC": "thread",
    }
    try:
        res = await asyncio.to_thread(client.module_execute, "exploit", "multi/handler", options, 30)
    except MsfError as e:
        return f"启动监听失败：{e}"
    job = res.get("job_id")
    return (f"已启动 {payload} 监听：{lhost}:{lport}"
            + (f"（job {job}）" if job is not None else "")
            + "\n被控端回连后 session 会自动出现在 msf sessions。")


async def tool_console(args: dict) -> str:
    command = str(args.get("command") or "").strip()
    if not command:
        return "需要 command，例如 search type:exploit platform:windows smb"
    client = await ensure_client()
    try:
        cid = await asyncio.to_thread(client.console_create)
        try:
            await asyncio.to_thread(client.console_write, cid, command)
            buf: list[str] = []
            deadline = time.time() + 12
            while time.time() < deadline:
                await asyncio.sleep(0.7)
                r = await asyncio.to_thread(client.console_read, cid)
                data = str(r.get("data") or "")
                if data:
                    buf.append(data)
                if not r.get("busy"):
                    break
            return _limit("".join(buf).strip() or "（命令已发送，无输出）")
        finally:
            try:
                await asyncio.to_thread(client.console_destroy, cid)
            except MsfError:
                pass
    except MsfError as e:
        return f"console 执行失败：{e}"


# ---------------------------------------------------------------------------
# 工具描述与分发
# ---------------------------------------------------------------------------

STATUS_SCHEMA = {
    "type": "function",
    "function": {
        "name": "msf_status",
        "description": "查看 Metasploit 集成状态：msfrpcd 是否就绪、MSF 版本、活动会话与后台任务（缺失时自动安装并启动）。",
        "parameters": {"type": "object", "properties": {}},
    },
}

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "msf_search",
            "description": (
                "在 Metasploit 里按关键词搜模块（exploit/auxiliary/payload/post）。"
                "指纹、版本、服务识别之后用它找现成利用链，比手写 payload 更快。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "关键词，如 eternalblue / tomcat / ssh / sqli"},
                    "mtype": {"type": "string", "enum": ["all", "exploit", "auxiliary", "payload", "post"]},
                    "limit": {"type": "integer", "description": "最多返回条数，默认 30"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_info",
            "description": "查看某个 Metasploit 模块的名称、描述、等级、参考与全部选项（执行前必看，避免填错参数）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "module": {"type": "string", "description": "完整模块路径，如 exploit/windows/smb/ms17_010_eternalblue"},
                    "mtype": {"type": "string", "description": "模块类型，可省略（从路径推断）"},
                },
                "required": ["module"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_check",
            "description": (
                "对模块做非破坏性 check（不利用），判断目标是否存在该漏洞。"
                "优先用它验证，再决定是否 msf_run。目标必须在授权白名单内。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "module": {"type": "string"},
                    "options": {"type": "object", "description": "模块选项，至少包含 RHOSTS（以及 RPORT/VHOST/TARGETURI 等）"},
                    "timeout": {"type": "integer", "description": "超时秒数，默认 90"},
                },
                "required": ["module", "options"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_run",
            "description": (
                "执行 Metasploit 模块（exploit/auxiliary/post）。利用类动作需 confirm=true 且目标在白名单内；"
                "拿到会话后用 msf_sessions / msf_session_cmd 继续。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "module": {"type": "string"},
                    "options": {"type": "object", "description": "模块选项（RHOSTS/RPORT/PAYLOAD/LHOST/LPORT…）"},
                    "confirm": {"type": "boolean", "description": "利用/后渗透动作必须为 true"},
                    "mtype": {"type": "string", "description": "模块类型，可省略"},
                },
                "required": ["module", "options"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_sessions",
            "description": "列出当前 Metasploit 活动会话（类型、对端、目标、平台、来源模块）。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_session_cmd",
            "description": "在指定会话里执行命令并回收输出（shell 或 meterpreter 自动识别）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "会话 ID，来自 msf_sessions"},
                    "command": {"type": "string", "description": "要执行的命令，如 id、whoami、sysinfo"},
                    "wait": {"type": "integer", "description": "等待输出的秒数，默认 3"},
                },
                "required": ["session_id", "command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_listener",
            "description": "管理反弹监听：action=start 起 multi/handler，list 看后台任务，stop 停某个 job。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["start", "list", "stop"]},
                    "payload": {"type": "string", "description": "默认 linux/x64/meterpreter/reverse_tcp"},
                    "lhost": {"type": "string"},
                    "lport": {"type": "string"},
                    "job_id": {"type": "string", "description": "action=stop 时必填"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "msf_console",
            "description": "把一条 msfconsole 命令丢给 Metasploit 并取回文本输出（search/use/options/db_status 等原生命令的兜底入口）。",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    },
]

_HANDLERS = {
    "msf_status": tool_status,
    "msf_search": tool_search,
    "msf_info": tool_info,
    "msf_check": tool_check,
    "msf_run": tool_run,
    "msf_sessions": tool_sessions,
    "msf_session_cmd": tool_session_cmd,
    "msf_listener": tool_listener,
    "msf_console": tool_console,
}


async def dispatch(tid: str, name: str, args: dict) -> str:
    handler = _HANDLERS.get(name)
    if handler is None:
        return f"[错误] 未知 Metasploit 工具：{name}"
    token = _OUT_TID.set(tid if tid and tid != "api" else None)
    try:
        return await handler(args or {})
    except MsfError as e:
        return f"[Metasploit] {e}"
    except Exception as e:  # noqa: BLE001 - 不能炸 agent 循环
        return f"[Metasploit 异常] {type(e).__name__}: {e}"
    finally:
        _OUT_TID.reset(token)


def strategy_block() -> str:
    """注入系统提示的自动调用策略；关闭集成时返回空串。"""
    if not is_enabled():
        return ""
    return """## Metasploit（已启用，可自动调用）
本环境在 Kali 容器里跑着 msfrpcd，你有一组 msf_* 工具，能力等价于 metasploit-mcp（模块搜索、非破坏性 check、执行、会话、监听、控制台）。
自动调用时机：
1. 指纹/版本/服务识别出「有公开利用链」的东西（SMB/MS17、Tomcat manager、WebLogic、Struts、Jenkins、Redis 未授权、SSH/FTP 弱口令、VNC、RDP 等）先 msf_search 找模块，再 msf_info 看选项。
2. 利用前优先 msf_check 做非破坏性验证；确认真实脆弱再 msf_run（必须 confirm=true，且目标必须在授权白名单内）。
3. 拿到会话后 msf_sessions 确认，用 msf_session_cmd 取证（id/whoami/hostname/ipconfig），再决定是否登记维护列表、横向或提权。
4. 需要原生 msfconsole 语义（search type:、db_status、show options 等）用 msf_console 兜底。
硬性要求：
- 目标不在白名单就停下来说明原因，不要尝试绕开；一次只用与当前证据相关的模块，不要盲目扫全库。
- 输出以真实 RPC 返回为准，禁止编造会话、漏洞结论或利用结果；失败要如实说明原因并给替代路径。
- 未经确认不要 kill 会话、不要停他人 job；利用类动作一次一个目标，避免并发误伤。"""
