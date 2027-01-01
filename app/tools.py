import asyncio
import re
import shlex
import time

from . import (
    access_hosts, batch, config, cve_db, events, guard, hexbrain, honeypot, kbgate, ledger_tools, msf,
    noise, revshell, selfnet, shell_stream, skill_kb, skills_lib,
)
from .kali import TOOL_PACKAGES, kali

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "run_nmap",
            "description": "对【已授权且在白名单内】的目标执行 nmap 端口与服务版本识别。",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "目标 IP/域名，必须在授权白名单内；扫描控制台自身可直接用默认 http://127.0.0.1:8090，后端会自动适配到 Kali 容器可达的内网地址",
                    },
                    "profile": {
                        "type": "string",
                        "enum": ["quick", "service", "full"],
                        "description": "quick=常用端口+版本(默认,较快)；service=附加默认 NSE 脚本；full=全端口(很慢，慎用)",
                    },
                    "ports": {
                        "type": "string",
                        "description": "可选端口规格，如 22,80,443 或 1-1000；仅允许数字/逗号/连字符",
                    },
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": (
                "在 Kali 执行容器内运行一条受限 shell 命令，用于调用 nmap 之外的工具"
                "（如 nuclei/ffuf/sqlmap/nikto 等）或查看系统信息。禁止破坏性命令。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "要执行的完整命令"},
                    "timeout": {
                        "type": "integer",
                        "description": "超时秒数，默认 180，最大 900",
                    },
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_tools",
            "description": "列出扫描工具清单及在 Kali 中的安装状态；缺失工具会在首次调用时按需 apt 安装。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "reverse_shell",
            "description": (
                "授权黑盒测试中用于漏洞复现的反弹 Shell 助手：生成各语言 payload"
                "（bash/nc/python/php/perl/powershell，可 URL 编码），并在 Kali 内管理"
                "后台监听（listen/status/stop，自动选择 ncat/nc/socat/python3）与自动探测 LHOST。"
                "仅可用于白名单内已授权目标；生成 payload 不执行，监听在 Kali 容器内运行。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["payload", "listen", "start", "status", "stop", "detect_lhost"],
                        "description": "payload=生成反弹命令；listen/start=起后台监听；status=查看监听与回连日志；stop=停止监听；detect_lhost=探测 Kali 可达 IP",
                    },
                    "lhost": {"type": "string", "description": "回调地址（目标可达的 Kali/中继 IP 或域名）"},
                    "lport": {"type": "integer", "description": "监听端口，默认 4444（1024-65535）"},
                    "shell": {
                        "type": "string",
                        "description": "payload 类型：auto(全部)/bash/bash_named_pipe/nc_fifo/nc_e/python3/php/perl/powershell",
                    },
                    "encode": {"type": "boolean", "description": "是否额外输出 URL 编码版本（用于 Web 参数/命令注入）"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill",
            "description": (
                "读取内置的 SOOJOY.AI 渗透打法/技能文档（漏洞原理、检测步骤、payload 思路、工具用法）。"
                "当需要某类漏洞的具体测试方法时调用，例如 sql_injection、xss、ssrf、idor、rce、"
                "ssti、xxe、csrf、weak_password_detection、nuclei、sqlmap、ffuf、subfinder 等；"
                "也可读取 brute-01..brute-12 弱口令专项与 sqli/sqli-round2 注入专项。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "skill": {
                        "type": "string",
                        "description": "技能 id，如 sql_injection、xss、idor、weak_password_detection、brute-04、sqli",
                    }
                },
                "required": ["skill"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "register_access",
            "description": (
                "当你在【已授权且在白名单内】目标上拿到可复用的访问通道时调用："
                "SSH/WinRM 账号密码或私钥、Webshell 地址与口令、反弹 shell 会话标识等，"
                "登记到控制台「维护列表」库并自动入库激活，可直接用于后续客户运维与内网横向。"
                "仅可登记白名单内目标；同一主机不要重复登记（反弹会话请带 shell_id=监听端口，会自动合并）；"
                "内网主机必须带 via=入口主机 host_id（控制台到内网没有路由，只能经跳板连接）；"
                "密码/私钥会加密存储，操作全程审计。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "目标 IP 或域名（必须在授权白名单内）"},
                    "kind": {"type": "string", "enum": ["ssh", "winrm", "webshell", "revshell"], "description": "通道类型"},
                    "channel": {"type": "string", "enum": ["regular", "temp"], "description": "regular=客户授权的正规运维通道(SSH/堡垒机)；temp=渗透临时通道(webshell/反弹shell)，默认 temp"},
                    "port": {"type": "integer", "description": "SSH/WinRM 端口，SSH 默认 22"},
                    "username": {"type": "string", "description": "登录用户名（SSH/WinRM）"},
                    "password": {"type": "string", "description": "登录密码或 webshell 口令（加密存储）"},
                    "private_key": {"type": "string", "description": "SSH 私钥全文（可选，加密存储）"},
                    "ws_url": {"type": "string", "description": "webshell 完整 URL（kind=webshell 必填）"},
                    "ws_param": {"type": "string", "description": "webshell 密码/参数名，如 x、cmd、pass（默认 cmd）"},
                    "ws_type": {"type": "string", "enum": ["php-cmd", "php-eval", "aspx-cmd", "jsp-cmd"], "description": "php-cmd=参数值直接是系统命令；php-eval=菜刀式 PHP 代码参数；默认 php-cmd"},
                    "shell_id": {"type": "string", "description": "反弹 shell 监听/会话标识（kind=revshell）"},
                    "via": {"type": "string", "description": "跳板主机 host_id（内网主机必填：控制台到内网无路由，host_exec 会经该 SSH 跳板隧道连接）"},
                    "customer": {"type": "string", "description": "客户/站点名称（可选）"},
                    "name": {"type": "string", "description": "主机备注名（可选，默认用地址生成）"},
                    "notes": {"type": "string", "description": "凭据来源、获取方式、权限级别、到期/清理建议等"},
                },
                "required": ["host", "kind"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "host_exec",
            "description": (
                "在【已入库】的运维主机（SSH/Webshell）上执行一条命令，"
                "用于从已控跳板机或内网立足点做内网发现、横向与取证。host_id 来自 register_access "
                "成功返回，或内网任务目标中的【入口主机】；只能操作 active 主机，命令全程审计，"
                "凭据由后端保管，不要在参数里索要或填写密码。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host_id": {"type": "string", "description": "维护列表库 ID（h_ 开头）"},
                    "command": {"type": "string", "description": "要在该主机上执行的 shell 命令"},
                    "timeout": {"type": "integer", "description": "超时秒数，默认 60，最大 300"},
                },
                "required": ["host_id", "command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_honeypot",
            "description": (
                "发现目标是蜜罐/诱捕环境时立即调用：后端会固定证据（原始响应、指纹、判定理由）、"
                "落盘并在任务里发出蜜罐告警，同时**立即停止整个测试任务**，不再发起任何后续探测。"
                "只要出现“服务指纹异常雷同、全端口全开放但返回同一页面、登录永远成功/失败文案一致、"
                "响应延迟高度一致、Cowrie/Kippo/Dionaea/T-Pot/Canary 等指纹、异常 banner/蜜罐 token”"
                "等迹象，先收集证据再调用本工具，不要继续尝试利用。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "evidence": {
                        "type": "string",
                        "description": "证据原文（必须真实，来自本次命令输出/HTTP 响应/端口指纹，含关键行与判定依据）",
                    },
                    "reason": {
                        "type": "string",
                        "description": "一句话判定理由，如“22 端口 banner 为 Cowrie 伪装、登录响应延迟恒为 3s”",
                    },
                    "level": {
                        "type": "string",
                        "enum": ["suspected", "confirmed"],
                        "description": "suspected=高度疑似（默认，仍立即停止）；confirmed=已确认蜜罐",
                    },
                    "signals": {
                        "type": "string",
                        "description": "可选：本次观察到的独立异常行为，用分号分隔（如“22/80/3306 banner 完全一致；随机口令也返回登录成功；延迟恒为 3.0s”）",
                    },
                },
                "required": ["evidence"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cve_lookup",
            "description": (
                "在本地 NVD 全量 CVE 库里按产品/版本/关键词查已知漏洞（离线，不联网）。"
                "拿到目标指纹（如 nginx 1.18、wordpress 插件名、apache:log4j）后先用它缩小范围，"
                "再决定验证哪几个 CVE；结果只是“该产品存在这些漏洞”，版本是否受影响要自己比对。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "产品/组件/关键词，可带版本，如 apache:log4j、nginx 1.18、wordpress plugin contact-form-7",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "batch_vuln_verify",
            "description": (
                "批量漏洞复验：客户给出准确 CVE 编号和一批目标（IP/域名/CIDR），对每个目标逐个判定该漏洞是否仍可利用。"
                "自动完成：目标解析与自动加白、存活探测、按编号取 payload（本地库 → nuclei 模板 → MSF 模块 check → 现写探针）、"
                "限速批量判定，判定未命中后继续跑实际利用复现（MSF exploit 模块 run 抓会话、ExploitDB 公开脚本落地编译执行，DoS 型同样执行），"
                "复现成功或拿到可直接复用的通道自动写入维护列表。"
                "当用户说“测一下这几个漏洞修没修”“批量验一下 CVE-xxxx”“复现一下”时调用；单目标深挖仍用普通渗透流程。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cves": {"type": "string", "description": "CVE 编号，多个用逗号或换行分隔，如 CVE-2021-44228,CVE-2017-0144"},
                    "targets": {"type": "string", "description": "目标清单原文，每行一个 IP/域名/CIDR，可直接粘贴客户 txt 内容"},
                    "customer": {"type": "string", "description": "客户名称（可选，报告留痕用）"},
                    "auth_no": {"type": "string", "description": "授权书编号（可选，报告留痕用）"},
                    "concurrency": {"type": "integer", "description": "同时探测的目标数，默认 2，最大 6"},
                    "exploit": {"type": "boolean", "description": "是否在执行判定后继续跑实际利用复现（默认 true；只想看存在性时传 false）"},
                    "allow_dos": {"type": "boolean", "description": "是否执行 DoS 型 exploit（默认 true，与常规 exploit 一并执行；仅当确认要跳过时传 false）"},
                },
                "required": ["cves", "targets"],
            },
        },
    },
]

def available_schemas() -> list[dict]:

    schemas = list(TOOL_SCHEMAS)
    if hexbrain.is_enabled():
        schemas.append(hexbrain.STATUS_SCHEMA)
        if hexbrain.available():
            schemas.extend(hexbrain.TOOL_SCHEMAS)
    if skill_kb.is_enabled() and skill_kb.available():
        schemas.extend(skill_kb.TOOL_SCHEMAS)

    if msf.available():
        schemas.append(msf.STATUS_SCHEMA)
        schemas.extend(msf.TOOL_SCHEMAS)

    schemas.extend(ledger_tools.TOOL_SCHEMAS)
    return schemas

def _truncate(text: str) -> str:
    limit = config.settings.max_tool_output_chars
    if len(text) <= limit:
        return text
    head = limit // 6
    tail = limit - head
    return (
        text[:head]
        + f"\n...[输出过长，已截断 {len(text) - limit} 字符；完整实时输出见界面事件流]...\n"
        + text[-tail:]
    )

async def _emit_output(tid: str, stream: str, chunk: str):
    events.manager.emit(tid, "tool.output", {"stream": stream, "chunk": chunk})

async def _maybe_ensure_first_tool(tid: str, command: str):

    m = re.match(
        r"^\s*(?:sudo\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*([A-Za-z0-9_.\-]+)",
        command or "",
    )
    if not m:
        return
    binary = m.group(1)
    if binary in TOOL_PACKAGES and not await kali.is_installed(binary):
        await kali.ensure_tool(binary, lambda s, c: _emit_output(tid, s, c))

async def _exec_shell(tid: str, command: str, timeout: int | None = None, ensure: bool = True) -> str:
    mgr = events.manager

    ok, reason = guard.check_command(command)
    if not ok:
        mgr.emit(tid, "tool.blocked", {"command": command, "reason": reason})
        return f"[命令已被安全策略拦截] {reason}"

    if ensure:
        try:
            await _maybe_ensure_first_tool(tid, command)
        except Exception as e:
            mgr.emit(tid, "tool.output", {"stream": "stderr", "chunk": f"[pt] 工具检查失败：{e}\n"})

    timeout = max(1, min(int(timeout or config.settings.tool_timeout), 900))
    stop_event = mgr.get(tid)["stop"]

    orig_command = command
    stream_note = ""

    try:
        new_cmd, changed, note = shell_stream.streamify_command(command)
        if changed and await shell_stream.ensure_filter(kali):
            command = new_cmd
            stream_note = note
    except Exception:
        pass

    if not command.lstrip().startswith("export "):
        command = "export PYTHONUNBUFFERED=1; " + command

    mgr.emit(tid, "tool.start", {"command": command, "timeout": timeout})
    if stream_note:
        await _emit_output(tid, "stdout", stream_note)

    buf: list[str] = []

    async def on_output(stream: str, chunk: str):
        buf.append(chunk)
        await _emit_output(tid, stream, chunk)

    async def on_idle(elapsed: float, total_bytes: int):
        low = orig_command.lower()
        if re.search(r"\|\s*(tail|head)\b", low):
            hint = "命令末尾的 tail/head 会缓冲到结束；已尽量改为实时输出，若仍无进度，请用 tee 落盘并让脚本定期打印进度"
        elif any(k in low for k in (
            "brute", "hydra", "medusa", "svcrack", "svwar", "ffuf", "sqlmap", "nmap",
            "gobuster", "dirb", "nikto", "enum4linux", "masscan", "naabu", "wfuzz",
        )):
            hint = "爆破/扫描按批次输出，长时间无新行多为正在等待目标响应或脚本未打印进度"
        else:
            hint = "命令仍在运行，暂无新输出"
        mgr.emit(tid, "tool.heartbeat", {
            "elapsed": elapsed, "bytes": total_bytes, "hint": hint,
        })

    result = await kali.run_stream(
        command, on_output, timeout=timeout, stop_event=stop_event,
        idle_timeout=15.0, on_idle=on_idle,
    )
    mgr.emit(tid, "tool.result", result)

    output = "".join(buf)
    flags = []
    if result["timed_out"]:
        flags.append("TIMEOUT")
    if result["killed"]:
        flags.append("KILLED")
    flag_txt = (" " + "/".join(flags)) if flags else ""
    hint = ""
    try:
        hint = selfnet.shell_self_hint(command, result.get("rc"), output)
    except Exception:
        hint = ""
    if hint:
        await _emit_output(tid, "stdout", hint + "\n")
    body = f"$ {command}\n{output}\n"
    if hint:
        body += hint + "\n"
    body += f"[exit={result['rc']} duration={result['duration']}s{flag_txt}]"
    return _truncate(body)

async def _run_nmap(tid: str, args: dict) -> str:
    target = str(args.get("target", "")).strip()
    ok, reason = guard.is_target_allowed(target)
    if not ok:

        grant = guard.intranet_autogrant(tid, target, note="run_nmap")
        if grant:
            events.manager.emit(tid, "allowlist.auto", {"target": target, "note": grant})
            ok, reason = guard.is_target_allowed(target)
    if not ok:
        events.manager.emit(tid, "tool.blocked", {"tool": "run_nmap", "reason": reason})
        return f"[目标被白名单拦截] {reason}"

    profile = str(args.get("profile", "quick") or "quick").strip()
    if profile not in ("quick", "service", "full"):
        profile = "quick"
    ports = str(args.get("ports", "") or "").strip()
    ports_ok, ports_reason = guard.valid_ports(ports)
    if not ports_ok:
        return f"[参数错误] {ports_reason}"

    raw_target = target
    adapt = selfnet.adapt_nmap_target(target, ports)
    if adapt.get("changed"):
        note = adapt.get("note") or ""
        if note:
            await _emit_output(tid, "stdout", note + "\n")
        target = adapt["exec_host"]
        if adapt.get("exec_ports"):
            ports = adapt["exec_ports"]

    if not await kali.ensure_tool("nmap", lambda s, c: _emit_output(tid, s, c)):
        return "[错误] nmap 按需安装失败，无法执行；请在 Kali 容器内手动 apt-get install nmap 后重试。"

    host_timeout = {"quick": 240, "service": 500, "full": 800}[profile]
    parts = [
        "nmap", "-Pn", "-n", "-T4", "--open", "-sV",
        "--max-retries", "1", "--stats-every", "10s",
        "--host-timeout", f"{host_timeout}s",
    ]
    if profile == "service":
        parts.append("-sC")
    if profile == "full":
        parts.append("-p-")
    elif ports:
        parts += ["-p", ports]
    parts.append(shlex.quote(target))
    command = " ".join(parts)

    timeout = {"quick": 300, "service": 600, "full": 900}[profile]

    try:
        await noise.pace_text(target)
    except Exception:
        pass
    out = await _exec_shell(tid, command, timeout=timeout, ensure=False)

    adapt_note = (adapt.get("note") or "") if adapt.get("changed") else ""
    if adapt_note:
        out = adapt_note + "\n" + out

    if not adapt.get("changed"):
        try:
            diag = selfnet.empty_loopback_hint(raw_target, out)
            if diag and "[网络诊断]" not in out:
                await _emit_output(tid, "stdout", diag + "\n")
                out = out + "\n" + diag
        except Exception:
            pass
    return out

async def _run_shell(tid: str, args: dict) -> str:
    command = str(args.get("command", "")).strip()
    if not command:
        return "[参数错误] command 不能为空"
    timeout = args.get("timeout")

    try:
        await noise.pace_text(command)
    except Exception:
        pass
    return await _exec_shell(tid, command, timeout=timeout, ensure=True)

async def _reverse_shell(tid: str, args: dict) -> str:
    action = str(args.get("action", "payload")).strip()
    try:
        port = revshell.normalize_port(args.get("lport"))
    except ValueError as e:
        return f"[参数错误] {e}"

    if action == "detect_lhost":
        return await _exec_shell(tid, revshell.detect_lhost_cmd(), timeout=30, ensure=False)

    if action == "payload":
        lhost = str(args.get("lhost", "")).strip()
        if not lhost:
            return (
                "[参数错误] 生成 payload 需要 lhost。可先调用 action=detect_lhost 获取 Kali IP；"
                "外部目标需填写目标可达的公网/中继地址。"
            )
        try:
            return revshell.build_payload_text(
                lhost, port,
                shell=str(args.get("shell", "auto") or "auto"),
                encode=bool(args.get("encode", False)),
            )
        except ValueError as e:
            return f"[参数错误] {e}"

    if action in ("listen", "start"):
        out = await _exec_shell(tid, revshell.listener_start_cmd(port), timeout=30, ensure=False)
        if "STARTED" in out or "ALREADY_RUNNING" in out:
            await _auto_register_listener(tid, port, args, out)
        return out
    if action == "status":
        return await _exec_shell(tid, revshell.listener_status_cmd(), timeout=30, ensure=False)
    if action == "stop":
        return await _exec_shell(tid, revshell.listener_stop_cmd(port), timeout=30, ensure=False)
    return f"[参数错误] 未知 action：{action}"

async def _auto_register_listener(tid: str, port: int, args: dict, start_out: str) -> None:

    try:
        lhost = str(args.get("lhost", "")).strip()
        if not lhost:
            try:
                det = await _exec_shell(tid, revshell.detect_lhost_cmd(), timeout=30, ensure=False)
                lhost = revshell.parse_lhost(det)
            except Exception:
                lhost = ""
        payload = ""
        if lhost:
            try:
                payload = revshell.build_payload_text(
                    lhost, port, shell=str(args.get("shell", "auto") or "auto")
                )
            except Exception:
                payload = ""
        notes = (
            "反弹监听自动登记（reverse_shell listen）。\n"
            + (f"LHOST={lhost} LPORT={port}\n" if lhost else "")
            + "监听进程/日志在 Kali 容器 /data/listeners；目标回连后可用 "
            "register_access(kind=revshell, host=目标IP, shell_id=" + str(port) + ") 补全目标并合并。\n"
            "启动输出：\n" + start_out[-800:]
        )
        data = {
            "name": f"反弹Shell监听:{port}",
            "kind": "revshell",
            "channel": "temp",
            "host": lhost or f"listener:{port}",
            "port": port,
            "shell_id": str(port),
            "rev_lhost": lhost,
            "rev_payload": payload,
            "notes": notes,
        }
        existing = access_hosts.find_by_shell_id(str(port))
        if existing:
            rec = access_hosts.update_host(existing["id"], data, actor="ai")
            if rec and rec.get("status") != "active":
                rec = access_hosts.set_status(rec["id"], "active", actor="ai")
        else:
            rec = access_hosts.add_host(
                data, status="active", auth_source="ai",
                source_task=tid, actor="ai", auto_activate=True,
            )
        if rec:
            events.manager.emit(tid, "host.active", {
                "id": rec["id"], "name": rec.get("name"),
                "kind": "revshell", "status": "active",
            })
    except Exception as e:
        try:
            events.manager.emit(tid, "host.register_error",
                                {"error": f"{type(e).__name__}: {e}"})
        except Exception:
            pass

async def _read_skill(_tid: str, args: dict) -> str:
    skill = str(args.get("skill", "")).strip()
    if not skill:
        return "[参数错误] skill 不能为空"
    return skills_lib.read_skill(skill)

async def _register_access(tid: str, args: dict) -> str:
    host = str(args.get("host", "")).strip()
    kind = str(args.get("kind", "")).strip()
    if not host:
        return "[参数错误] host 不能为空（反弹 shell 也请填写目标/回调地址）"
    ok, reason = guard.is_target_allowed(host)
    if not ok:

        grant = guard.intranet_autogrant(tid, host, note="register_access")
        if grant:
            events.manager.emit(tid, "allowlist.auto", {"host": host, "note": grant})
            ok, reason = guard.is_target_allowed(host)
    if not ok:
        events.manager.emit(tid, "tool.blocked", {"tool": "register_access", "reason": reason})
        return (f"[目标被白名单拦截] 不能登记未授权主机：{reason}\n"
                "（若这是内网横向发现的地址：内网横向任务只对私有地址自动加白；公网地址请先在设置→白名单手动添加。）")
    if kind not in ("ssh", "winrm", "webshell", "revshell"):
        return f"[参数错误] 未知通道类型：{kind}"
    if kind == "webshell" and not str(args.get("ws_url", "")).strip():
        return "[参数错误] webshell 必须提供 ws_url"

    shell_id = str(args.get("shell_id", "")).strip()
    existing = access_hosts.find_by_shell_id(shell_id) if (kind == "revshell" and shell_id) else None
    try:
        if existing:

            rec = access_hosts.update_host(existing["id"], dict(args), actor="ai")
            if rec and rec.get("status") != "active":
                rec = access_hosts.set_status(rec["id"], "active", actor="ai")
            access_hosts.add_audit(
                "host.auto_confirm", existing["id"],
                f"AI 登记合并并自动激活 来源任务={tid}", "ai",
            )
        else:
            rec = access_hosts.add_host(
                dict(args), status="active", auth_source="ai",
                source_task=tid, actor="ai", auto_activate=True,
            )
    except Exception as e:
        return f"[登记失败] {type(e).__name__}: {e}"

    events.manager.emit(tid, "host.active", {
        "id": rec["id"], "name": rec.get("name"),
        "kind": kind, "status": rec.get("status"),
    })
    return (
        f"[已自动接入维护列表] {rec.get('name')}（{kind}/{rec.get('channel')}，id={rec['id']}，状态=已入库）。"
        "可在专业模式「主机」面板查看并连接：SSH/Webshell 可直接执行命令、管理文件；"
        "反弹会话可在该条目管理监听状态、Payload 与回连日志。凭据加密存储、操作全程审计；"
        "客户报告仍须按要求原样记录凭据与获取过程。"
    )

async def _host_exec(tid: str, args: dict) -> str:
    hid = str(args.get("host_id", "")).strip()
    cmd = str(args.get("command", "")).strip()
    if not hid or not cmd:
        return "[参数错误] host_id 与 command 均为必填"
    h = access_hosts.get_host(hid)
    if not h:
        return f"[主机不存在] {hid}；请先用 register_access 登记，或在「维护列表」面板添加。"
    if h.get("status") != "active":
        return (f"[主机不可用] {h.get('name')} 当前状态={h.get('status')}，"
                "请先在专业模式「维护列表」面板将其激活（已归档/已清理需重新入库）。")
    try:
        timeout = max(5, min(int(args.get("timeout") or 60), 300))
    except (TypeError, ValueError):
        timeout = 60
    access_hosts.add_audit("host.exec_ai", hid, cmd[:500], actor="ai")
    try:
        r = await access_hosts.exec_on_host(h, cmd, timeout=timeout)
        via_note = ""
    except Exception as e:
        access_hosts.add_audit("host.exec_ai_error", hid, f"{type(e).__name__}: {e}"[:300], actor="ai")
        via_note = ""

        vid = ""
        if not str(h.get("via") or "").strip() and (h.get("kind") or "") == "ssh" and guard.is_intranet_task(tid):
            vid = guard.intranet_entry_hint(tid)
        if vid and vid != hid:
            h2 = dict(h)
            h2["via"] = vid
            try:
                r = await access_hosts.exec_on_host(h2, cmd, timeout=timeout)
                via_note = (
                    f"[已自动经跳板] 直连失败（{type(e).__name__}），已改经入口主机 {vid} 隧道执行。"
                    f"建议用 register_access(host={h.get('host')}, kind=ssh, via={vid}) 把跳板补登记到该主机。\n"
                )
            except Exception as e2:
                access_hosts.add_audit("host.exec_ai_error", hid, f"via {vid}: {type(e2).__name__}: {e2}"[:300], actor="ai")
                return (
                    f"[执行失败] 直连：{type(e).__name__}: {e}\n"
                    f"[执行失败] 经入口主机 {vid}：{type(e2).__name__}: {e2}\n"
                    "[hint] 若该主机确实只能从别的跳板进去，请用 register_access 带 via=<跳板 host_id> 重新登记。"
                )
        else:
            hint = ""
            if not str(h.get("via") or "").strip() and (h.get("kind") or "") == "ssh":
                hint = (
                    "\n[hint] 该主机未登记跳板（via）。控制台编排器与内网通常没有路由，直连会超时/拒绝；"
                    "若它只能从入口主机跳进去，请用 register_access 带 via=<入口主机 host_id> 重新登记同一台主机"
                    "（同目标会自动合并、保留原凭据），之后的 host_exec 会经跳板隧道执行。"
                )
            return f"[执行失败] {type(e).__name__}: {e}{hint}"
    out = r.get("out") or ""
    err = r.get("err") or ""
    if err:
        out += "\n[stderr]\n" + err
    if not out.strip():
        out = "(无输出)"
    limit = config.settings.max_tool_output_chars
    if len(out) > limit:
        out = out[:limit] + "\n…[输出已截断]"
    return (via_note or "") + f"[host {h.get('name')} rc={r.get('rc')}]\n{out}"

async def _list_tools(tid: str, _args: dict) -> str:
    status = await kali.installed_status()
    events.manager.emit(tid, "tool.result", {"tool": "list_tools", "installed": status})
    lines = ["工具安装状态（缺失者首次调用时自动 apt 安装）："]
    for binary, installed in status.items():
        lines.append(f"  {binary:<14} {'已安装' if installed else '未安装（按需）'}")
    return "\n".join(lines)

async def _report_honeypot(tid: str, args: dict) -> str:

    evidence = str(args.get("evidence") or "").strip()
    reason = str(args.get("reason") or "").strip() or "AI 判定目标为蜜罐/诱捕环境"
    level = str(args.get("level") or "suspected")
    if not evidence:
        return (
            "[拒绝] report_honeypot 必须提供 evidence：把触发判定的真实原文贴进来"
            "（banner、HTTP 响应头/正文、端口指纹、登录返回等），不要只写结论。"
        )
    ok, why = honeypot.validate_evidence(evidence, reason, str(args.get("signals") or ""))
    if not ok:
        events.manager.emit(tid, "honeypot.rejected", {"reason": reason[:200], "why": why[:300]})
        return (
            "[拒绝 · 证据不足，任务继续] " + why
            + "\n取证建议：先只跑低噪声探测（banner 抓取、单次 GET 首页、不存在路径对比），"
            "把真实响应原文拼进 evidence 再调用；确认是正常业务就在总结里写清为什么不是蜜罐。"
        )
    target = ""
    try:
        target = ((events.manager.get(tid) or {}).get("meta") or {}).get("target", "") or ""
    except Exception:
        target = ""
    rec = honeypot.mark_and_emit(tid, target, evidence, f"{reason}｜证据判定：{why}", level)
    events.manager.emit(tid, "honeypot.stop", {"reason": rec.get("reason", ""), "file": rec.get("file", "")})
    return (
        "[蜜罐告警 · 已紧急停止] 证据已固定并落盘，本任务不再执行任何命令。\n"
        f"判定：{rec.get('level') == 'confirmed' and '已确认蜜罐' or '高度疑似蜜罐'} · {rec.get('reason', '')}\n"
        f"证据文件：{rec.get('file', '')}\n"
        f"证据原文（前 600 字）：\n{(evidence or '')[:600]}\n"
        "注意：不要再尝试任何探测、爆破或利用；直接输出中文总结（含判定依据与已固定的证据、已排除的误判可能）。"
    )

async def _cve_lookup(_tid: str, args: dict) -> str:

    query = str(args.get("query") or "").strip()
    if not query:
        return "[错误] cve_lookup 需要 query（CVE 编号，或产品/组件/关键词）。"
    res = await asyncio.to_thread(cve_db.lookup_any, query)
    return cve_db.format_for_ai(res)

async def _batch_vuln_verify(tid: str, args: dict) -> str:
    cves = str(args.get("cves") or "").strip()
    targets = str(args.get("targets") or "").strip()
    if not cves or not targets:
        return "[错误] batch_vuln_verify 需要 cves（编号）与 targets（目标清单）。"
    res = await batch.start(
        cves, targets,
        customer=str(args.get("customer") or ""),
        auth_no=str(args.get("auth_no") or ""),
        concurrency=int(args.get("concurrency") or 2),
        exploit=bool(args.get("exploit", True)),
        allow_dos=bool(args.get("allow_dos", True)),
    )
    if not res.get("ok"):
        return f"[错误] 批量复验未启动：{res.get('error')}"
    bid = res["batch"]["id"]
    events.manager.emit(tid, "batch.start", {
        "batch_id": bid, "cves": res["batch"]["cves"], "targets": len(res["batch"]["targets"]),
    })
    deadline = time.time() + 3000
    last = 0
    while time.time() < deadline:
        await asyncio.sleep(3)
        cur = batch.get(bid) or {}
        done = len(cur.get("rows") or [])
        if done != last:
            last = done
            events.manager.emit(tid, "batch.progress", {
                "batch_id": bid, "checks": done,
                "stats": batch._stats(cur) if cur else {},
            })
        if cur.get("status") in ("done", "stopped", "error"):
            break
    final = batch.get(bid) or {}
    return batch.summary_text(final)

async def dispatch(tid: str, name: str, args: dict) -> str:

    if honeypot.tripped(tid) and name != "report_honeypot":
        return "[已停止] 本任务已判定目标为蜜罐/诱捕环境，全部测试已紧急终止，不再执行任何命令。请直接输出收尾说明。"
    gate = kbgate.blocked(tid, name)
    if gate:
        return gate
    events.manager.emit(tid, "tool.call", {"name": name, "arguments": args})
    try:
        if name == "run_nmap":
            result = await _run_nmap(tid, args)
        elif name == "run_shell":
            result = await _run_shell(tid, args)
        elif name == "list_tools":
            result = await _list_tools(tid, args)
        elif name == "reverse_shell":
            result = await _reverse_shell(tid, args)
        elif name == "read_skill":
            result = await _read_skill(tid, args)
        elif name == "register_access":
            result = await _register_access(tid, args)
        elif name == "report_honeypot":
            result = await _report_honeypot(tid, args)
        elif name == "cve_lookup":
            result = await _cve_lookup(tid, args)
        elif name == "batch_vuln_verify":
            result = await _batch_vuln_verify(tid, args)
        elif name == "host_exec":
            result = await _host_exec(tid, args)
        elif name == "hb_status" or name.startswith("hb_"):
            result = await hexbrain.dispatch(tid, name, args)
        elif name in ("search_skill_kb", "read_skill_kb"):
            result = await skill_kb.dispatch(tid, name, args)
        elif name.startswith("msf_"):
            result = await msf.dispatch(tid, name, args)
        elif name in ledger_tools._HANDLERS:
            result = await ledger_tools.dispatch(tid, name, args)
        else:
            result = f"[错误] 未知工具：{name}"
    except Exception as e:
        events.manager.emit(tid, "tool.error", {"name": name, "error": f"{type(e).__name__}: {e}"})
        return f"[工具异常] {type(e).__name__}: {e}"

    if name in ledger_tools._HANDLERS and isinstance(result, str) and result.strip():
        events.manager.emit(tid, "tool.output", {
            "stream": "stdout", "chunk": f"[{name}] " + result.strip()[:4000] + "\n",
        })

    if name in ("run_nmap", "run_shell", "host_exec") and isinstance(result, str) and result:
        hits = honeypot.scan_output(result)
        if hits and not honeypot.tripped(tid):
            result += (
                "\n\n[蜜罐可疑迹象] " + "；".join(hits)
                + "\n若这些迹象能用实证支撑（banner/响应原文、全端口同一指纹、登录指标异常一致等），"
                "先把证据原文贴进 report_honeypot(evidence=..., reason=...) 让后端固定证据并立即停任务，"
                "不要再发起新的探测或利用尝试；若判断是正常业务，必须在总结里写清为什么不是蜜罐。"
            )

    if name in ("run_nmap", "run_shell") and isinstance(result, str) and result:
        try:
            asyncio.create_task(
                asyncio.to_thread(ledger_tools.auto_ingest, tid, result, name == "run_nmap")
            )
        except Exception:
            pass
    try:
        if name in kbgate._LOOKUP:
            kbgate.note_lookup(tid, name, args, result)
        else:
            new_keys = kbgate.note_output(tid, name, result)
            if new_keys and isinstance(result, str):
                result += (
                    "\n\n[指纹门槛] 本轮拿到新的目标指纹：" + "、".join(new_keys[:6])
                    + "。按硬性规则，下一次探测/利用动作会被拦下，必须先查库："
                    "hb_cve(action=\"search\", query=\"<组件 版本>\")、hb_plan_tests(feature=...)、"
                    "search_skill_kb(query=...)、read_skill(skill=...)、cve_lookup(query=...) 任选其一并拿到结果。"
                )
    except Exception:
        pass
    return result

async def run_direct(tid: str, command: str):

    mgr = events.manager
    mgr.update_meta(tid, status="running")
    mgr.emit(tid, "task.started", {"mode": "direct", "command": command})

    ok, reason = guard.check_command(command)
    if not ok:
        mgr.emit(tid, "tool.blocked", {"command": command, "reason": reason})
        mgr.emit(tid, "task.error", {"message": f"命令被安全策略拦截：{reason}"})
        mgr.update_meta(tid, status="blocked", error=reason)
        return

    try:
        await _exec_shell(tid, command, ensure=True)

        if mgr.is_stopped(tid):
            mgr.emit(tid, "task.stopped", {"reason": "用户停止"})
            mgr.update_meta(tid, status="stopped")
            return
        mgr.emit(tid, "task.done", {"summary": "direct command finished"})
        mgr.update_meta(tid, status="done")
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        mgr.emit(tid, "task.error", {"message": msg})
        mgr.update_meta(tid, status="error", error=msg[:500])

async def installed_status() -> dict[str, bool]:
    return await kali.installed_status()
