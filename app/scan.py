"""一键自动扫描（MVP，非破坏性）。

用户只输入 URL、选择深度（加入白名单即视为授权，无需勾选），后端按固定 playbook 顺序执行，
每一步都通过 TaskManager 事件实时推给前端（复用 SSE 终端流）：

  1. 存活与 DNS
  2. 端口与服务版本（nmap；standard 附加默认 NSE，deep 全端口）
  3. Web 指纹（响应头 / title / generator / whatweb）
  4. 漏洞脚本（可选，nmap --script vuln，默认关）或只读漏洞库检索（searchsploit）
  5. AI 中文报告（未配置 key 时用规则摘要），落盘 Markdown + HTML

边界：不做口令爆破、漏洞利用、拒绝服务、写入或反弹 shell；
所有目标必须先过白名单，命令经 guard 危险操作拦截，可随时停止。
"""
from __future__ import annotations

import html
import re
import shlex
from urllib.parse import urlparse

from . import agent, config, events, guard, tools
from .kali import kali
from .runtime_settings import REPORTS_DIR, runtime

# Web 指纹探测脚本（__HOST__ 占位，避免 f-string 花括号转义）。
_WEB_SCRIPT = r'''set +e
HOST=__HOST__
PORT=__PORT__
if [ -n "$PORT" ]; then CANDIDATES=("http://$HOST:$PORT" "https://$HOST:$PORT"); else CANDIDATES=("http://$HOST" "https://$HOST"); fi
for U in "${CANDIDATES[@]}"; do
  CODE=$(curl -skS -o /dev/null -w '%{http_code}' --max-time 8 "$U" 2>/dev/null)
  echo "### $U -> HTTP $CODE"
  if [ "$CODE" != "000" ] && [ -n "$CODE" ]; then
    echo "== response headers =="
    curl -skS -I -L --max-time 15 "$U" 2>/dev/null | head -40
    echo "== title / generator =="
    curl -skS -L --max-time 15 "$U" 2>/dev/null | tr '\n' ' ' \
      | grep -oiE '<title>[^<]*</title>|name="generator"[^>]*content="[^"]*"|content="[^"]*"[^>]*name="generator"' | head -10
    echo "== whatweb =="
    if command -v whatweb >/dev/null 2>&1; then whatweb --color=never "$U" 2>/dev/null | head -30; else echo "(whatweb 未安装，可在「工具库」安装)"; fi
    break
  fi
done
'''

_REPORT_CSS = """
:root{--bg:#07090c;--fg:#c6ced6;--dim:#6f7a86;--green:#3fd07a;--cyan:#5ac8e0;--purple:#a78bfa;--line:#1a212a;}
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--fg);
font-family:"SFMono-Regular",Consolas,Menlo,"PingFang SC","Microsoft YaHei",monospace;
line-height:1.8;padding:36px 18px} .wrap{max-width:980px;margin:0 auto}
.bar{color:var(--dim);font-size:12px;border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:24px}
h1{color:#5be58f;font-size:24px;margin:0 0 18px;text-shadow:0 0 18px rgba(91,229,143,.22)}
h2{color:var(--cyan);font-size:17px;margin:30px 0 12px;border-left:3px solid var(--green);padding-left:10px}
h3{color:var(--purple);font-size:15px;margin:20px 0 8px}
p,li{font-size:14px;color:#cdd5dd} ul,ol{padding-left:1.5em;margin:.5em 0} li{margin:.35em 0}
strong{color:#eef3f7} a{color:var(--cyan);text-decoration:none;border-bottom:1px dashed #2c4a55}
table{border-collapse:collapse;width:100%;margin:14px 0;font-size:13px;display:block;overflow-x:auto}
th,td{border:1px solid var(--line);padding:8px 12px;text-align:left;vertical-align:top}
th{background:#101821;color:var(--green);white-space:nowrap}
tbody tr:nth-child(even){background:rgba(255,255,255,.018)}
code{background:#0b1117;border:1px solid var(--line);padding:2px 6px;border-radius:5px;color:#5be58f;font-size:12.5px}
pre{background:#0b1117;border:1px solid var(--line);border-radius:8px;padding:16px;overflow-x:auto;margin:12px 0}
pre code{border:0;background:none;padding:0;color:#d3dae1;white-space:pre;font-size:13px}
blockquote{border-left:3px solid var(--green);background:rgba(63,208,122,.06);margin:.8em 0;padding:.6em 14px;border-radius:0 8px 8px 0;color:#aebcb3}
hr{border:0;border-top:1px solid var(--line);margin:22px 0}
"""


def _md_inline(text: str) -> str:
    s = html.escape(text, quote=False)
    s = re.sub(r"`([^`]+)`", lambda m: "<code>" + m.group(1) + "</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\*])\*([^\*\n]+)\*(?![\*])", r"<em>\1</em>", s)

    def _link(m):
        label, url = m.group(1), html.escape(m.group(2), quote=True)
        if re.match(r"^(https?:|mailto:)", url, re.I):
            return f'<a href="{url}" target="_blank" rel="noopener noreferrer">{label}</a>'
        return label

    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, s)
    return s


def _md_to_html(md: str) -> str:
    lines = (md or "").replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i].strip()
        if not line:
            i += 1
            continue
        if line.startswith("```"):
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            lvl = len(m.group(1))
            out.append(f"<h{lvl}>{_md_inline(m.group(2).strip())}</h{lvl}>")
            i += 1
            continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", line):
            out.append("<hr>")
            i += 1
            continue
        # 表格：当前行含 |，下一行为 |---| 分隔行
        if ("|" in line and i + 1 < n and "-" in lines[i + 1]
                and re.match(r"^\s*\|?[\s:\-\|]+\|?\s*$", lines[i + 1])):
            header = [c.strip() for c in line.strip("|").split("|")]
            i += 2
            rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            t = ["<table><thead><tr>"]
            t += ["<th>" + _md_inline(h) + "</th>" for h in header]
            t.append("</tr></thead><tbody>")
            for r in rows:
                t.append("<tr>")
                for k in range(len(header)):
                    t.append("<td>" + _md_inline(r[k] if k < len(r) else "") + "</td>")
                t.append("</tr>")
            t.append("</tbody></table>")
            out.append("".join(t))
            continue
        if re.match(r"^[-*+]\s+", line):
            items = []
            while i < n and re.match(r"^\s*[-*+]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*+]\s+", "", lines[i]).strip())
                i += 1
            out.append("<ul>" + "".join("<li>" + _md_inline(x) + "</li>" for x in items) + "</ul>")
            continue
        if re.match(r"^\d+[.)]\s+", line):
            items = []
            while i < n and re.match(r"^\s*\d+[.)]\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+[.)]\s+", "", lines[i]).strip())
                i += 1
            out.append("<ol>" + "".join("<li>" + _md_inline(x) + "</li>" for x in items) + "</ol>")
            continue
        if line.startswith(">"):
            q = []
            while i < n and lines[i].strip().startswith(">"):
                q.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            out.append("<blockquote>" + _md_inline(" ".join(q)) + "</blockquote>")
            continue
        para = [line]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            is_table_sep = (
                "|" in nxt and i + 1 < n and "-" in lines[i + 1]
                and re.match(r"^\s*\|?[\s:\-\|]+\|?\s*$", lines[i + 1])
            )
            if (not nxt or nxt.startswith("#") or nxt.startswith("```")
                    or re.match(r"^[-*+]\s", nxt) or re.match(r"^\d+[.)]\s", nxt)
                    or nxt.startswith(">") or is_table_sep):
                break
            para.append(nxt)
            i += 1
        out.append("<p>" + _md_inline(" ".join(para)) + "</p>")
    return "\n".join(out)


def _normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    return raw


def _parse_target(url: str) -> tuple[str, str, int | None]:
    p = urlparse(url)
    host = (p.hostname or "").lower()
    port = p.port
    scheme = p.scheme or "http"
    return host, scheme, port


def _extract_ports(nmap_text: str) -> list[dict]:
    rows = []
    for m in re.finditer(r"^\s*(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", nmap_text or "", re.M):
        rows.append({
            "port": m.group(1), "proto": m.group(2),
            "service": m.group(3), "version": m.group(4).strip(),
        })
    return rows


def _fallback_report(host: str, depth: str, ports_text: str, web_text: str, vuln_text: str) -> str:
    ports = _extract_ports(ports_text)
    lines = [
        "# 渗透测试初步报告（规则摘要）",
        "",
        f"- 目标：`{host}`",
        f"- 扫描深度：{depth}",
        "- 方式：非破坏性快速扫描（未做爆破 / 利用 / DoS / 写入）",
        "",
        "## 一、端口与服务",
        "",
    ]
    if ports:
        lines += ["| 端口 | 协议 | 服务 | 版本/备注 |", "| --- | --- | --- | --- |"]
        for p in ports:
            lines.append(
                f"| {p['port']} | {p['proto']} | {p['service']} | {p['version'].replace('|', '/') or '-'} |"
            )
    else:
        lines.append("未从扫描输出中解析到开放端口（可能被防火墙过滤，或扫描未完成）。")

    lines += ["", "## 二、Web 指纹", ""]
    if web_text and "###" in web_text:
        for ln in web_text.splitlines():
            if ln.strip():
                lines.append("```" if ln.startswith("###") else "")
                lines.append(ln)
        lines = [x for x in lines if x != "```"]
    else:
        lines.append("未探测到可访问的 Web 服务。")

    lines += ["", "## 三、漏洞与风险", ""]
    if vuln_text.strip():
        lines.append("漏洞脚本/检索输出：")
        lines += ["```", vuln_text.strip()[:6000], "```"]
    else:
        lines.append("本次未启用主动漏洞脚本，也未确认可利用漏洞。如需更深的漏洞验证，请在设置中开启后重扫，或在工具库使用 nuclei / sqlmap / searchsploit。")

    lines += [
        "",
        "## 四、修复与加固建议",
        "",
        "1. 关闭不必要的暴露端口与服务，仅对外开放业务必需端口。",
        "2. 对 SSH、数据库、管理后台启用强口令与来源 IP 限制，必要时改用密钥登录。",
        "3. 及时升级 OpenSSH、Web 中间件、CMS 与各组件到最新稳定版。",
        "4. Web 站点启用 HTTPS、安全响应头、最小权限与定期备份。",
        "5. 对管理后台、登录接口加限流、验证码与多因素认证。",
        "",
        "## 五、说明",
        "",
        "本报告由 SOOJOY.AI 依据真实命令输出自动整理，仅用于授权范围内的安全自检；"
        "未做口令爆破、漏洞利用、拒绝服务或任何写入/持久化操作。",
        "",
    ]
    return "\n".join(lines)


async def _step(tid: str, step_id: str, title: str, detail: str = ""):
    events.manager.emit(tid, "scan.step", {"id": step_id, "title": title, "status": "running", "detail": detail})


async def _step_done(tid: str, step_id: str, summary: str = ""):
    events.manager.emit(tid, "scan.step", {"id": step_id, "status": "done", "summary": summary})


async def run_quick_scan(tid: str, url: str, depth: str = "standard",
                         web_checks: bool = True, vuln_scripts: bool = False,
                         ai_summary: bool = True):
    mgr = events.manager
    depth = depth if depth in ("quick", "standard", "deep") else "standard"
    raw_url = _normalize_url(url)
    host, scheme, port = _parse_target(raw_url)

    if not host:
        mgr.emit(tid, "task.error", {"message": "无法从输入解析出目标主机，请输入域名或 IP（可带 http(s):// 与端口）。"})
        mgr.update_meta(tid, status="error", error="bad target")
        return

    ok, reason = guard.is_target_allowed(raw_url)
    if not ok:
        mgr.emit(tid, "tool.blocked", {"tool": "quick_scan", "reason": reason})
        mgr.emit(tid, "task.error", {"message": reason})
        mgr.update_meta(tid, status="blocked", error=reason[:300])
        return

    mgr.update_meta(tid, status="running", target=host, mode="scan")
    _p = runtime.active_provider()
    mgr.emit(tid, "task.started", {
        "mode": "scan", "target": host, "url": raw_url, "depth": depth,
        "provider": _p.get("id", ""),
        "provider_label": _p.get("label") or _p.get("id") or "",
        "model": _p.get("model") or config.settings.llm_model,
    })

    findings: list[str] = []
    ports_text = web_text = vuln_text = ""
    host_q = shlex.quote(host)

    async def stopped() -> bool:
        if mgr.is_stopped(tid):
            mgr.emit(tid, "task.stopped", {"reason": "用户停止"})
            mgr.update_meta(tid, status="stopped")
            return True
        return False

    try:
        # 1) 存活 / DNS
        await _step(tid, "alive", "主机存活与 DNS 解析")
        cmd = (
            f"echo '== DNS =='; getent hosts {host_q} || true; "
            f"echo '== ICMP ping =='; ping -c 2 -W 2 {host_q} 2>&1 || "
            "echo '(ICMP 不可达或被禁，不影响后续 -Pn 扫描)'"
        )
        out = await tools._exec_shell(tid, cmd, timeout=60, ensure=False)
        findings.append(out)
        await _step_done(tid, "alive", "完成")
        if await stopped():
            return

        # 2) 端口与服务
        await _step(tid, "ports", "端口与服务版本扫描（nmap）", f"深度：{depth}")
        if depth == "quick":
            nmap_cmd = f"nmap -Pn -T4 --open -sV --top-ports 100 {host_q}"
            nmap_to = 300
        elif depth == "deep":
            nmap_cmd = f"nmap -Pn -T4 --open -sV -sC -p- --min-rate 1000 {host_q}"
            nmap_to = 900
        else:
            nmap_cmd = f"nmap -Pn -T4 --open -sV -sC --top-ports 1000 {host_q}"
            nmap_to = 600
        ports_text = await tools._exec_shell(tid, nmap_cmd, timeout=nmap_to, ensure=True)
        findings.append(ports_text)
        ports = _extract_ports(ports_text)
        await _step_done(tid, "ports", f"发现 {len(ports)} 个开放端口")
        if await stopped():
            return

        # 3) Web 指纹
        if web_checks:
            await _step(tid, "web", "Web 服务指纹识别")

            async def _on_kali_out(stream: str, chunk: str):
                events.manager.emit(tid, "tool.output",
                                    {"tool": "whatweb", "stream": stream, "chunk": chunk})

            try:
                await kali.ensure_tool("whatweb", _on_kali_out)
            except Exception:
                pass
            web_cmd = _WEB_SCRIPT.replace("__HOST__", host_q).replace(
                "__PORT__", shlex.quote(str(port)) if port else '""'
            )
            web_text = await tools._exec_shell(tid, web_cmd, timeout=180, ensure=False)
            findings.append(web_text)
            await _step_done(tid, "web", "完成")
            if await stopped():
                return

        # 4) 漏洞脚本 / 只读检索
        await _step(tid, "vuln", "漏洞检测与检索")
        if vuln_scripts and depth != "quick":
            vuln_cmd = f"nmap -Pn -T4 --script vuln --top-ports 1000 {host_q}"
            vuln_text = await tools._exec_shell(tid, vuln_cmd, timeout=900, ensure=True)
        else:
            # 只读漏洞库检索：仅当 searchsploit 已安装，避免本轮下载大体积 exploitdb。
            try:
                has_ss = await kali.is_installed("searchsploit")
            except Exception:
                has_ss = False
            if has_ss and ports:
                kws = []
                for p in ports[:3]:
                    svc = (p.get("version") or p.get("service") or "").split()[0]
                    if svc and svc.lower() not in ("tcp", "open"):
                        kws.append(svc)
                if kws:
                    kw = " ".join(shlex.quote(k) for k in dict.fromkeys(kws))
                    vuln_cmd = f"for k in {kw}; do echo \"### searchsploit $k\"; searchsploit --exclude=dos \"$k\" 2>/dev/null | head -25; done"
                    vuln_text = await tools._exec_shell(tid, vuln_cmd, timeout=180, ensure=False)
                else:
                    vuln_text = "未识别到可检索的服务版本。"
            else:
                vuln_text = (
                    "未启用主动漏洞脚本（设置中可开启 nmap --script vuln）；"
                    "如需本地漏洞库检索，可在「工具库 → 漏洞利用与检索」安装 SearchSploit。"
                )
        findings.append(vuln_text)
        await _step_done(tid, "vuln", "完成")
        if await stopped():
            return

        # 5) 汇总报告
        await _step(tid, "report", "生成中文报告")
        report_md = None
        if ai_summary:
            report_md = await agent.generate_report(host, "\n\n".join(findings), depth)
        if not report_md:
            report_md = _fallback_report(host, depth, ports_text, web_text, vuln_text)

        tid_safe = re.sub(r"[^A-Za-z0-9_\-]", "_", tid)
        md_path = REPORTS_DIR / f"{tid_safe}.md"
        html_path = REPORTS_DIR / f"{tid_safe}.html"
        md_path.write_text(report_md, encoding="utf-8")
        html_doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>渗透报告 {html.escape(host)} · {tid}</title>
<style>{_REPORT_CSS}</style></head>
<body><div class="wrap">
<div class="bar">SOOJOY.AI · 授权渗透测试初步报告 · {html.escape(tid)}</div>
{_md_to_html(report_md)}
</div></body></html>"""
        html_path.write_text(html_doc, encoding="utf-8")

        ports = _extract_ports(ports_text)
        summary = f"扫描完成：{host}，{len(ports)} 个开放端口，报告已生成。"
        # 先把最后一个步骤标记完成，再发终态，避免前端步骤条停在 running。
        await _step_done(tid, "report", "报告已生成")
        mgr.emit(tid, "report.ready", {
            "id": tid, "host": host, "depth": depth,
            "md_url": f"/api/reports/{tid}/download?fmt=md",
            "html_url": f"/api/reports/{tid}/download?fmt=html",
            "ports": ports,
            "summary": summary,
        })
        mgr.emit(tid, "agent.final", {"text": report_md[:6000]})
        mgr.emit(tid, "task.done", {"summary": summary, "report_id": tid})
        mgr.update_meta(tid, status="done", report_id=tid, target=host)

    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        mgr.emit(tid, "task.error", {"message": "一键扫描异常：" + msg})
        mgr.update_meta(tid, status="error", error=msg[:500])
