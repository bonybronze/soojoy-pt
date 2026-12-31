"""AI 渗透任务的客户交付报告：基于真实事件流生成中文 Markdown，并落盘 MD+HTML。

报告必须包含：可复现 PoC/请求包、明文凭据（不脱敏）、反弹 shell 与监听方式、
攻击链、修复建议。生成失败时用事件流拼装兜底，保证每个 AI 任务都有产物。
"""
from __future__ import annotations

import json
import time

from openai import AsyncOpenAI

from . import events, findings, graph, model_chain
from .runtime_settings import REPORTS_DIR, runtime

CLIENT_REPORT_SYSTEM = """你是授权渗透测试的客户交付报告撰写专家。根据给定的真实工具调用、命令输出与 AI 结论，撰写一份可直接发给客户的中文渗透测试报告（Markdown）。

硬性要求：
1. 只基于提供的真实记录，严禁编造端口、服务、漏洞、账号、密码、shell 回连或 PoC 结果；记录中没有的内容写“本次未获取/未成功”，并简述已尝试的方法与受阻原因。
2. 报告必须使用以下固定章节，章节不得省略（无内容也要写明“本次未发现/未获取”）：
   # 渗透测试报告（客户交付版）
   ## 一、测试概况
   （目标、测试时间、授权范围、测试方式：黑盒 + AI 辅助、报告密级提示：含明文敏感凭据，限客户授权人员阅知，建议加密传输）
   ## 二、执行摘要
   （总体风险评级；高/中/低危数量；3-5 条关键结论，每条一句话）
   ## 三、漏洞详情与复现步骤
   每个漏洞一个小节，包含：漏洞名称、类型/CWE/CVSS（如能判断）、位置（URL/参数/端口）、风险描述、复现步骤（完整 HTTP 请求包或命令、Payload、前置条件、编码方式）、关键回显/证据（引用真实输出片段）、危害、修复建议。
   ## 四、获取的凭据与访问权限（明文记录）
   用 Markdown 表格列出：类型（账号/密码/哈希/token/cookie/密钥）、凭据值（明文，不得打码）、来源（URL/命令/文件/服务）、对应权限与验证结果；哈希注明算法与破解情况。没有则写“本次未获取到可用凭据”。
   ## 五、反弹 Shell 与远程访问
   写明是否成功获得反弹 shell/命令执行：目标系统、使用的完整 payload、监听端命令（LHOST/LPORT）、回连与验证过程（id/whoami/hostname 等真实输出）、获得的权限；未成功则列出尝试的 payload、监听方式与失败原因（防火墙/无回连/编码/WAF 等）。
   ## 六、攻击路径与利用链
   （从入口到权限/数据的完整链路；没有形成链路就写“未形成完整利用链”）
   ## 七、主要工具与命令清单
   （按执行顺序列出关键命令，去掉纯噪声输出）
   ## 八、修复与加固建议
   （按优先级：立即修复/短期加固/长期建设，每条对应具体漏洞）
   ## 九、交付与免责说明
   （仅用于授权范围内的安全自检；报告含明文口令与利用细节，须加密传递、限制传阅、整改后妥善销毁；测试过程未做 DoS、数据删改或长期驻留，除非授权范围另有约定。）
3. 自然语言一律简体中文；漏洞缩写（SQLi/XSS/SSRF/RCE/IDOR/CSRF 等）、CWE/CVSS、HTTP 报文、URL、参数名、代码、命令、Payload、文件路径保持原文。
4. 不要输出与报告无关的寒暄、免责套话或“作为 AI”之类表述；直接给 Markdown 正文。
5. 凭据与 shell 信息是客户交付的必要内容，即使技能文档或安全惯例建议脱敏，本报告也必须按客户要求明文记录（仅在报告文件内，不写入日志摘要）。"""


def _ledger_md(tid: str) -> str:
    """机器生成的台账附录：漏洞证据、资产覆盖、探索路径；不由模型改写，保证原文可查。"""
    parts: list[str] = []
    try:
        sec = findings.summary_md(tid)
        if sec:
            parts.append(sec)
    except Exception:
        pass
    try:
        sec = graph.coverage_md(tid)
        if sec:
            parts.append(sec)
    except Exception:
        pass
    try:
        sec = graph.nodes_md(tid)
        if sec:
            parts.append(sec)
    except Exception:
        pass
    return "\n\n".join(parts)


def _transcript(tid: str, limit: int = 28000) -> str:
    """把事件流压缩成给报告模型的文本（工具调用 + 输出 + 最终结论）。"""
    try:
        evs = events.manager.history(tid)
    except Exception:
        return ""
    lines: list[str] = []
    for ev in evs:
        t = ev.get("type")
        d = ev.get("data") or {}
        if t == "tool.call":
            args = json.dumps(d.get("arguments", {}), ensure_ascii=False)
            lines.append(f"[工具调用] {d.get('name')} {args[:1500]}")
        elif t == "tool.output":
            chunk = str(d.get("chunk", "") or "")
            if chunk.strip():
                lines.append(f"[工具输出/{d.get('stream', 'out')}] {chunk[:1800]}")
        elif t == "tool.result":
            if isinstance(d, dict) and d.get("rc") is not None:
                lines.append(
                    f"[执行结果] rc={d.get('rc')} 耗时={d.get('duration')}s"
                    f"{' TIMEOUT' if d.get('timed_out') else ''}{' KILLED' if d.get('killed') else ''}"
                )
        elif t == "agent.final":
            lines.append(f"[AI 最终结论] {str(d.get('text', ''))[:6000]}")
        elif t == "task.started":
            lines.append(
                f"[任务启动] target={d.get('target')} tier={d.get('tier')} "
                f"skills={d.get('skills')} preset={d.get('preset')}"
            )
    text = "\n".join(lines)
    return text[-limit:] if len(text) > limit else text


def _fallback_report(target: str, final_text: str, transcript: str) -> str:
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    return f"""# 渗透测试报告（客户交付版）

## 一、测试概况
- 目标：`{target}`
- 时间：{now}
- 方式：黑盒测试 + AI 辅助（自动生成报告失败，本报告为事件流汇总，请人工补充漏洞分级与修复建议）

## 二、执行摘要
{final_text.strip() or "（AI 未输出最终结论，详见第七节原始执行记录）"}

## 三、漏洞详情与复现步骤
请根据下方原始执行记录整理；每个漏洞需包含完整请求包/命令、Payload、关键回显与修复建议。

## 四、获取的凭据与访问权限（明文记录）
（自动汇总未完成，请从第七节原始记录中提取账号、密码、哈希、token、cookie 与来源。）

## 五、反弹 Shell 与远程访问
（自动汇总未完成，请从第七节原始记录中提取 payload、监听命令、回连与权限验证。）

## 六、攻击路径与利用链
（待整理）

## 七、主要工具与命令清单 / 原始执行记录
```text
{transcript[-20000:]}
```

## 八、修复与加固建议
1. 对确认的漏洞按最小权限原则立即修复，关闭不必要的暴露面。
2. 对弱口令、默认凭据与泄露凭据立即更换，并启用多因素认证与登录限流。
3. 升级存在已知漏洞的组件，部署 WAF/安全响应头与日志审计。

## 九、交付与免责说明
本报告含明文敏感凭据与利用细节，仅限客户授权人员阅知，建议加密传输、限制传阅，整改完成后妥善销毁。测试仅在授权范围内进行。
"""


def _save(tid: str, md: str) -> tuple[str, str]:
    md_path = REPORTS_DIR / f"{tid}.md"
    html_path = REPORTS_DIR / f"{tid}.html"
    md_path.write_text(md, encoding="utf-8")
    # 延迟导入：scan 模块在导入期依赖 agent，函数内导入避免循环。
    from .scan import _md_to_html, _REPORT_CSS
    from . import report_assets

    body = _md_to_html(md)
    # d360：报告透明底（铺主站同一张动态背景）+ 3D 资产云（一个资产一个光点）
    extra_css = report_assets.REPORT_EXTRA_CSS.replace("__BG__", report_assets.BG_URL)
    try:
        assets = graph.asset_list(tid)
    except Exception:  # noqa: BLE001 - 资产台账不可用不该让报告失败
        assets = []
    cloud_html, cloud_script = report_assets.build_cloud_html(assets)
    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>客户交付渗透报告 {tid}</title>
<style>{_REPORT_CSS}</style>
<style>{extra_css}</style></head>
<body>
<div id="pt-bg"></div><div id="pt-veil"></div>
<div class="wrap">
<div class="bar">SOOJOY.AI PENTEST · 授权黑盒渗透测试客户交付报告 · {tid}</div>
{cloud_html}
{body}
</div>
{cloud_script}
</body></html>"""
    html_path.write_text(html, encoding="utf-8")
    return str(md_path), str(html_path)


async def generate_client_report(
    tid: str,
    target: str,
    final_text: str = "",
    lhost: str = "",
    lport: int | None = None,
) -> str | None:
    """生成并落盘客户报告；任何失败都兜底落盘，返回 Markdown 文本。"""
    transcript = _transcript(tid)
    ledger = _ledger_md(tid)
    provider = runtime.active_provider()
    md = ""

    if provider.get("api_key"):
        try:
            user = (
                f"授权目标：{target}\n"
                f"回调配置：LHOST={lhost or '未指定（以记录中的实际地址为准）'}，"
                f"LPORT={lport or 4444}\n\n"
                f"AI 最终结论：\n{final_text[:6000]}\n\n"
                f"漏洞台账（含真实请求/响应与逐字证据，以此为准，不要改写证据原文）：\n{ledger[:9000] or '（本次未落账）'}\n\n"
                f"真实执行事件流（工具调用/输出/结果，可能被截断）：\n{transcript}"
            )
            # 报告同样走模型候选链：主模型满并发/429 时换同类模型重试，
            # 整链都忙才退回事件流模板兜底（报告不能因为一次 429 就变成模板）。
            cands = model_chain.candidates(provider) or [{
                "provider": provider.get("id", ""), "base_url": provider["base_url"],
                "api_key": provider["api_key"],
                "model": provider.get("model") or "deepseek-chat",
            }]
            last_err: Exception | None = None
            for idx, cand in enumerate(cands[: max(1, int(model_chain.chain_cfg().get("max_switch", 3)) + 1)]):
                try:
                    client = AsyncOpenAI(
                        base_url=cand["base_url"], api_key=cand["api_key"], timeout=180,
                        max_retries=0,
                    )
                    resp = await client.chat.completions.create(
                        model=cand["model"],
                        messages=[
                            {"role": "system", "content": CLIENT_REPORT_SYSTEM},
                            {"role": "user", "content": user},
                        ],
                        temperature=0.2,
                    )
                    md = (resp.choices[0].message.content or "").strip()
                    if md:
                        break
                except Exception as e:
                    last_err = e
                    if not model_chain.is_rate_limited(e):
                        raise
                    if idx + 1 >= len(cands):
                        raise
                    wait_s = 0.0 if model_chain.is_capacity(e) else model_chain.suggest_wait(e)
                    events.manager.emit(tid, "tool.output", {
                        "stream": "stderr",
                        "chunk": (f"[report] {cand['model']} 繁忙（{type(e).__name__}），"
                                  f"改用 {cands[idx + 1]['model']} 生成报告…\n"),
                    })
                    if wait_s > 0:
                        import asyncio as _asyncio
                        await _asyncio.sleep(min(wait_s, 15))
            if not md and last_err is not None:
                raise last_err
        except Exception as e:
            md = ""
            events.manager.emit(tid, "tool.output", {
                "stream": "stderr",
                "chunk": f"[report] AI 客户报告生成失败，改用事件流兜底：{type(e).__name__}: {e}\n",
            })

    if not md:
        md = _fallback_report(target, final_text, transcript)

    # 台账附录永远原样附在最后：即使模型改写了正文，请求/响应原文与覆盖面仍可核对。
    if ledger:
        md = (
            md.rstrip()
            + "\n\n---\n\n# 附录：漏洞台账与资产覆盖（机器生成，证据原文未改写）\n\n"
            + ledger
            + "\n"
        )

    try:
        _save(tid, md)
    except Exception as e:
        events.manager.emit(tid, "tool.output", {
            "stream": "stderr",
            "chunk": f"[report] 报告落盘失败：{type(e).__name__}: {e}\n",
        })
        return None
    return md
