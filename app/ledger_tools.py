from __future__ import annotations

import asyncio
import json

from . import boundary, findings, graph, loopguard, noise

SEV_ENUM = ["critical", "high", "medium", "low", "info"]

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": (
                "登记一条漏洞到台账（必须带真实证据）。request/response 填完整请求包或命令与关键回显原文，"
                "evidence 填逐字证据片段；poe：1=仅版本/理论推断，2=有真实响应或回显，3=已复现（拿到会话/数据/执行结果）。"
                "只有 poe>=2 且填了 evidence 才会被判为已验证。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "漏洞名称，例如「Apache ActiveMQ CVE-2023-46604 远程代码执行」"},
                    "severity": {"type": "string", "enum": SEV_ENUM},
                    "category": {"type": "string", "description": "类型，如 SQLi/XSS/RCE/弱口令/敏感信息泄露"},
                    "asset": {"type": "string", "description": "位置：URL、host:port、接口路径"},
                    "request": {"type": "string", "description": "完整 HTTP 请求包或执行命令原文"},
                    "response": {"type": "string", "description": "服务端响应或命令回显原文（不要改写）"},
                    "evidence": {"type": "string", "description": "支撑结论的逐字证据片段"},
                    "poe": {"type": "integer", "description": "证据等级 1/2/3"},
                    "note": {"type": "string"},
                },
                "required": ["title", "severity"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_findings",
            "description": "列出当前任务的漏洞台账（含证据等级、验证状态、复测结论）。",
            "parameters": {"type": "object", "properties": {
                "all_tasks": {"type": "boolean", "description": "true=列全部任务的历史台账"},
            }},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_finding",
            "description": (
                "确认/降级一条漏洞的结论状态。证据不足时用 cannot=true 如实标「无法确认」，不要硬抬成已验证。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "evidence": {"type": "string", "description": "补充的逐字证据（可选，缺省沿用原证据）"},
                    "poe": {"type": "integer"},
                    "note": {"type": "string"},
                    "cannot": {"type": "boolean", "description": "true=标记为无法确认"},
                },
                "required": ["id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "retest_finding",
            "description": (
                "记录复测结论：still_reproducible（仍可复现）/ fixed（已修复）/ cannot_confirm（无法确认）。"
                "复测只追加结论，原始证据与历史保留。复测前应先真的重新验证一次。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "result": {"type": "string", "enum": list(findings.RETESTS)},
                    "note": {"type": "string", "description": "复测过程与依据"},
                    "evidence": {"type": "string", "description": "本次复测的新证据（可选，不覆盖原始证据）"},
                },
                "required": ["id", "result"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_asset",
            "description": (
                "登记资产到资产图（跨任务共享）：kind=domain/subdomain/ip/service/endpoint。"
                "service 建议用「ip:port/proto 服务名」，endpoint 用「host/路径」。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": list(graph.KINDS)},
                    "value": {"type": "string"},
                    "parent": {"type": "string", "description": "父资产值（可选，缺省自动推断 ip/域名）"},
                    "note": {"type": "string"},
                    "tested": {"type": "boolean", "description": "本次是否已被实际测试过"},
                },
                "required": ["kind", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_fact",
            "description": (
                "在任务探索图里记一条进展：kind=fact（得到的事实）/intent（下一步打算测什么）/hint（线索）。"
                "parent_id 指上一步节点 id，用来说明「为什么这么测」。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "kind": {"type": "string", "enum": ["fact", "intent", "hint"]},
                    "parent_id": {"type": "string"},
                    "asset_id": {"type": "string", "description": "关联资产 id（可选）"},
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "graph_overview",
            "description": "查看资产图与探索图的当前规模（资产总数、已测/未测、节点与 anchor 数）。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "coverage",
            "description": "输出资产覆盖率台账（已测/未测清单 + 关联漏洞），用于判断下一轮该打哪里。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]

def strategy_block() -> str:

    return """## 台账与双图（强制）
每次确认到东西，当场落账，不要等最后凭记忆总结：
1. 发现资产（子域、开放端口、服务、接口路径）→ `record_asset`；
2. 拿到一条可复现或有回显证据的问题 → `record_finding`（request/response 必须填真实原文，evidence 填逐字片段，
   poe 按证据强弱给 1/2/3；只有 poe≥2 且有 evidence 才算已验证）；
3. 关键判断（为什么换方向、为什么放弃某条路）→ `record_fact`；
4. 复测/二次渗透时先重新验证，再用 `retest_finding` 记 still_reproducible / fixed / cannot_confirm，禁止凭印象给结论。
资产图是「测了什么」的唯一事实来源：报告的覆盖面、下一轮优先级都据此判断，不要漏记。"""

async def _a(fn, *args, **kw):
    return await asyncio.to_thread(fn, *args, **kw)

def _task_meta(tid: str) -> dict:
    try:
        from . import events
        entry = events.manager.get(tid) or {}
        meta = entry.get("meta") or {}
        if meta:
            return meta
        mf = events.manager.runs_dir / tid / "meta.json"
        if mf.exists():
            return json.loads(mf.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    return {}

def _target_of(tid: str) -> str:
    return str(_task_meta(tid).get("target") or "").strip()

def chain_tids(tid: str, limit: int = 10) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    cur = (tid or "").strip()
    while cur and cur not in seen and len(out) < limit:
        seen.add(cur)
        out.append(cur)
        meta = _task_meta(cur)
        cmd = str(meta.get("command") or "")
        nxt = cmd.split(":", 1)[1].strip() if cmd.startswith("followup:") else ""
        cur = nxt or str(meta.get("source_task") or "").strip()
    return out or ([tid] if tid else [])

_BACKFILLED = False

def _backfill_targets() -> None:
    global _BACKFILLED
    if _BACKFILLED:
        return
    _BACKFILLED = True
    try:
        for it in findings.list_all():
            if str(it.get("target") or "").strip():
                continue
            tgt = _target_of(str(it.get("task_id") or ""))
            if tgt:
                findings._update(str(it.get("id") or ""), target=tgt[:200])
    except Exception:
        pass

def chain_findings(tid: str) -> list[dict]:
    _backfill_targets()
    items: list[dict] = []
    seen: set[str] = set()
    for t in chain_tids(tid):
        for it in findings.list_all(tid=t):
            if it.get("id") in seen:
                continue
            seen.add(it.get("id"))
            items.append(it)
    tgt = _target_of(tid)
    if tgt:
        for it in findings.list_all(target=tgt):
            if it.get("id") in seen:
                continue
            seen.add(it.get("id"))
            items.append(it)
    if len(items) > 1:
        items.sort(key=lambda i: (-{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(i.get("severity"), 0),
                                  i.get("created_at") or 0))
    return items

async def tool_record_finding(tid: str, args: dict) -> str:
    title = str(args.get("title") or "").strip()
    if not title:
        return "[参数错误] title 必填"
    ev = str(args.get("evidence") or "").strip()
    try:
        poe = int(args.get("poe") or 1)
    except (TypeError, ValueError):
        poe = 1
    asset_val = str(args.get("asset") or "").strip()
    asset_id = ""
    if asset_val:
        try:
            node = await _a(graph.asset_upsert, "endpoint" if "/" in asset_val or asset_val.startswith("http")
                            else "service", asset_val, tid=tid, note="漏洞位置")
            asset_id = node.get("id") or ""
        except Exception:
            asset_id = ""
    try:
        item = await _a(
            findings.add, tid, _target_of(tid), title,
            str(args.get("severity") or "medium"),
            category=str(args.get("category") or ""), asset=asset_val,
            request=str(args.get("request") or ""), response=str(args.get("response") or ""),
            evidence=ev, poe=poe, note=str(args.get("note") or ""), asset_id=asset_id,
        )
    except Exception as e:
        return f"[台账写入失败] {type(e).__name__}: {e}"
    if asset_id:
        try:
            await _a(graph.link_finding, asset_id, item["id"])
        except Exception:
            pass
    if not ev:
        warn = "\n注意：未提供 evidence，本条判为「待确认」。补证据后再用 verify_finding 升级。"
    elif poe < 2:
        warn = "\n注意：poe<2（仅推断），本条判为「待确认」。有真实回显后补证据再 verify。"
    else:
        warn = ""
    return (f"[已登记] {item['id']} {item['title']}（{findings.SEV_CN.get(item['severity'], item['severity'])}，"
            f"P{item['poe']}，状态={findings.STATUS_CN.get(item['status'])}）{warn}")

async def tool_list_findings(tid: str, args: dict) -> str:
    if args.get("all_tasks"):
        items = await _a(findings.list_all)
        scope = "全部任务"
    else:
        items = await _a(chain_findings, tid)
        scope = "本任务与续打链"
        if not items:
            tgt = _target_of(tid)
            if tgt:
                items = await _a(findings.list_all, None, tgt)
                scope = f"同目标 {tgt} 的历史台账"
    if not items:
        return "台账为空。发现漏洞就用 record_finding 落账（带 request/response/evidence）。"
    rows = [f"（{scope}，共 {len(items)} 条）",
            "| 编号 | 等级 | 漏洞 | 位置 | POE | 状态 | 复测 |", "|---|---|---|---|---|---|---|"]
    for it in items:
        rows.append(
            f"| {it['id']} | {findings.SEV_CN.get(it['severity'], it['severity'])} | {it['title']} | "
            f"{(it.get('asset') or it.get('target') or '-')[:50]} | P{it.get('poe')} | "
            f"{findings.STATUS_CN.get(it.get('status'), it.get('status'))} | "
            f"{findings.RETEST_CN.get(it.get('retest'), it.get('retest'))} |"
        )
    return "\n".join(rows)

async def tool_verify_finding(tid: str, args: dict) -> str:
    fid = str(args.get("id") or "").strip()
    if not fid:
        return "[参数错误] id 必填"
    poe = args.get("poe")
    try:
        poe = int(poe) if poe is not None else None
    except (TypeError, ValueError):
        poe = None
    item = await _a(findings.verify, fid, evidence=str(args.get("evidence") or ""), poe=poe,
                    note=str(args.get("note") or ""), cannot=bool(args.get("cannot")))
    if not item:
        return f"[未找到] 漏洞 {fid}"
    return (f"[已更新] {fid} 状态={findings.STATUS_CN.get(item['status'], item['status'])}，"
            f"P{item['poe']}")

async def tool_retest_finding(tid: str, args: dict) -> str:
    fid = str(args.get("id") or "").strip()
    if not fid:
        return "[参数错误] id 必填"
    try:
        item = await _a(findings.retest, fid, str(args.get("result") or ""),
                        note=str(args.get("note") or ""), evidence=str(args.get("evidence") or ""))
    except ValueError as e:
        return f"[参数错误] {e}"
    if not item:
        return f"[未找到] 漏洞 {fid}"
    return (f"[复测已记录] {fid} → {findings.RETEST_CN.get(item['retest'], item['retest'])}"
            f"（原始证据保留）")

async def tool_record_asset(tid: str, args: dict) -> str:
    try:
        node = await _a(graph.asset_upsert, str(args.get("kind") or "ip"), str(args.get("value") or ""),
                        parent=str(args.get("parent") or ""), note=str(args.get("note") or ""),
                        tid=tid, tested=bool(args.get("tested")))
    except Exception as e:
        return f"[资产写入失败] {type(e).__name__}: {e}"
    return (f"[资产] {node['id']} {node['kind']}:{node['value']}"
            f"{'（已测）' if node.get('tested') else ''}"
            f"{'，父=' + node['parent_id'] if node.get('parent_id') else ''}")

async def tool_record_fact(tid: str, args: dict) -> str:
    text = str(args.get("text") or "").strip()
    if not text:
        return "[参数错误] text 必填"
    aids = [str(args.get("asset_id"))] if args.get("asset_id") else []
    node = await _a(graph.node_add, tid, str(args.get("kind") or "fact"), text,
                    parent_id=str(args.get("parent_id") or ""), asset_ids=aids)
    return f"[探索图] {node['id']} [{node['kind']}] {node['text'][:80]}"

async def tool_graph_overview(tid: str, args: dict) -> str:
    ov = await _a(graph.overview, tid)
    kinds = "、".join(f"{k} {v}" for k, v in (ov.get("by_kind") or {}).items()) or "（暂无探索节点）"
    return ("## 双图概览\n"
            f"- 资产：{ov['assets_total']} 个（已测 {ov['assets_tested']}，未测 {ov['assets_untested']}）\n"
            f"- 探索节点：{ov['exploration_nodes']}，边 {ov['edges']}，anchor {ov['anchors']}\n"
            f"- 节点类型分布：{kinds}")

async def tool_coverage(tid: str, args: dict) -> str:
    md = await _a(graph.coverage_md, tid)
    return md or "资产图还是空的，先 record_asset 或用 nmap 跑一轮（结果会自动入图）。"

async def tool_stack_status(tid: str, args: dict) -> str:
    return (noise.status_line() + "\n" +
            f"不可信输出边界：{'开' if boundary.is_enabled() else '关'}；"
            f"反轮询熔断：{'开' if loopguard.is_enabled() else '关'}")

_HANDLERS = {
    "record_finding": tool_record_finding,
    "list_findings": tool_list_findings,
    "verify_finding": tool_verify_finding,
    "retest_finding": tool_retest_finding,
    "record_asset": tool_record_asset,
    "record_fact": tool_record_fact,
    "graph_overview": tool_graph_overview,
    "coverage": tool_coverage,
    "stack_status": tool_stack_status,
}

async def dispatch(tid: str, name: str, args: dict) -> str:
    fn = _HANDLERS.get(name)
    if fn is None:
        return f"[错误] 未知台账工具：{name}"
    try:
        return await fn(tid, args or {})
    except Exception as e:
        return f"[台账异常] {type(e).__name__}: {e}"

def auto_ingest(tid: str, text: str, nmap: bool = False) -> None:

    try:
        if nmap:
            graph.assets_from_nmap(text, tid)
        else:
            graph.assets_from_text(text, tid)
    except Exception:
        pass
