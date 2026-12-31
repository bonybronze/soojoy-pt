"""漏洞台账（d358）：证据绑定 + 验证状态 + POE 等级 + 复测结论。

设计对齐 ARTEX 的 "findings with evidence"：
- 每条 finding 可绑定真实请求/响应原文与逐字证据片段（不靠 AI 复述）；
- `status`：unverified（仅推断）/ verified（证据 + POE≥2 支撑）/ cannot_confirm（无法确认）；
- `poe`：1=理论或版本推断，2=有真实响应/回显证据，3=已复现（拿到会话/数据/执行结果）；
- `retest`：none / still_reproducible / fixed / cannot_confirm，复测**保留**原始证据与历史，
  只追加结论，不覆盖原始记录。

存储：数据卷 /data/findings.json（原子写）。全部操作是同步小文件，调用方用 to_thread 包装即可。
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from . import config

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
POE_CN = {1: "P1 理论/版本推断", 2: "P2 有响应或回显证据", 3: "P3 已复现（会话/数据/执行结果）"}
STATUS_CN = {"unverified": "待确认", "verified": "已验证", "cannot_confirm": "无法确认"}
RETEST_CN = {
    "none": "未复测",
    "still_reproducible": "仍可复现",
    "fixed": "已修复",
    "cannot_confirm": "无法确认",
}
RETESTS = tuple(RETEST_CN.keys())

_lock = threading.Lock()


def _path() -> Path:
    p = Path(getattr(config.settings, "findings_path", "") or
             (Path(config.settings.data_dir) / "findings.json"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _load() -> dict:
    p = _path()
    if not p.exists():
        return {"seq": 0, "items": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8") or "{}")
    except Exception:
        return {"seq": 0, "items": []}
    if not isinstance(data, dict):
        return {"seq": 0, "items": []}
    data.setdefault("seq", 0)
    data.setdefault("items", [])
    return data


def _save(data: dict) -> None:
    p = _path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def _norm_sev(v: str) -> str:
    s = (v or "").strip().lower()
    alias = {"严重": "critical", "高": "high", "高危": "high", "中": "medium", "中危": "medium",
             "低": "low", "低危": "low", "信息": "info", "critical": "critical"}
    s = alias.get(s, s)
    return s if s in SEVERITIES else "medium"


def add(tid: str, target: str, title: str, severity: str = "medium", *,
        category: str = "", asset: str = "", request: str = "", response: str = "",
        evidence: str = "", poe: int = 1, note: str = "", asset_id: str = "") -> dict:
    """登记一条漏洞；有证据且 POE≥2 直接判为 verified，否则 unverified。"""
    title = (title or "").strip()
    if not title:
        raise ValueError("title 不能为空")
    poe = max(1, min(int(poe or 1), 3))
    now = time.time()
    with _lock:
        data = _load()
        data["seq"] = int(data.get("seq") or 0) + 1
        fid = f"F{data['seq']:04d}"
        item = {
            "id": fid,
            "task_id": tid,
            "target": (target or "").strip(),
            "title": title[:300],
            "severity": _norm_sev(severity),
            "category": (category or "").strip()[:80],
            "asset": (asset or "").strip()[:200],
            "asset_id": (asset_id or "").strip()[:40],
            "request": (request or "").strip()[:8000],
            "response": (response or "").strip()[:12000],
            "evidence": (evidence or "").strip()[:4000],
            "poe": poe,
            "status": "verified" if (evidence.strip() and poe >= 2) else "unverified",
            "status_note": (note or "").strip()[:1000],
            "retest": "none",
            "retest_note": "",
            "retest_at": 0,
            "history": [{"at": now, "action": "created", "by": "ai", "detail": ""}],
            "created_at": now,
            "updated_at": now,
        }
        data["items"].append(item)
        _save(data)
    return item


def get(fid: str) -> dict | None:
    with _lock:
        for it in _load()["items"]:
            if it.get("id") == fid:
                return dict(it)
    return None


def list_all(tid: str | None = None, target: str | None = None) -> list[dict]:
    with _lock:
        items = list(_load()["items"])
    if tid:
        items = [i for i in items if i.get("task_id") == tid]
    if target:
        items = [i for i in items if i.get("target") == target]
    items.sort(key=lambda i: (-{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(i.get("severity"), 0),
                              i.get("created_at") or 0))
    return items


def _update(fid: str, **kw) -> dict | None:
    with _lock:
        data = _load()
        for it in data["items"]:
            if it.get("id") != fid:
                continue
            it.update(kw)
            it["updated_at"] = time.time()
            _save(data)
            return dict(it)
    return None


def _append_history(fid: str, action: str, detail: str, by: str = "ai") -> None:
    with _lock:
        data = _load()
        for it in data["items"]:
            if it.get("id") != fid:
                continue
            it.setdefault("history", []).append({
                "at": time.time(), "action": action, "by": by, "detail": (detail or "")[:1000],
            })
            _save(data)
            return


def verify(fid: str, *, evidence: str = "", poe: int | None = None,
           note: str = "", cannot: bool = False) -> dict | None:
    """人工/AI 确认漏洞；证据不足时如实标 cannot_confirm，不硬抬成 verified。"""
    it = get(fid)
    if not it:
        return None
    ev = (evidence or it.get("evidence") or "").strip()
    p = max(1, min(int(poe if poe is not None else it.get("poe") or 1), 3))
    if cannot:
        status = "cannot_confirm"
    elif ev and p >= 2:
        status = "verified"
    else:
        status = "unverified"
    upd = _update(fid, evidence=ev[:4000], poe=p, status=status,
                  status_note=(note or it.get("status_note") or "")[:1000])
    _append_history(fid, "verify", f"status={status} poe={p} note={note[:300]}", "ai")
    return upd


def retest(fid: str, result: str, *, note: str = "", evidence: str = "") -> dict | None:
    """记录复测结论：仍可复现 / 已修复 / 无法确认。原始证据与历史一律保留。"""
    result = (result or "").strip().lower()
    alias = {"可复现": "still_reproducible", "仍可复现": "still_reproducible", "reproducible": "still_reproducible",
             "fixed": "fixed", "已修复": "fixed", "修复": "fixed",
             "cannot_confirm": "cannot_confirm", "无法确认": "cannot_confirm", "不确定": "cannot_confirm",
             "none": "none", "未复测": "none"}
    result = alias.get(result, result)
    if result not in RETESTS:
        raise ValueError(f"result 只支持 {', '.join(RETESTS)}")
    it = get(fid)
    if not it:
        return None
    ev = (evidence or it.get("evidence") or "").strip()
    kw: dict = {
        "retest": result,
        "retest_note": (note or "").strip()[:2000],
        "retest_at": time.time(),
    }
    # 复测拿到的新证据只追加，不覆盖原始 response；原始证据保留在 history 里。
    if evidence and evidence.strip() and evidence.strip() != (it.get("evidence") or "").strip():
        kw["retest_evidence"] = evidence.strip()[:8000]
    if ev:
        kw["evidence"] = ev[:4000]
    upd = _update(fid, **kw)
    _append_history(fid, "retest", f"result={result} note={note[:300]}", "ai")
    return upd


def render_item_md(it: dict, full: bool = True) -> str:
    lines = [
        f"### {it.get('id')} {it.get('title')}",
        f"- 等级：{SEV_CN.get(it.get('severity'), it.get('severity'))}",
        f"- 类型：{it.get('category') or '未分类'}",
        f"- 位置：{it.get('asset') or it.get('target') or '未记录'}",
        f"- 证据等级：{POE_CN.get(int(it.get('poe') or 1), it.get('poe'))}",
        f"- 结论状态：{STATUS_CN.get(it.get('status'), it.get('status'))}"
        + (f"（{it.get('status_note')}）" if it.get('status_note') else ""),
        f"- 复测：{RETEST_CN.get(it.get('retest'), it.get('retest'))}"
        + (f"（{it.get('retest_note')}）" if it.get('retest_note') else ""),
    ]
    if full:
        if it.get("request"):
            lines.append("\n请求/命令：\n```http\n" + it["request"][:4000] + "\n```")
        if it.get("response"):
            lines.append("\n响应/回显：\n```text\n" + it["response"][:6000] + "\n```")
        if it.get("evidence"):
            lines.append("\n逐字证据：\n> " + it["evidence"][:2000].replace("\n", "\n> "))
    return "\n".join(lines)


def summary_md(tid: str | None = None, target: str | None = None, full: bool = True) -> str:
    items = list_all(tid=tid, target=target)
    if not items:
        return ""
    counts = {k: 0 for k in SEVERITIES}
    for it in items:
        counts[it.get("severity") or "medium"] = counts.get(it.get("severity") or "medium", 0) + 1
    head = ("| 编号 | 等级 | 漏洞 | 位置 | 证据等级 | 状态 | 复测 |\n|---|---|---|---|---|---|---|\n")
    rows = []
    for it in items:
        rows.append(
            f"| {it['id']} | {SEV_CN.get(it['severity'], it['severity'])} | {it['title']} | "
            f"{(it.get('asset') or it.get('target') or '-')[:60]} | "
            f"P{it.get('poe')} | {STATUS_CN.get(it.get('status'), it.get('status'))} | "
            f"{RETEST_CN.get(it.get('retest'), it.get('retest'))} |"
        )
    out = ["## 漏洞台账（证据绑定）", "", head + "\n".join(rows), ""]
    if full:
        out.append("\n".join(render_item_md(it, full=True) for it in items))
    return "\n".join(out)
