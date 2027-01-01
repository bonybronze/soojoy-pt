from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI

from . import config, events, skill_kb
from .runtime_settings import runtime

ROOT = Path(os.getenv("SKILL_DRAFTS_DIR", str(Path(config.settings.data_dir) / "skill-drafts")))
MAX_DRAFTS = int(os.getenv("SKILL_DRAFTS_MAX", "60"))
MIN_TOOL_STEPS = int(os.getenv("SKILL_DRAFT_MIN_STEPS", "3"))
_ENABLED = os.getenv("SKILL_DRAFT", "1").strip().lower() not in ("0", "false", "off", "no")

_SYSTEM = """你是渗透测试知识沉淀助手。根据一次真实任务的执行记录，写一份可复用的「技能」（SKILL.md）。

硬性要求：
1. 只写记录里真实出现过的东西：真实命令、真实路径、真实失败与成功现象。记录里没有的，一律不写。
2. 不写目标 IP、域名、凭据、cookie、token、内网主机名等具体值，用 {target} / {host} 之类的占位符替代。
3. 结构固定：YAML frontmatter（name、description、tags、category、offensive_relevant: 是、risk）+ 正文四节
   「何时用」「识别与探测路径」「可复用命令/载荷」「坑与验证」。
4. 正文 40-120 行，命令用代码块，关键判断条件写清楚。
5. 如果这次没有可复用的东西（纯失败、被蜜罐急停、目标无关），只输出一行：NO_DRAFT
只输出 SKILL.md 内容，不要任何解释。"""

def _slug(text: str) -> str:
    s = re.sub(r"[^\w\u4e00-\u9fff.\-]+", "-", (text or "").strip().lower()).strip("-")
    return s[:60] or f"draft-{int(time.time())}"

def _draft_dirs() -> list[Path]:
    if not ROOT.is_dir():
        return []
    return sorted([d for d in ROOT.iterdir() if d.is_dir() and (d / "SKILL.md").is_file()],
                  key=lambda p: p.stat().st_mtime, reverse=True)

def list_drafts() -> dict[str, Any]:
    items = []
    for d in _draft_dirs():
        meta: dict[str, Any] = {}
        mf = d / "meta.json"
        if mf.is_file():
            try:
                meta = json.loads(mf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                meta = {}
        body = ""
        try:
            body = (d / "SKILL.md").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass
        try:
            ts = float(meta.get("created_at") or d.stat().st_mtime)
        except (TypeError, ValueError):
            ts = d.stat().st_mtime
        items.append({
            "slug": d.name,
            "title": meta.get("title") or d.name,
            "desc": meta.get("description") or "",
            "tags": meta.get("tags") or "",
            "tid": meta.get("tid") or "",
            "target": meta.get("target") or "",
            "created_at": ts,
            "created_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)),
            "lines": body.count("\n") + 1,
        })
    return {"ok": True, "enabled": _ENABLED, "total": len(items), "items": items,
            "root": str(ROOT), "min_steps": MIN_TOOL_STEPS}

def _safe_dir(slug: str) -> Path | None:
    if not re.fullmatch(r"[\w\u4e00-\u9fff][\w\u4e00-\u9fff.\-]{0,80}", slug or ""):
        return None
    d = ROOT / slug
    return d if d.is_dir() else None

def approve(slug: str) -> dict[str, Any]:
    d = _safe_dir(slug)
    if not d:
        return {"ok": False, "error": "草稿不存在"}
    target_root = Path(getattr(config.settings, "skills_kb_custom_dir",
                               str(Path(config.settings.data_dir) / "skills-custom")))
    target_root.mkdir(parents=True, exist_ok=True)
    dest = target_root / d.name
    try:
        if dest.exists():
            return {"ok": False, "error": f"同名技能已存在：{dest.name}"}
        shutil.copytree(d, dest)
        shutil.rmtree(d, ignore_errors=True)
        r = skill_kb.reload()
    except (OSError, shutil.Error) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    return {"ok": True, "slug": d.name, "installed_to": str(dest), "total": r.get("total")}

def reject(slug: str) -> dict[str, Any]:
    d = _safe_dir(slug)
    if not d:
        return {"ok": False, "error": "草稿不存在"}
    shutil.rmtree(d, ignore_errors=True)
    return {"ok": True, "slug": slug, "total": len(_draft_dirs())}

def _digest(tid: str) -> tuple[str, dict[str, Any]]:

    meta = (events.manager.get(tid) or {}).get("meta") or {}
    hist = events.manager.history(tid) or []
    lines: list[str] = []
    tools: list[str] = []
    for ev in hist:
        et = ev.get("type") or ""
        data = ev.get("data") or {}
        if et == "tool.call":
            name = data.get("name")
            args = data.get("arguments") or {}
            tools.append(str(name))
            key = ""
            for k in ("command", "target", "query", "paths", "url"):
                if args.get(k):
                    key = f" {k}={str(args.get(k))[:160]}"
                    break
            lines.append(f"- 调用 {name}{key}")
        elif et == "tool.result":
            out = str(data.get("output") or data.get("result") or "")
            if out:
                lines.append(f"  结果：{' '.join(out.split())[:300]}")
        elif et in ("agent.message", "assistant"):
            txt = str(data.get("content") or data.get("text") or "")
            if txt:
                lines.append(f"- 分析：{' '.join(txt.split())[:220]}")
    summary = (
        f"目标：{meta.get('target') or '(未知)'}\n"
        f"模式：{meta.get('mode') or 'agent'}\n"
        f"状态：{meta.get('status') or ''}　蜜罐急停：{bool(meta.get('honeypot'))}\n"
        f"工具调用 {len(tools)} 次：" + "、".join(dict.fromkeys(tools))[:300] + "\n\n"
        "执行记录（节选）：\n" + "\n".join(lines[-120:])
    )
    return summary[:16000], meta

async def maybe_create(tid: str) -> dict[str, Any]:

    if not _ENABLED:
        return {"ok": False, "skipped": "SKILL_DRAFT=0"}
    meta = (events.manager.get(tid) or {}).get("meta") or {}
    if meta.get("honeypot"):
        return {"ok": False, "skipped": "蜜罐急停，不沉淀"}
    summary, meta = await asyncio.to_thread(_digest, tid)
    if summary.count("- 调用 ") < MIN_TOOL_STEPS:
        return {"ok": False, "skipped": f"工具调用不足 {MIN_TOOL_STEPS} 次"}
    provider = runtime.active_provider()
    if not provider.get("api_key"):
        return {"ok": False, "skipped": "未配置 AI 厂商"}
    try:
        client = AsyncOpenAI(base_url=provider["base_url"], api_key=provider["api_key"],
                             timeout=config.settings.llm_timeout, max_retries=0)
        resp = await client.chat.completions.create(
            model=provider.get("model") or config.settings.llm_model,
            messages=[{"role": "system", "content": _SYSTEM},
                      {"role": "user", "content": summary}],
            temperature=0.3,
        )
        text = (resp.choices[0].message.content or "").strip()
    except Exception as e:
        return {"ok": False, "error": f"AI 生成失败：{type(e).__name__}: {e}"}
    if not text or text.strip().upper().startswith("NO_DRAFT"):
        return {"ok": False, "skipped": "本次没有可复用内容（模型判定 NO_DRAFT）"}
    if not text.startswith("---") or "name:" not in text[:600] or len(text) < 500:
        return {"ok": False, "skipped": "模型输出不是合规 SKILL.md"}
    name = ""
    m = re.search(r"^name:\s*(.+)$", text, re.M)
    if m:
        name = m.group(1).strip().strip('"').strip("'")
    slug = _slug(name or f"auto-{tid[-6:]}")
    if len(_draft_dirs()) >= MAX_DRAFTS:
        oldest = _draft_dirs()[-1]
        shutil.rmtree(oldest, ignore_errors=True)
    d = ROOT / slug
    if d.exists():
        return {"ok": False, "skipped": f"已存在同名草稿 {slug}"}
    try:
        ROOT.mkdir(parents=True, exist_ok=True)
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text(text, encoding="utf-8")
        (d / "meta.json").write_text(json.dumps({
            "slug": slug,
            "title": name or slug,
            "description": (re.search(r"^description:\s*(.+)$", text, re.M).group(1).strip()
                            if re.search(r"^description:\s*(.+)$", text, re.M) else ""),
            "tags": (re.search(r"^tags:\s*(.+)$", text, re.M).group(1).strip()
                     if re.search(r"^tags:\s*(.+)$", text, re.M) else ""),
            "tid": tid,
            "target": meta.get("target") or "",
            "created_at": time.time(),
            "status": "pending",
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as e:
        return {"ok": False, "error": f"草稿写入失败：{e}"}
    events.manager.emit(tid, "skill.draft", {"slug": slug, "title": name or slug})
    return {"ok": True, "slug": slug, "title": name or slug, "total": len(_draft_dirs())}

def format_drafts_for_ai() -> str:

    items = list_drafts()["items"]
    if not items:
        return ""
    return (f"有 {len(items)} 份待审核的技能草稿（当前不进检索、AI 不能使用），"
            f"最新：{items[0]['title']}。")
