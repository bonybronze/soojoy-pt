from __future__ import annotations

import gzip
import json
import os
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config

ROOT = Path(os.getenv("CVE_DB_DIR", str(Path(config.settings.data_dir) / "cve")))
DB = ROOT / "cve_db.jsonl.gz"
META = ROOT / "meta.json"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.+\-]{1,}", re.I)
_SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4, None: 0, "": 0}

def reset_cache() -> None:
    _lookup_cached.cache_clear()
    _meta_cached.cache_clear()

@lru_cache(maxsize=1)
def _meta_cached(mtime: float) -> dict[str, Any]:
    if not META.is_file():
        return {}
    try:
        return json.loads(META.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

def meta() -> dict[str, Any]:
    try:
        mt = DB.stat().st_mtime
    except OSError:
        mt = 0.0
    m = dict(_meta_cached(mt))
    m["installed"] = DB.is_file()
    if DB.is_file():
        m["bytes"] = DB.stat().st_size
    return m

def available() -> bool:
    return DB.is_file()

def _tokens(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text or "") if len(t) >= 2][:8]

def _product_hit(row_p: list[str], tokens: list[str]) -> int:

    hit = 0
    for pair in row_p:
        low = str(pair).lower()
        for t in tokens:
            if t in low:
                hit += 1
                break
    return hit

_VER_RE = re.compile(r"^v?\d+(?:\.\d+)*[a-z]?$", re.I)

def _score_row(row: dict[str, Any], tokens: list[str]) -> int:

    p = [str(x).lower() for x in (row.get("p") or [])]
    k = [str(x).lower() for x in (row.get("k") or [])]
    desc = str(row.get("d") or "").lower()
    score = 0
    for t in tokens:
        if _VER_RE.match(t):
            continue
        best = 0
        for pair in p:
            prod = pair.split(":")[-1]
            if prod == t:
                best = max(best, 10)
            elif prod.startswith(t) or t in prod:
                best = max(best, 6)
        for kw in k:
            if kw == t:
                best = max(best, 5)
            elif t in kw:
                best = max(best, 3)
        score += best
    if score == 0 and tokens and all(t in desc for t in tokens):
        score = 1
    return score

@lru_cache(maxsize=32)
def _lookup_cached(key: str, mtime: float) -> dict[str, Any]:
    tokens = _tokens(key)
    if not tokens:
        return {"ok": False, "error": "请提供产品名 / 关键词（如 apache:log4j、wordpress、nginx 1.18）"}
    items: list[dict[str, Any]] = []
    total = 0
    started = time.time()
    try:
        with gzip.open(DB, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                p = row.get("p") or []
                score = _score_row(row, tokens)
                if score <= 0:
                    continue
                total += 1
                if len(items) < 400:
                    cid = str(row.get("id") or "")
                    try:
                        year = int(cid.split("-")[1])
                    except (IndexError, ValueError):
                        year = 0
                    items.append({
                        "id": cid,
                        "score": score,
                        "year": year,
                        "cvss": row.get("s"),
                        "severity": row.get("sev"),
                        "desc": (row.get("d") or "")[:220],
                        "products": p[:6],
                    })
    except (OSError, EOFError, gzip.BadGzipFile) as e:
        return {"ok": False, "error": f"本地 CVE 库读取失败：{e}（可在知识库页重新更新）"}

    items.sort(key=lambda x: (x["score"], x.get("year") or 0,
                              _SEV_ORDER.get(x.get("severity") or "", 0),
                              x.get("cvss") or 0), reverse=True)
    return {
        "ok": True,
        "query": key,
        "matched": total,
        "returned": len(items[:40]),
        "elapsed": round(time.time() - started, 2),
        "version": meta().get("version") or "",
        "count": meta().get("count") or 0,
        "items": items[:40],
    }

def lookup(query: str) -> dict[str, Any]:
    if not available():
        return {"ok": False, "error": "本地未安装 NVD 全量 CVE 库：控制台「知识库」页点「更新 CVE 库」"}
    try:
        mt = DB.stat().st_mtime
    except OSError:
        mt = 0.0
    return _lookup_cached(query.strip()[:120], mt)

def format_for_ai(res: dict[str, Any]) -> str:

    if not res.get("ok"):
        return f"[cve_lookup 不可用] {res.get('error')}"
    lines = [
        f"## 本地 CVE 库匹配：{res.get('query')}（库版本 {res.get('version') or '未知'}，"
        f"共 {res.get('count') or 0} 条）",
        f"命中 {res.get('matched')} 条，取前 {res.get('returned')} 条（按相关度与严重度排序）：",
    ]
    for it in res.get("items") or []:
        lines.append(
            f"- {it.get('id')} · {str(it.get('severity') or '').upper()}"
            f"{'' if it.get('cvss') is None else ' CVSS ' + str(it.get('cvss'))}"
            f" · 产品 {', '.join(it.get('products') or [])[:90]}\n  {it.get('desc')}"
        )
    if not res.get("items"):
        lines.append("- 无匹配；换产品或版本关键词再试，或在 HexBrain 里按技术栈检索打法。")
    lines.append("\n注意：CVE 列表只说明「该产品存在这些漏洞」，版本是否受影响必须再比对目标真实版本，"
                 "并把验证结果写进台账；不要把未验证的 CVE 直接当结论。")
    return "\n".join(lines)
