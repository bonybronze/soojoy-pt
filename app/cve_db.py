from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config

ROOT = Path(os.getenv("CVE_DB_DIR", str(Path(config.settings.data_dir) / "cve")))
DB = ROOT / "cve_db.jsonl.gz"
META = ROOT / "meta.json"
INDEX = ROOT / "cve_index.db"
ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.+\-]{1,}", re.I)
_SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4, None: 0, "": 0}
MIN_SEV = (os.getenv("CVE_MIN_SEV") or "medium").strip().lower()
_MIN_RANK = _SEV_ORDER.get(MIN_SEV, 2) or 2

def _sev_rank(sev: Any) -> int:
    s = str(sev or "").strip().lower()
    if not s:
        return _MIN_RANK
    return _SEV_ORDER.get(s, _MIN_RANK)

def _pass_sev(sev: Any) -> bool:
    return _sev_rank(sev) >= _MIN_RANK

def reset_cache() -> None:
    _lookup_cached.cache_clear()
    _meta_cached.cache_clear()
    _index_ready_cached.cache_clear()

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
                if not _pass_sev(row.get("sev")):
                    continue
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
        "severity_floor": MIN_SEV,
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
        f"命中 {res.get('matched')} 条，取前 {res.get('returned')} 条（按相关度与严重度排序；"
        f"已过滤 {str(res.get('severity_floor') or 'medium').upper()} 以下等级，LOW 不返回）：",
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

@lru_cache(maxsize=4)
def _index_ready_cached(mtime: float) -> bool:
    if not INDEX.is_file():
        return False
    try:
        return INDEX.stat().st_mtime >= mtime - 1
    except OSError:
        return False

def index_ready() -> bool:
    if not DB.is_file():
        return False
    try:
        mt = DB.stat().st_mtime
    except OSError:
        mt = 0.0
    return _index_ready_cached(mt)

def _count_rows() -> int:
    try:
        conn = sqlite3.connect(f"file:{INDEX}?mode=ro", uri=True)
        try:
            return int(conn.execute("SELECT COUNT(1) FROM cve").fetchone()[0])
        finally:
            conn.close()
    except sqlite3.Error:
        return 0

def build_index(force: bool = False) -> dict[str, Any]:
    if not DB.is_file():
        return {"ok": False, "error": "本地未安装 CVE 库"}
    if index_ready() and not force:
        return {"ok": True, "built": False, "count": _count_rows(), "path": str(INDEX)}
    started = time.time()
    tmp = INDEX.with_suffix(".db.tmp")
    total = 0
    try:
        if tmp.exists():
            tmp.unlink()
        conn = sqlite3.connect(str(tmp))
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute(
            "CREATE TABLE cve (id TEXT PRIMARY KEY, sev TEXT, cvss REAL, descr TEXT, products TEXT)"
        )
        rows: list[tuple] = []
        with gzip.open(DB, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                cid = str(row.get("id") or "").upper()
                if not cid.startswith("CVE-"):
                    continue
                rows.append((
                    cid,
                    str(row.get("sev") or ""),
                    row.get("s"),
                    str(row.get("d") or "")[:600],
                    "|".join(str(x) for x in (row.get("p") or [])[:8]),
                ))
                total += 1
                if len(rows) >= 20000:
                    conn.executemany("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?)", rows)
                    rows.clear()
        if rows:
            conn.executemany("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?)", rows)
            rows.clear()
        conn.commit()
        conn.close()
        if INDEX.exists():
            INDEX.unlink()
        tmp.replace(INDEX)
    except (OSError, sqlite3.Error, EOFError) as e:
        return {"ok": False, "error": f"建立编号索引失败：{e}"}
    reset_cache()
    return {
        "ok": True,
        "built": True,
        "count": total,
        "elapsed": round(time.time() - started, 1),
        "path": str(INDEX),
        "bytes": INDEX.stat().st_size if INDEX.is_file() else 0,
    }

def ensure_index() -> dict[str, Any]:
    if index_ready():
        return {"ok": True, "built": False, "count": _count_rows()}
    return build_index()

def lookup_id(cve_id: str) -> dict[str, Any]:
    cid = (cve_id or "").strip().upper()
    if not ID_RE.match(cid):
        return {"ok": False, "error": f"不是合法 CVE 编号：{cve_id}"}
    if not index_ready():
        res = ensure_index()
        if not res.get("ok"):
            return res
    try:
        conn = sqlite3.connect(f"file:{INDEX}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT id, sev, cvss, descr, products FROM cve WHERE id = ?", (cid,)
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        return {"ok": False, "error": f"编号索引读取失败：{e}"}
    if not row:
        return {"ok": False, "error": f"本地库没有 {cid} 这条记录（库版本 {meta().get('version') or '未知'}）"}
    return {
        "ok": True,
        "query": cid,
        "exact": True,
        "items": [{
            "id": row[0],
            "severity": row[1],
            "cvss": row[2],
            "desc": row[3],
            "products": [x for x in str(row[4] or "").split("|") if x],
        }],
        "matched": 1,
        "returned": 1,
        "version": meta().get("version") or "",
        "count": meta().get("count") or 0,
    }

def lookup_any(query: str) -> dict[str, Any]:
    q = (query or "").strip()
    if ID_RE.match(q):
        return lookup_id(q)
    return lookup(q)
