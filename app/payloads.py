from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from . import config

LIB = Path(__file__).parent / "skills" / "payloads"
DRAFTS = Path(config.settings.data_dir) / "payloads" / "_drafts"

_CACHE: dict[str, Any] = {"mtime": 0.0, "items": {}}

PROBE_NAME = "probe.sh"

def _norm(cve: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", str(cve or "")).upper()

def _read_manifest(path: Path) -> dict | None:
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(meta, dict):
        return None
    cve = str(meta.get("cve") or path.parent.name)
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve, re.I):
        return None
    script = path.parent / str(meta.get("probe") or PROBE_NAME)
    if not script.is_file():
        return None
    meta["cve"] = cve.upper()
    meta["dir"] = str(path.parent)
    meta["probe_path"] = str(script)
    return meta

def _scan_dir(root: Path, source: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not root.is_dir():
        return out
    for p in sorted(root.glob("*/manifest.json")):
        meta = _read_manifest(p)
        if not meta:
            continue
        meta["source"] = source
        out[_norm(meta["cve"])] = meta
    return out

def _lib_mtime() -> float:
    mt = 0.0
    for root in (LIB, DRAFTS):
        if not root.is_dir():
            continue
        try:
            mt = max(mt, root.stat().st_mtime)
        except OSError:
            pass
        for p in root.glob("*/manifest.json"):
            try:
                mt = max(mt, p.stat().st_mtime)
            except OSError:
                pass
    return mt

def index(force: bool = False) -> dict[str, dict]:
    mt = _lib_mtime()
    if not force and _CACHE["items"] and _CACHE["mtime"] == mt:
        return _CACHE["items"]
    items = _scan_dir(LIB, "builtin")
    for key, meta in _scan_dir(DRAFTS, "draft").items():
        items.setdefault(key, meta)
    _CACHE["items"] = items
    _CACHE["mtime"] = mt
    return items

def get(cve: str) -> dict | None:
    return index().get(_norm(cve))

def list_all() -> list[dict]:
    rows = []
    for meta in index().values():
        rows.append({
            "cve": meta.get("cve"),
            "name": meta.get("name") or "",
            "source": meta.get("source") or "",
            "severity": meta.get("severity") or "",
            "oob": bool(meta.get("oob")),
            "value": bool(meta.get("value")),
            "products": meta.get("products") or [],
        })
    rows.sort(key=lambda x: str(x.get("cve")))
    return rows

def read_probe(meta: dict) -> str:
    path = Path(str(meta.get("probe_path") or ""))
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""

def save_draft(cve: str, name: str, script: str, *, notes: str = "", products: list[str] | None = None) -> dict:
    folder = DRAFTS / str(cve).upper()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / PROBE_NAME).write_text(script, encoding="utf-8")
    meta = {
        "cve": str(cve).upper(),
        "name": name or f"{str(cve).upper()} AI 现写探针",
        "products": products or [],
        "severity": "",
        "oob": False,
        "value": True,
        "timeout": 30,
        "notes": notes,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "source": "draft",
    }
    (folder / "manifest.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    index(force=True)
    return meta

def count() -> dict:
    items = index()
    builtin = sum(1 for m in items.values() if m.get("source") == "builtin")
    draft = sum(1 for m in items.values() if m.get("source") == "draft")
    return {"total": len(items), "builtin": builtin, "draft": draft}
