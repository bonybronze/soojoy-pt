from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from . import config

ROOT = Path(config.settings.data_dir) / "payloads"
INDEX = ROOT / "index.jsonl.gz"
META = ROOT / "manifest.json"
TTL = float(os.getenv("PT_PAYLOAD_INDEX_HOURS", "168")) * 3600
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

_LOCK = threading.Lock()
_CACHE: dict[str, Any] = {"mtime": 0.0, "map": {}}
_FETCH: dict[str, Any] = {"at": 0.0, "ok": True}
_THREAD: dict[str, Any] = {"obj": None}

def _norm(cve: str) -> str:
    v = str(cve or "").strip().upper()
    return v if CVE_RE.match(v) else ""

def available() -> bool:
    return INDEX.is_file()

def meta() -> dict:
    try:
        obj = json.loads(META.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        obj = {}
    if not isinstance(obj, dict):
        obj = {}
    out = dict(obj)
    out["installed"] = INDEX.is_file()
    if INDEX.is_file():
        out["bytes"] = INDEX.stat().st_size
    try:
        out["age_days"] = round((time.time() - INDEX.stat().st_mtime) / 86400, 1)
    except OSError:
        out["age_days"] = None
    return out

def _load() -> dict[str, dict]:
    try:
        mt = INDEX.stat().st_mtime
    except OSError:
        return {}
    with _LOCK:
        if _CACHE["map"] and _CACHE["mtime"] == mt:
            return _CACHE["map"]
        out: dict[str, dict] = {}
        try:
            with gzip.open(INDEX, "rt", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    cve = _norm(rec.get("cve") or "")
                    if cve:
                        out[cve] = rec
        except (OSError, EOFError, gzip.BadGzipFile):
            out = {}
        _CACHE["map"] = out
        _CACHE["mtime"] = mt
        return out

def get(cve: str) -> dict | None:
    key = _norm(cve)
    if not key or not available():
        return None
    return _load().get(key)

def count() -> dict:
    m = meta()
    entries = m.get("entries") if isinstance(m.get("entries"), dict) else {}
    return {
        "cves": int(m.get("cves") or 0) or len(_load()),
        "edb": int(entries.get("edb") or 0),
        "nuc": int(entries.get("nuc") or 0),
        "msf": int(entries.get("msf") or 0),
        "poc": int(entries.get("poc") or 0),
        "version": m.get("version") or "",
        "bytes": m.get("bytes") or 0,
        "age_days": m.get("age_days"),
    }

def _urls(tail: str) -> list[str]:
    try:
        from . import mirrors
        urls = mirrors.manifest_urls("payloads", tail)
    except Exception:
        urls = []
    if urls:
        return urls
    base = (os.getenv("PT_PAYLOAD_INDEX_URL") or "").strip()
    if base:
        return [base.rstrip("/") + "/" + tail.lstrip("/")]
    return [
        "https://www.soojoy.net/pentest/payloads/" + tail.lstrip("/"),
        "http://221.13.65.143:10240/pentest/payloads/" + tail.lstrip("/"),
    ]

def _fetch(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url + ("&" if "?" in url else "?") + str(int(time.time())),
        headers={"Cache-Control": "no-cache", "User-Agent": "soojoy-pt/payload-index"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def _write(data: bytes, manifest: dict) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    tmp = INDEX.with_suffix(".gz.tmp")
    tmp.write_bytes(data)
    tmp.replace(INDEX)
    META.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    with _LOCK:
        _CACHE["map"] = {}
        _CACHE["mtime"] = 0.0

def sync(log: list[str] | None = None) -> dict:
    errors: list[str] = []
    man = None
    for url in _urls("manifest.json"):
        try:
            obj = json.loads(_fetch(url, 8).decode("utf-8"))
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
            continue
        if isinstance(obj, dict) and obj.get("file"):
            man = obj
            if log is not None:
                log.append(f"  清单：{url}（版本 {obj.get('version') or '未知'}）")
            break
    if not man:
        return {"ok": False, "updated": False, "error": "库清单不可达", "detail": errors[:3]}
    want = str(man.get("sha256") or "").lower()
    cur = str(meta().get("sha256") or "").lower()
    if available() and want and want == cur:
        return {"ok": True, "updated": False, "version": str(man.get("version") or "")}
    tail = str(man.get("file") or "payloads.jsonl.gz")
    data = None
    for url in _urls(tail):
        try:
            got = _fetch(url, 120)
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
            continue
        if want and hashlib.sha256(got).hexdigest() != want:
            errors.append(f"{url}: sha 不符")
            continue
        data = got
        if log is not None:
            log.append(f"  下载：{url}（{len(got)} 字节，sha 校验通过）")
        break
    if not data:
        return {"ok": False, "updated": False, "error": "库文件下载失败", "detail": errors[:3]}
    _write(data, man)
    return {"ok": True, "updated": True, "version": str(man.get("version") or ""), "meta": count()}

def refresh(force: bool = False, log: list[str] | None = None) -> dict:
    if not force and available() and TTL > 0:
        try:
            if (time.time() - INDEX.stat().st_mtime) < TTL:
                return {"ok": True, "skipped": True, "reason": "未到更新周期", "meta": count()}
        except OSError:
            pass
    errors: list[str] = []
    manifest = None
    for url in _urls("manifest.json"):
        try:
            raw = _fetch(url, 20)
            obj = json.loads(raw.decode("utf-8"))
            if isinstance(obj, dict) and obj.get("file"):
                manifest = obj
                if log is not None:
                    log.append(f"  清单：{url}（{obj.get('cves')} 条 CVE）")
                break
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
    if not manifest:
        return {"ok": False, "error": "拿不到 payload 索引清单", "detail": errors[:4]}
    tail = str(manifest.get("file") or "payloads.jsonl.gz")
    want_sha = str(manifest.get("sha256") or "")
    data = None
    for url in _urls(tail):
        try:
            data = _fetch(url, 120)
            if want_sha and hashlib.sha256(data).hexdigest() != want_sha:
                errors.append(f"{url}: sha 不符")
                data = None
                continue
            if log is not None:
                log.append(f"  索引：{url}（{len(data)} 字节，sha 校验通过）")
            break
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
    if not data:
        return {"ok": False, "error": "payload 索引下载失败", "detail": errors[:4]}
    _write(data, manifest)
    return {"ok": True, "skipped": False, "meta": count()}

def ensure() -> None:
    now = time.time()
    with _LOCK:
        cur = _THREAD.get("obj")
        if cur is not None and cur.is_alive():
            return
        if available() and (now - float(_FETCH.get("at") or 0.0)) < 120:
            return
        _FETCH["at"] = now
        th = threading.Thread(target=_bg_sync, name="payload-index", daemon=True)
        _THREAD["obj"] = th
        th.start()

def _bg_sync() -> None:
    try:
        sync(None)
    except Exception:
        pass
