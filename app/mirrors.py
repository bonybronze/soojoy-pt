from __future__ import annotations

import json
import os
import time
from urllib.request import ProxyHandler, Request, build_opener

POINTER_URL = (os.getenv("PT_MIRRORS_URL") or "").strip() or (
    "https://www.soojoy.net/pentest/mirrors.json"
)
TTL = 1800

_cache = {"at": 0.0, "data": {}}

def _load(force: bool = False) -> dict:
    now = time.time()
    if not force and _cache["at"] and (now - _cache["at"]) < TTL:
        return _cache["data"]
    data: dict = {}
    try:
        sep = "&" if "?" in POINTER_URL else "?"
        req = Request(
            POINTER_URL + sep + str(int(now)),
            headers={"Cache-Control": "no-cache", "Accept": "application/json"},
        )
        raw = build_opener(ProxyHandler({})).open(req, timeout=5).read()
        obj = json.loads(raw.decode("utf-8"))
        if isinstance(obj, dict):
            data = obj
    except Exception:
        data = {}
    _cache["at"] = now
    _cache["data"] = data
    return data

def _norm(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    return u if u.endswith("/") else u + "/"

def bases(channel: str) -> list[str]:
    obj = _load()
    channels = obj.get("channels") if isinstance(obj.get("channels"), dict) else {}
    out: list[str] = []
    for item in channels.get(channel) or []:
        u = _norm(str(item or ""))
        if u and u not in out:
            out.append(u)
    return out

def manifest_urls(channel: str, tail: str) -> list[str]:
    tail = tail.lstrip("/")
    return [b + tail for b in bases(channel)]

def one(channel: str) -> str:
    bs = bases(channel)
    return bs[0] if bs else ""

def reset() -> None:
    _cache["at"] = 0.0
    _cache["data"] = {}
