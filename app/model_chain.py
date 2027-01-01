from __future__ import annotations

import json
import re
from typing import Any

DEFAULT_CHAIN: dict[str, Any] = {
    "enabled": True,
    "wait_base": 6,
    "max_switch": 3,
    "providers": [],
}

_CAPACITY_HINTS = (
    "model_concurrency_rate_limit_exceeded",
    "is at capacity",
    "at capacity",
    "model is overloaded",
)

_RETRY_IN_RE = re.compile(r"retry in (\d+(?:\.\d+)?)\s*second", re.I)

def chain_cfg() -> dict[str, Any]:

    cfg = json.loads(json.dumps(DEFAULT_CHAIN))
    try:
        from . import runtime_settings as runtime

        raw = (runtime.get() or {}).get("model_chain") or {}
        if isinstance(raw, dict):
            for k, v in raw.items():
                if k == "providers" and isinstance(v, list):
                    cfg["providers"] = v
                elif k in ("enabled", "wait_base", "max_switch"):
                    cfg[k] = v
    except Exception:
        pass
    return cfg

def _err_text(exc: Exception) -> str:
    parts = [str(exc)]
    body = getattr(exc, "body", None)
    if body:
        try:
            parts.append(json.dumps(body, ensure_ascii=False))
        except Exception:
            parts.append(str(body))
    resp = getattr(exc, "response", None)
    try:
        if resp is not None and getattr(resp, "text", None):
            parts.append(str(resp.text)[:2000])
    except Exception:
        pass
    return " ".join(parts).lower()

def is_rate_limited(exc: Exception) -> bool:

    status = getattr(exc, "status_code", None)
    if status == 429:
        return True
    text = _err_text(exc)
    return ("429" in text) or ("rate limit" in text) or ("too many requests" in text) \
        or any(h in text for h in _CAPACITY_HINTS)

def is_capacity(exc: Exception) -> bool:

    text = _err_text(exc)
    return any(h in text for h in _CAPACITY_HINTS)

def suggest_wait(exc: Exception, default: float | None = None) -> float:

    cfg = chain_cfg()
    base = float(default if default is not None else cfg.get("wait_base") or 6)
    resp = getattr(exc, "response", None)
    try:
        ra = resp.headers.get("retry-after") if resp is not None else None
        if ra:
            return max(1.0, min(float(ra), 60.0))
    except Exception:
        pass
    m = _RETRY_IN_RE.search(_err_text(exc))
    if m:
        try:
            return max(1.0, min(float(m.group(1)), 60.0))
        except Exception:
            pass
    return base

def candidates(provider: dict[str, Any], purpose: str = "llm") -> list[dict[str, Any]]:

    if purpose != "llm":
        purpose = "llm"

    cur_id = (provider or {}).get("id", "") or ""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(pid: str, base_url: str, api_key: str, model: str):
        model = (model or "").strip()
        if not (base_url and api_key and model):
            return
        key = (base_url.rstrip("/").lower(), model)
        if key in seen:
            return
        seen.add(key)
        out.append({"provider": pid, "base_url": base_url, "api_key": api_key, "model": model})

    cfg = chain_cfg()
    if not cfg.get("enabled", True):
        _add(cur_id, provider.get("base_url", ""), provider.get("api_key", ""), provider.get("model", ""))
        return out

    providers: dict[str, dict[str, Any]] = {}
    try:
        from . import runtime_settings as runtime

        providers = (runtime.get() or {}).get("providers") or {}
    except Exception:
        providers = {}

    _add(cur_id, provider.get("base_url", ""), provider.get("api_key", ""),
         provider.get("model", ""))
    for m in (provider.get("models") or []):
        _add(cur_id, provider.get("base_url", ""), provider.get("api_key", ""), m)

    for entry in (cfg.get("providers") or []):
        if not isinstance(entry, dict):
            continue
        pid = str(entry.get("provider") or "").strip()
        p = providers.get(pid) or {}
        if not p.get("api_key"):
            continue
        models = [str(m) for m in (entry.get("models") or []) if str(m).strip()]
        if not models:
            models = [p.get("model") or ""]
        for m in models:
            _add(pid, p.get("base_url", ""), p.get("api_key", ""), m)

    explicit = isinstance(cfg.get("providers"), list) and bool(cfg.get("providers"))
    if not explicit:
        for pid, p in providers.items():
            if pid == cur_id:
                continue
            _add(pid, p.get("base_url", ""), p.get("api_key", ""), p.get("model", ""))

    return out

def next_candidate(current: dict[str, Any], provider: dict[str, Any]) -> list[dict[str, Any]]:

    cands = candidates(provider)
    if not cands:
        return []
    cur_key = ((current or {}).get("base_url", "").rstrip("/").lower(),
               (current or {}).get("model", ""))
    for i, c in enumerate(cands):
        if (c["base_url"].rstrip("/").lower(), c["model"]) == cur_key:
            return cands[i + 1:]
    return cands[1:]
