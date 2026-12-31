"""模型候选链：主模型撞满并发/限流时按链自动换同类模型，最后才报错。

为什么需要它（2026-12 实测）：
- 免费/低配端点常按“单模型并发”限流，例如 AMD Token Factory 返回
  429 model_concurrency_rate_limit_exceeded，并提示 "retry in 6 seconds, or use another model"，
  服务端不会自己降级换模型，客户端必须自己换；
- 另一种是账号级 RPM/每日额度超限，换模型没用，只能等或换厂商（链上换 provider）。

三条硬规则：
1. 只允许同类替换：文本/视觉/向量/决策互不混用（跨类会直接 400 模型能力不符）；
2. 先按 Retry-After 或错误文案里的 “retry in N seconds” 等一次再切，避免把瞬时抖动当故障；
3. 每次切换都由调用方推事件告知前端，绝不静默换模型，避免“报告用的哪个模型”说不清。

配置（/data/config.json → model_chain，缺省即用下面的默认值）：
    "model_chain": {
      "enabled": true,
      "wait_base": 6,        # 拿不到 Retry-After 时的默认等待秒数
      "max_switch": 3,       # 单个任务内最多切换几次候选
      "providers": [         # 显式顺序；留空=只用当前 provider 的候选模型
        {"provider": "amd", "models": ["DeepSeek-V4.1-Flash", "GLM-5.3-Flash", "Qwen3.8-27B"]},
        {"provider": "deepseek", "models": []}
      ]
    }
"""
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

# 单模型满并发/容量类错误：换同类模型即可，不必退避太久
_CAPACITY_HINTS = (
    "model_concurrency_rate_limit_exceeded",
    "is at capacity",
    "at capacity",
    "model is overloaded",
)

_RETRY_IN_RE = re.compile(r"retry in (\d+(?:\.\d+)?)\s*second", re.I)


def chain_cfg() -> dict[str, Any]:
    """读运行时配置里的 model_chain，缺字段用默认值补齐。"""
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
    """429 / 限流 / 满并发，统称可换候选的“忙”类错误。"""
    status = getattr(exc, "status_code", None)
    if status == 429:
        return True
    text = _err_text(exc)
    return ("429" in text) or ("rate limit" in text) or ("too many requests" in text) \
        or any(h in text for h in _CAPACITY_HINTS)


def is_capacity(exc: Exception) -> bool:
    """单模型满并发（换模型立刻可用），区别于账号级额度/RPM 超限。"""
    text = _err_text(exc)
    return any(h in text for h in _CAPACITY_HINTS)


def suggest_wait(exc: Exception, default: float | None = None) -> float:
    """优先用响应头 Retry-After，其次错误文案里的 “retry in N seconds”。"""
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
    """按优先级返回可用候选 [{provider, base_url, api_key, model}]。

    顺序：当前 provider 的默认模型 → 它的候选模型 → 显式链 → 其它已填 key 的 provider。
    只有文本/工具调用用得到本链条；视觉/向量/决策若将来接入，各自传 purpose 分链。
    """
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

    # 1) 当前 provider：默认模型 + 它自己的候选模型
    _add(cur_id, provider.get("base_url", ""), provider.get("api_key", ""),
         provider.get("model", ""))
    for m in (provider.get("models") or []):
        _add(cur_id, provider.get("base_url", ""), provider.get("api_key", ""), m)

    # 2) 显式链（可跨厂商兜底）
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

    # 3) 未显式配置链时，其余已填 key 的厂商各用默认模型兜底；
    #    显式配置了链就严格按配置来，不把别的厂商偷偷塞进链尾。
    explicit = isinstance(cfg.get("providers"), list) and bool(cfg.get("providers"))
    if not explicit:
        for pid, p in providers.items():
            if pid == cur_id:
                continue
            _add(pid, p.get("base_url", ""), p.get("api_key", ""), p.get("model", ""))

    return out


def next_candidate(current: dict[str, Any], provider: dict[str, Any]) -> list[dict[str, Any]]:
    """返回 current 之后的候选（按当前 provider 重新计算链条）。"""
    cands = candidates(provider)
    if not cands:
        return []
    cur_key = ((current or {}).get("base_url", "").rstrip("/").lower(),
               (current or {}).get("model", ""))
    for i, c in enumerate(cands):
        if (c["base_url"].rstrip("/").lower(), c["model"]) == cur_key:
            return cands[i + 1:]
    return cands[1:]
