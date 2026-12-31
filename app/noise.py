"""目标噪声治理（d358）：按 host 限速 + 429/503 退避 + 短时 GET 缓存。

为什么需要：客户的系统在生产环境跑测试，最怕被自己的扫描打挂或触发 WAF 封禁。
这里给所有「主动打目标」的入口一个统一节流器：

- 档位：quiet(2r/s, burst 4, 并发 1) / balanced(5r/s, burst 10, 并发 2) / aggressive(20r/s, burst 40, 并发 4)；
- 令牌桶按 host 独立计数，取不到令牌就等，不做突发穿透；
- 429/503 自动退避（尊重 Retry-After，上限 60s），退避期内同 host 请求排队；
- 只对 GET/HEAD 做短缓存（quiet 60s / balanced 30s / aggressive 10s），写请求从不缓存。

开关：NOISE_PROFILE=off 完全关闭节流（默认 balanced）。
"""
from __future__ import annotations

import asyncio
import random
import re
import time
import urllib.error
import urllib.request

from . import config

PROFILES = {
    "off": None,
    "quiet": {"rate": 2.0, "burst": 4, "inflight": 1, "jitter": 0.30, "cache": 60},
    "balanced": {"rate": 5.0, "burst": 10, "inflight": 2, "jitter": 0.15, "cache": 30},
    "aggressive": {"rate": 20.0, "burst": 40, "inflight": 4, "jitter": 0.0, "cache": 10},
}

_URL_HOST_RE = re.compile(r"https?://([^/\s:'\"<>]+)", re.I)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")


def profile_name() -> str:
    v = (getattr(config.settings, "noise_profile", "balanced") or "balanced").strip().lower()
    return v if v in PROFILES else "balanced"


def config_of() -> dict | None:
    return PROFILES.get(profile_name())


class _Bucket:
    __slots__ = ("tokens", "last", "block_until", "inflight")

    def __init__(self, burst: int):
        self.tokens = float(burst)
        self.last = time.monotonic()
        self.block_until = 0.0
        self.inflight = 0


class Limiter:
    def __init__(self):
        self._buckets: dict[str, _Bucket] = {}
        self._cache: dict[str, tuple[float, dict]] = {}
        self._sem: asyncio.Semaphore | None = None

    def _cfg(self) -> dict | None:
        cfg = config_of()
        if cfg is None:
            return None
        if self._sem is None:
            self._sem = asyncio.Semaphore(int(cfg["inflight"]))
        return cfg

    def _bucket(self, host: str, burst: int) -> _Bucket:
        b = self._buckets.get(host)
        if b is None:
            b = _Bucket(burst)
            self._buckets[host] = b
        return b

    async def acquire(self, host: str, weight: float = 1.0) -> None:
        """按 host 取令牌；取不到就等。关闭档位时立即返回。"""
        cfg = self._cfg()
        if cfg is None or not host:
            return
        host = host.lower()
        b = self._bucket(host, int(cfg["burst"]))
        while True:
            now = time.monotonic()
            if b.block_until > now:
                await asyncio.sleep(min(b.block_until - now, 5.0))
                continue
            elapsed = now - b.last
            b.last = now
            b.tokens = min(float(cfg["burst"]), b.tokens + elapsed * float(cfg["rate"]))
            if b.tokens >= weight:
                b.tokens -= weight
                jitter = float(cfg["jitter"])
                if jitter:
                    await asyncio.sleep(random.uniform(0, jitter))
                return
            need = (weight - b.tokens) / float(cfg["rate"])
            await asyncio.sleep(max(0.02, min(need, 2.0)))

    def note(self, host: str, status: int, retry_after: str | None = None) -> float:
        """记录一次响应；429/503 时给该 host 加退避，返回退避秒数。"""
        cfg = self._cfg()
        if cfg is None or not host:
            return 0.0
        if int(status) not in (429, 503):
            return 0.0
        host = host.lower()
        b = self._bucket(host, int(cfg["burst"]))
        delay = 5.0
        if retry_after:
            try:
                delay = max(1.0, min(float(str(retry_after).strip()), 60.0))
            except ValueError:
                pass
        delay = min(delay * (1 + random.random() * 0.5), 60.0)
        b.block_until = max(b.block_until, time.monotonic() + delay)
        b.tokens = 0.0
        return delay

    def _cache_get(self, key: str) -> dict | None:
        item = self._cache.get(key)
        if not item:
            return None
        expires, payload = item
        if expires < time.monotonic():
            self._cache.pop(key, None)
            return None
        return payload

    def _cache_put(self, key: str, payload: dict) -> None:
        cfg = self._cfg()
        if cfg is None or not cfg.get("cache"):
            return
        self._cache[key] = (time.monotonic() + float(cfg["cache"]), payload)
        if len(self._cache) > 256:
            self._cache.clear()

    async def http_get(self, url: str, headers: dict | None = None,
                       timeout: int = 30, use_cache: bool = True) -> dict:
        """统一出口的 HTTP GET：限速 → 请求 → 退避 → 短缓存。返回 {status, text, host, cached}。"""
        host = host_of(url)
        key = f"GET {url}"
        if use_cache:
            hit = self._cache_get(key)
            if hit is not None:
                return {**hit, "cached": True}
        cfg = self._cfg()
        if cfg is not None and self._sem is not None:
            async with self._sem:
                res = await self._once(url, headers, timeout, host)
        else:
            res = await self._once(url, headers, timeout, host)
        if res.get("status", 0) in (429, 503):
            wait = self.note(host, res["status"], res.get("retry_after"))
            await asyncio.sleep(min(wait, 5.0))
            res = await self._once(url, headers, timeout, host)
        if res.get("status", 0) == 200 and use_cache:
            self._cache_put(key, {k: v for k, v in res.items() if k != "cached"})
        return res

    async def _once(self, url: str, headers: dict | None, timeout: int, host: str) -> dict:
        await self.acquire(host)

        def _do() -> dict:
            req = urllib.request.Request(url, headers=headers or {"User-Agent": "SOOJOY.AI PENTEST"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    raw = r.read(1_500_000)
                    charset = r.headers.get_content_charset() or "utf-8"
                    return {
                        "status": r.status,
                        "text": raw.decode(charset, "replace"),
                        "retry_after": r.headers.get("Retry-After"),
                        "host": host,
                    }
            except urllib.error.HTTPError as e:
                return {"status": e.code, "text": "", "retry_after": e.headers.get("Retry-After") if e.headers else None, "host": host}
            except Exception as e:  # noqa: BLE001
                return {"status": 0, "text": "", "error": f"{type(e).__name__}: {e}", "host": host}

        return await asyncio.to_thread(_do)


_LIMITER = Limiter()


def limiter() -> Limiter:
    return _LIMITER


def host_of(url: str) -> str:
    m = _URL_HOST_RE.search(url or "")
    if m:
        return m.group(1)
    return ""


def hosts_in_text(text: str, limit: int = 3) -> list[str]:
    """从命令/参数里抽目标 host（URL 优先，其次裸 IP/CIDR 前缀）。"""
    out: list[str] = []
    for h in _URL_HOST_RE.findall(text or ""):
        if h not in out:
            out.append(h)
    for ip in _IP_RE.findall(text or ""):
        if ip not in out:
            out.append(ip)
        if len(out) >= limit:
            break
    return out[:limit]


async def pace_text(text: str, weight: float = 1.0) -> None:
    """命令/参数级的节流：对其中出现的每个目标 host 取一次令牌。"""
    for host in hosts_in_text(text):
        await _LIMITER.acquire(host, weight)


def status_line() -> str:
    cfg = config_of()
    if cfg is None:
        return "噪声治理：已关闭（NOISE_PROFILE=off）"
    return (f"噪声治理：{profile_name()}（{cfg['rate']:g} req/s/host，burst {cfg['burst']}，"
            f"并发 {cfg['inflight']}，GET 缓存 {cfg['cache']}s，429/503 自动退避）")
