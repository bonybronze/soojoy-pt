"""用户意见反馈（d31）：把控制台反馈安全转发到站点反馈接口。

- 只做服务端转发，控制台不保存反馈内容；
- 正文 base64 传输，规避虚拟主机 WAF 对 payload 特征的误拦（服务端仍校验/转义）；
- 不回传上游内部错误、堆栈或路径，统一中文提示；
- 可用环境变量 PT_FEEDBACK_URL 覆盖接收地址（测试/私有化部署）。
"""
from __future__ import annotations

import base64
import json
import logging
import os
import platform
import urllib.error
import urllib.request

logger = logging.getLogger("soojoy-pt.feedback")

DEFAULT_URL = "https://www.soojoy.net/pentest/feedback/feedback.php"
TIMEOUT = 15
MAX_CONTENT = 2000
MAX_CONTACT = 100
KINDS = {"suggest", "bug", "other"}


def _endpoint() -> str:
    return (os.environ.get("PT_FEEDBACK_URL") or DEFAULT_URL).strip() or DEFAULT_URL


def submit_feedback(
    kind: str,
    content: str,
    contact: str = "",
    lang: str = "",
    version: str = "",
) -> dict:
    """返回 {"ok": bool, "id"?: str, "error"?: str, "retry_after"?: int}。"""
    kind = kind if kind in KINDS else "other"
    content = (content or "").strip()
    contact = (contact or "").strip()
    if not (10 <= len(content) <= MAX_CONTENT):
        return {"ok": False, "http_status": 400, "error": f"反馈内容需在 10-{MAX_CONTENT} 字之间"}
    if len(contact) > MAX_CONTACT:
        return {"ok": False, "http_status": 400, "error": f"联系方式过长（最多 {MAX_CONTACT} 字）"}

    try:
        content_b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
    except Exception:  # pragma: no cover - 理论上不会发生
        return {"ok": False, "error": "内容编码失败，请重试"}

    payload = {
        "kind": kind,
        "content_b64": content_b64,
        "contact": contact,
        "meta": {
            "version": (version or "")[:40],
            "platform": platform.platform()[:120],
            "lang": (lang or "")[:20],
        },
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        _endpoint(),
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "soojoy-pt-console",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            status = resp.status
            raw = resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            raw = e.read(65536).decode("utf-8", "replace")
        except Exception:
            raw = ""
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        logger.warning("feedback upstream unreachable: %s", e)
        return {"ok": False, "http_status": 502, "error": "反馈服务暂时连不上，请稍后再试"}
    except Exception as e:  # pragma: no cover - 兜底，不向前端泄露细节
        logger.warning("feedback submit error: %s", e)
        return {"ok": False, "http_status": 502, "error": "提交失败，请稍后再试"}

    try:
        upstream = json.loads(raw) if raw else {}
        if not isinstance(upstream, dict):
            upstream = {}
    except (ValueError, TypeError):
        upstream = {}

    if status == 200 and upstream.get("ok") is True:
        return {"ok": True, "http_status": 200, "id": str(upstream.get("id") or "")}

    # 仅透传上游的中文业务提示（长度受限），不暴露原始报文/路径
    msg = upstream.get("error")
    if not isinstance(msg, str) or not msg:
        msg = "提交失败，请稍后再试" if status >= 500 else "提交内容未通过校验，请检查后重试"
    result = {
        "ok": False,
        "http_status": 429 if status == 429 else (400 if 400 <= status < 500 else 502),
        "error": msg[:200],
    }
    retry = upstream.get("retry_after")
    if isinstance(retry, int) and retry > 0:
        result["retry_after"] = min(retry, 3600)
    return result
