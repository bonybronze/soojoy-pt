from __future__ import annotations

import hashlib
import json
import re

from . import config

_ERR_PREFIX = (
    "[错误", "[异常", "[参数错误", "[拒绝", "[目标被", "[执行失败", "[工具异常",
    "[主机不存在", "[主机不可用", "[登记失败", "[未找到", "[MSF] 调用失败",
    "[Metasploit", "[需确认",
)

_WS_RE = re.compile(r"\s+")

_POLL_EXEMPT = {"msf_sessions", "msf_status", "list_tools", "stack_status"}

_VOLATILE = (
    (re.compile(r"duration=[\d.]+s"), "duration=0s"),
    (re.compile(r"elapsed=[\d.]+"), "elapsed=0"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?"), "<ts>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}\b"), "<time>"),
    (re.compile(r"\b\d+\.\d+s\b"), "<dur>"),
    (re.compile(r"\b\d+(?:\.\d+)?ms\b"), "<ms>"),
)

def is_enabled() -> bool:
    v = (getattr(config.settings, "loop_guard", "1") or "1").strip().lower()
    return v not in ("0", "false", "off", "no", "")

def _signature(name: str, args: dict) -> str:
    try:
        payload = json.dumps(args or {}, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        payload = str(args)
    return hashlib.sha1(f"{name}|{payload}".encode("utf-8", "ignore")).hexdigest()[:16]

def _volatile(text: str) -> str:
    s = text if isinstance(text, str) else str(text or "")
    for rx, rep in _VOLATILE:
        s = rx.sub(rep, s)
    return s

def _digest(text: str) -> str:
    norm = _WS_RE.sub(" ", _volatile(text or "").strip())[:8000]
    return hashlib.sha1(norm.encode("utf-8", "ignore")).hexdigest()[:16]

def is_error(result: str) -> bool:
    head = (result or "").lstrip()[:80]
    return head.startswith(_ERR_PREFIX)

class LoopGuard:

    def __init__(self, repeat: int | None = None, fail_repeat: int | None = None,
                 same_call: int | None = None):
        self.repeat = int(repeat or getattr(config.settings, "loop_repeat", 3) or 3)
        self.fail_repeat = int(fail_repeat or getattr(config.settings, "loop_fail_repeat", 3) or 3)
        self.same_call = int(same_call or getattr(config.settings, "loop_same_call", 6) or 6)
        self.state: dict[str, dict] = {}
        self.last_sig = ""
        self.streak = 0

    def track(self, name: str, args: dict, result: str) -> dict | None:

        if not is_enabled():
            return None
        sig = _signature(name, args)
        if sig == self.last_sig:
            self.streak += 1
        else:
            self.last_sig = sig
            self.streak = 1

        st = self.state.setdefault(sig, {"hash": "", "same": 0, "fail": 0, "name": name, "args": args})
        st["name"] = name
        st["args"] = args

        err = is_error(result)
        if err:
            st["fail"] += 1
        else:
            st["fail"] = 0

        dg = _digest(result)
        if dg == st["hash"]:
            st["same"] += 1
        else:
            st["hash"] = dg
            st["same"] = 1

        if self.repeat > 0 and st["same"] >= self.repeat and name not in _POLL_EXEMPT:
            return {"kind": "poll", "count": st["same"], "name": name, "args": args}
        if self.same_call > 0 and self.streak >= self.same_call and name not in _POLL_EXEMPT:
            return {"kind": "repeat_call", "count": self.streak, "name": name, "args": args}
        if self.fail_repeat > 0 and st["fail"] >= self.fail_repeat:
            return {"kind": "fail", "count": st["fail"], "name": name, "args": args}
        return None

def pause_note(info: dict) -> str:

    name = info.get("name") or "工具"
    count = info.get("count") or 0
    try:
        arg_text = json.dumps(info.get("args") or {}, ensure_ascii=False)[:300]
    except Exception:
        arg_text = str(info.get("args"))[:300]
    if info.get("kind") == "fail":
        reason = f"同一个调用（{name} {arg_text}）连续失败 {count} 次，判定为死路"
    elif info.get("kind") == "repeat_call":
        reason = (
            f"同一个调用（{name} {arg_text}）连续原样重复 {count} 次，"
            "返回结果没有带来新信息，判定为原地打转"
        )
    else:
        reason = (
            f"同一个调用（{name} {arg_text}）连续 {count} 次返回完全相同的结果，判定为原地打转"
        )
    return (
        f"【已自动暂停】{reason}。为避免继续烧 token 与误伤目标，任务在这里停下，等待人工判断。\n"
        "建议下一步：换参数/换工具/换攻击面（例如改扫描端口、换 payload 编码、从已拿到的线索换入口），"
        "或在「维护列表」检查是否已经有可用通道；确认后重新发起即可继续。"
    )
