"""反轮询 / 失败循环熔断（d358）。

问题：AI 有时会反复用完全相同的参数调用同一个工具（等一会儿再调一次也还是同一条），
或者同一条命令连续失败还在重试。表现出来的就是「终端长时间没有新内容/像卡住」，
同时在烧 token。

规则（对齐 ARTEX 的反轮询与失败循环）：
- 同一工具 + 同一参数 + 同一响应，连续 N 次（默认 3）→ 判定为原地打转，暂停任务等人工；
- 同一工具 + 同一参数连续失败 N 次（默认 3）→ 判定为死路，暂停任务等人工。

「暂停」不是静默挂住：立即推送事件 + 生成收尾说明，任务按 interrupted 状态结束，
用户可以改参数/换思路后继续（继续测试会带着已有记录）。
"""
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

# 天生的轮询型调用：等会话、看状态、列工具时「同样结果再来一次」是合法动作，
# 不做「原地打转」判定（连续失败仍然要拦）。msf 等反弹会话最容易撞到这里。
_POLL_EXEMPT = {"msf_sessions", "msf_status", "list_tools", "stack_status"}


def is_enabled() -> bool:
    v = (getattr(config.settings, "loop_guard", "1") or "1").strip().lower()
    return v not in ("0", "false", "off", "no", "")


def _signature(name: str, args: dict) -> str:
    try:
        payload = json.dumps(args or {}, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        payload = str(args)
    return hashlib.sha1(f"{name}|{payload}".encode("utf-8", "ignore")).hexdigest()[:16]


def _digest(text: str) -> str:
    norm = _WS_RE.sub(" ", (text or "").strip())[:8000]
    return hashlib.sha1(norm.encode("utf-8", "ignore")).hexdigest()[:16]


def is_error(result: str) -> bool:
    head = (result or "").lstrip()[:80]
    return head.startswith(_ERR_PREFIX)


class LoopGuard:
    """单个任务的调用指纹跟踪器（任务内新建，天然隔离）。"""

    def __init__(self, repeat: int | None = None, fail_repeat: int | None = None):
        self.repeat = int(repeat or getattr(config.settings, "loop_repeat", 3) or 3)
        self.fail_repeat = int(fail_repeat or getattr(config.settings, "loop_fail_repeat", 3) or 3)
        self.state: dict[str, dict] = {}

    def track(self, name: str, args: dict, result: str) -> dict | None:
        """返回 None 表示正常；返回 dict 表示应暂停：{kind, count, name, args}。"""
        if not is_enabled():
            return None
        sig = _signature(name, args)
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
        if self.fail_repeat > 0 and st["fail"] >= self.fail_repeat:
            return {"kind": "fail", "count": st["fail"], "name": name, "args": args}
        return None


def pause_note(info: dict) -> str:
    """生成暂停说明（写进 agent.final 与报告事件流）。"""
    name = info.get("name") or "工具"
    count = info.get("count") or 0
    try:
        arg_text = json.dumps(info.get("args") or {}, ensure_ascii=False)[:300]
    except Exception:
        arg_text = str(info.get("args"))[:300]
    if info.get("kind") == "fail":
        reason = f"同一个调用（{name} {arg_text}）连续失败 {count} 次，判定为死路"
    else:
        reason = (
            f"同一个调用（{name} {arg_text}）连续 {count} 次返回完全相同的结果，判定为原地打转"
        )
    return (
        f"【已自动暂停】{reason}。为避免继续烧 token 与误伤目标，任务在这里停下，等待人工判断。\n"
        "建议下一步：换参数/换工具/换攻击面（例如改扫描端口、换 payload 编码、从已拿到的线索换入口），"
        "或在「维护列表」检查是否已经有可用通道；确认后重新发起即可继续。"
    )
