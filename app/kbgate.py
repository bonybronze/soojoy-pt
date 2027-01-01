from __future__ import annotations

import re
import time
from typing import Any

from . import events

_TTL = 8 * 3600
_MAX_KEYS = 40

_PROBE = {"run_shell", "run_nmap", "host_exec", "reverse_shell"}
_LOOKUP = {
    "read_skill", "cve_lookup", "search_skill_kb", "read_skill_kb",
    "hb_cve", "hb_plan_tests", "hb_playbook", "hb_payloads", "hb_bypasses",
    "hb_search_reports", "hb_report", "hb_surface",
}
_FREE = {"report_honeypot", "list_tools", "register_access", "hb_status"}

_PATTERNS = [
    ("server", re.compile(r"(?im)^[ \t]*server[ \t]*:[ \t]*([^\r\n]{1,80})")),
    ("powered", re.compile(r"(?im)^[ \t]*x-powered-by[ \t]*:[ \t]*([^\r\n]{1,60})")),
    ("cpe", re.compile(r"(?i)\bcpe:/[aho]:[a-z0-9_.:~%-]{3,90}")),
    ("prod", re.compile(
        r"(?i)\b(apache|nginx|openresty|lighttpd|caddy|iis|tomcat|jetty|weblogic|jboss|wildfly|"
        r"undertow|openssh|dropbear|php|python|django|flask|fastapi|spring|struts|express|"
        r"jquery|bootstrap|wordpress|drupal|joomla|discuz|thinkphp|laravel|redis|mysql|mariadb|"
        r"postgresql|mongodb|elasticsearch|rabbitmq|memcached|grafana|jenkins|gitlab|nexus|"
        r"zabbix|phpmyadmin|nacos|shiro|fastjson)[/ _-]?v?(\d+(?:\.\d+){1,3})"
    )),
    ("svc", re.compile(r"(?im)^[ \t]*(\d{1,5})/(tcp|udp)[ \t]+open[ \t]+(\S+)(?:[ \t]+([^\r\n]{1,60}))?")),
]

_STATE: dict[str, dict[str, Any]] = {}

def _prune() -> None:
    now = time.time()
    for k in [k for k, v in _STATE.items() if now - float(v.get("ts") or 0) > _TTL]:
        _STATE.pop(k, None)

def _st(tid: str) -> dict[str, Any]:
    s = _STATE.get(tid)
    if s is None:
        s = {"keys": [], "armed": False, "armed_at": 0.0, "by": "", "blocks": 0, "ts": time.time()}
        _STATE[tid] = s
    s["ts"] = time.time()
    return s

def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()[:60]

def extract(text: str) -> list[str]:
    keys: list[str] = []
    if not text:
        return keys
    src = str(text)[:200000]
    for name, pat in _PATTERNS:
        if name == "prod":
            for m in pat.finditer(src):
                keys.append(f"prod:{m.group(1).lower()}:{m.group(2)}")
        elif name == "svc":
            for m in pat.finditer(src):
                ver = _norm(m.group(4) or "")[:30]
                keys.append(f"svc:{m.group(1)}/{m.group(2).lower()}:{m.group(3).lower()}" + (":" + ver if ver else ""))
        elif name == "cpe":
            for m in pat.finditer(src):
                keys.append("cpe:" + _norm(m.group(0)))
        else:
            for m in pat.finditer(src):
                keys.append(f"{name}:{_norm(m.group(1))}")
    out: list[str] = []
    for k in keys:
        if k and k not in out:
            out.append(k)
    return out[:_MAX_KEYS]

def note_output(tid: str, name: str, result: Any) -> list[str]:
    if name not in _PROBE or not isinstance(result, str) or not result:
        return []
    found = extract(result)
    if not found:
        return []
    s = _st(tid)
    new = [k for k in found if k not in s["keys"]]
    if not new:
        return []
    strong = [k for k in new if not k.startswith(("server:", "powered:"))]
    s["keys"] = (s["keys"] + new)[-_MAX_KEYS:]
    if s["armed"]:
        return []
    if s["keys"] and not strong and len(s["keys"]) > len(new):
        return []
    if strong:
        new = strong
    s["armed"] = True
    s["armed_at"] = time.time()
    s["by"] = ""
    events.manager.emit(tid, "kbgate.armed", {"keys": new[:8], "count": len(s["keys"])})
    return new

def note_lookup(tid: str, name: str, args: dict, result: Any = "") -> bool:
    if name not in _LOOKUP:
        return False
    if isinstance(result, str) and (result.startswith("[错误]") or result.startswith("[工具异常]")):
        return False
    a = args or {}
    if name == "read_skill" and not str(a.get("skill") or "").strip():
        return False
    if name == "cve_lookup" and not str(a.get("query") or "").strip():
        return False
    if name == "search_skill_kb" and not str(a.get("query") or "").strip():
        return False
    if name == "read_skill_kb" and not (str(a.get("skill") or "").strip() or str(a.get("ref") or "").strip()):
        return False
    if name.startswith("hb_") and name not in ("hb_report",) and not a.get("query") and not a.get("feature") and not a.get("action"):
        return False
    s = _STATE.get(tid)
    if not s or not s["armed"]:
        return True
    s["armed"] = False
    s["by"] = name
    events.manager.emit(tid, "kbgate.satisfied", {"by": name})
    return True

def _msg(s: dict[str, Any], name: str) -> str:
    shown = "、".join(s["keys"][-6:]) if s["keys"] else "目标指纹"
    return (
        "[指纹门槛·硬性拦截] 已从目标响应里识别到指纹：" + shown + "。\n"
        "按规则，在继续任何探测或利用之前必须先查库并拿到结果。从下面任选一个（多查不限）调用一次即可解锁：\n"
        "1. hb_cve(action=\"search\", query=\"<组件 版本>\") —— 看这个版本有哪些真实案例与 nuclei 检测；\n"
        "2. hb_plan_tests(feature=\"<功能点英文，如 oauth redirect_uri>\") —— 按功能点拿真实报告里的漏洞类别排序；\n"
        "3. search_skill_kb(query=\"<漏洞类型英文>\") / read_skill_kb(skill=...) —— 查第三方细分打法；\n"
        "4. read_skill(skill=\"<打法 id>\") —— 读内置打法；\n"
        "5. cve_lookup(query=\"<组件 版本>\") —— 查本地 NVD 全量 CVE 库。\n"
        "本次已拦下 " + str(name) + "，没有任何命令被执行；检索结果返回后再继续。查不到东西也算查过，可直接继续。"
    )

def blocked(tid: str, name: str) -> str:
    if name in _FREE or name in _LOOKUP:
        return None
    s = _STATE.get(tid)
    if not s or not s["armed"]:
        return None
    s["blocks"] = int(s.get("blocks") or 0) + 1
    events.manager.emit(tid, "kbgate.blocked", {"name": name, "blocks": s["blocks"], "keys": s["keys"][-6:]})
    return _msg(s, name)

def status(tid: str) -> dict[str, Any]:
    s = _STATE.get(tid) or {}
    return {
        "armed": bool(s.get("armed")),
        "by": s.get("by") or "",
        "blocks": int(s.get("blocks") or 0),
        "keys": list(s.get("keys") or []),
    }

def reset(tid: str) -> None:
    _STATE.pop(tid, None)
