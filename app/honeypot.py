from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from . import config, events

_SIGNATURES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"cowrie|kippo\s*(pot|honey)?|dionaea|honeyd|glastopf|conpot|nepe?nthes|amun\b", re.I), "蜜罐软件指纹"),
    (re.compile(r"t-?pot|elastic\s*honey|honey\s*pot|honeypot|蜜罐|hfish|opencanary|thinkst|canary\s*token|canarytoken", re.I), "蜜罐/诱捕命名"),
    (re.compile(r"ssh-2\.0-[\w.\-]*(cowrie|honey|kippo)", re.I), "SSH banner 伪装"),
    (re.compile(r"you have been (detected|logged|recorded)|your (ip|address) (has been )?(logged|recorded)|access (has been )?(logged|recorded)", re.I), "反制告警文案"),
    (re.compile(r"all (commands|actions|activity) (are|is) (logged|recorded|monitored)|this (system|host|server) is (being )?monitored", re.I), "监控告警文案"),
    (re.compile(r"<title>\s*(honey|canary|cowrie)", re.I), "页面标题指纹"),
]

_STORE = Path(config.DATA_DIR if hasattr(config, "DATA_DIR") else "/data") / "honeypots.jsonl"
_TRIPPED: set[str] = set()
_FP_CACHE: dict[str, Any] = {"mtime": 0.0, "data": {}}

_BEHAVIOR_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(全|所有|every)\s*(端口|port).{0,12}(开放|open)|所有端口同一", re.I), "全端口同一响应"),
    (re.compile(r"(响应|延迟|latency|rtt).{0,12}(恒定|一致|完全相同|always the same)", re.I), "响应延迟恒定"),
    (re.compile(r"(登录|login|auth).{0,16}(总是|永远|always).{0,10}(成功|success)", re.I), "登录永远成功"),
    (re.compile(r"(密码|password|口令).{0,16}(任意|随便|any).{0,10}(成功|通过|accepted)", re.I), "任意口令可登录"),
    (re.compile(r"(不存在的|随机|random).{0,12}(路径|path|用户|user).{0,16}(200|成功|返回相同)", re.I), "随机路径同响应"),
    (re.compile(r"(版本|version).{0,20}(与|和|vs).{0,20}(实际|banner|响应头).{0,12}(矛盾|不一致|冲突)", re.I), "版本自相矛盾"),
    (re.compile(r"(文件系统|filesystem|/proc).{0,16}(只读|read-only|仅少量|缺失)", re.I), "文件系统异常"),
]

def _fp_path() -> Path:
    try:
        base = Path(os.getenv("HONEYPOT_DIR", str(Path(config.settings.data_dir) / "honeypot")))
    except Exception:
        base = Path("/data/honeypot")
    return base / "fingerprints.json"

def reload() -> dict[str, Any]:

    _FP_CACHE["mtime"] = 0.0
    _FP_CACHE["data"] = {}
    data = _fingerprints()
    return {"ok": True, "count": int(data.get("count") or 0), "families": int(data.get("families") or 0)}

def _murls(tail: str) -> list[str]:
    try:
        from . import mirrors
        urls = mirrors.manifest_urls("honeypot", tail)
    except Exception:
        urls = []
    if urls:
        return urls
    base = (os.getenv("PT_HONEYPOT_URL") or "").strip()
    if base:
        return [base.rstrip("/") + "/" + tail.lstrip("/")]
    return ["https://www.soojoy.net/pentest/honeypot/" + tail.lstrip("/")]

def _fetch(url: str, timeout: int = 25) -> bytes:
    req = urllib.request.Request(
        url + ("&" if "?" in url else "?") + str(int(time.time())),
        headers={"Cache-Control": "no-cache", "User-Agent": "soojoy-pt/honeypot"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def sync(log: list[str] | None = None) -> dict:
    errors: list[str] = []
    man = None
    for url in _murls("manifest.json"):
        try:
            obj = json.loads(_fetch(url, 10).decode("utf-8"))
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
            continue
        if isinstance(obj, dict) and obj.get("file"):
            man = obj
            break
    if not man:
        return {"ok": False, "updated": False, "error": "蜜罐库清单不可达", "detail": errors[:3]}
    cur = fingerprint_stats()
    if cur.get("count") and int(man.get("count") or 0) and str(man.get("version") or "") == str(cur.get("version") or "") and int(man.get("count") or 0) <= int(cur.get("count") or 0):
        return {"ok": True, "updated": False, "version": str(man.get("version") or ""), "count": int(cur.get("count") or 0)}
    tail = str(man.get("file") or "fingerprints.json")
    want = str(man.get("sha256") or "").lower()
    data = None
    for url in _murls(tail):
        try:
            got = _fetch(url, 180)
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
            continue
        if want and hashlib.sha256(got).hexdigest() != want:
            errors.append(f"{url}: sha 不符")
            continue
        data = got
        if log is not None:
            log.append(f"  蜜罐库：{url}（{len(got)} 字节，sha 校验通过）")
        break
    if not data:
        return {"ok": False, "updated": False, "error": "蜜罐库下载失败", "detail": errors[:3]}
    try:
        obj = json.loads(data.decode("utf-8"))
        if not isinstance(obj, dict) or not obj.get("signatures"):
            raise ValueError("缺少 signatures")
    except Exception as e:
        return {"ok": False, "updated": False, "error": f"蜜罐库校验失败：{type(e).__name__}: {e}"}
    path = _fp_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_bytes(data)
    tmp.replace(path)
    reload()
    return {"ok": True, "updated": True, "version": str(man.get("version") or ""), "count": int(obj.get("count") or 0)}

_SYNC: dict[str, Any] = {"at": 0.0, "thread": None}
_SYNC_LOCK = threading.Lock()

def _bg_sync() -> None:
    try:
        sync(None)
    except Exception:
        pass

def ensure() -> None:
    now = time.time()
    with _SYNC_LOCK:
        cur = _SYNC.get("thread")
        if cur is not None and cur.is_alive():
            return
        if fingerprint_stats().get("count") and (now - float(_SYNC.get("at") or 0.0)) < 300:
            return
        _SYNC["at"] = now
        th = threading.Thread(target=_bg_sync, name="honeypot-sync", daemon=True)
        _SYNC["thread"] = th
        th.start()

def _fingerprints() -> dict[str, Any]:
    path = _fp_path()
    try:
        mt = path.stat().st_mtime
    except OSError:
        return {}
    if _FP_CACHE["mtime"] == mt:
        return _FP_CACHE["data"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    _FP_CACHE["mtime"] = mt
    _FP_CACHE["data"] = data
    return data

def fingerprint_stats() -> dict[str, Any]:
    data = _fingerprints()
    path = _fp_path()
    try:
        mt = path.stat().st_mtime
        mtime_str = time.strftime("%Y-%m-%d %H:%M", time.localtime(mt))
    except OSError:
        mtime_str = ""
    return {
        "installed": bool(data),
        "count": int(data.get("count") or 0),
        "families": int(data.get("families") or 0),
        "version": str(data.get("version") or ""),
        "source": str(data.get("source") or ""),
        "fetched_at": str(data.get("fetched_at") or mtime_str),
        "passive": len(data.get("passive") or []),
        "builtin": len(_SIGNATURES),
    }

def families_brief(limit: int = 18) -> str:

    data = _fingerprints()
    fams = data.get("family_list") or []
    if not fams:
        return ""
    head = "、".join(fams[:limit])
    more = f" 等 {len(fams)} 个家族" if len(fams) > limit else ""
    return f"本地蜜罐指纹库已收录：{head}{more}。"

_GENERIC_TOKENS = ("OPENSSH", "SSH", "HTTP", "HTTPS", "SERVER", "NGINX", "APACHE",
                   "FTP", "TELNET", "SMTP", "MYSQL", "VERSION", "DEBIAN", "UBUNTU",
                   "LINUX", "PROTOCOL")

def weak_pattern(pat: str) -> bool:

    p = (pat or "").strip()
    if len(p) < 6:
        return True
    if re.search(r"\\x[0-9a-fA-F]{2}", p) or re.search(r"\[[^\]]{6,}\]", p):
        return True

    if re.match(r"^\^?\s*(SSH-|HTTP/|HTTPS? |220[ -]|25[0-9] |EHLO|\x16\x03)", p, re.I):
        return True
    core = re.sub(r"[^A-Za-z_]", "", p).upper()
    for tok in _GENERIC_TOKENS:
        core = core.replace(tok, "")
    return len(core) < 5

def _external_hits(text: str) -> list[str]:
    data = _fingerprints()
    passive = data.get("passive") or []
    if not passive:
        return []
    hits: list[str] = []
    seen: set[str] = set()
    for item in passive:
        label = str(item.get("family") or item.get("label") or "蜜罐")
        if label in seen:
            continue
        pat = str(item.get("pattern") or "")
        if weak_pattern(pat):
            continue
        try:
            if item.get("regex"):
                ok = re.search(pat, text, re.I) is not None
            else:
                ok = pat.lower() in text.lower()
        except re.error:
            ok = pat.lower() in text.lower()
        if ok:
            seen.add(label)
            hits.append(f"{label} 指纹（{pat[:60]}）")
            if len(hits) >= 6:
                break
    return hits

def match_signatures(text: str) -> list[dict[str, Any]]:

    data = _fingerprints()
    out: list[dict[str, Any]] = []
    low = (text or "").lower()
    for sig in data.get("signatures") or []:
        for st in sig.get("steps") or []:
            out_pat = str(st.get("output") or "")
            if len(out_pat) < 10 or st.get("invert"):
                continue
            hit = False
            if st.get("match_type") == "regex":
                try:
                    hit = re.search(out_pat, text or "", re.I) is not None
                except re.error:
                    hit = False
            else:
                hit = out_pat.lower() in low
            if hit:
                out.append({"name": sig.get("name"), "family": sig.get("family"),
                            "port": sig.get("port"), "proto": sig.get("proto"),
                            "confidence": sig.get("confidence"), "matched": out_pat[:120]})
                break
    return out[:10]

def validate_evidence(evidence: str, reason: str = "", signals: str = "") -> tuple[bool, str]:

    ev = (evidence or "").strip()
    if len(ev) < 24:
        return False, ("证据太短：至少贴一段真实原文（banner、HTTP 响应头/正文、登录返回、错误页 HTML 等），"
                       "≥24 个字符，不要只写“看起来像蜜罐”。")
    hits = scan_output(ev) + [h["name"] for h in match_signatures(ev) if h.get("name")]
    if hits:
        return True, "证据命中已知指纹：" + "；".join(dict.fromkeys(hits))[:200]
    behaviors = []
    for pat, label in _BEHAVIOR_HINTS:
        if pat.search(ev) and label not in behaviors:
            behaviors.append(label)
    sig_list = [s.strip() for s in re.split(r"[;；,，\n]+", signals or "") if s.strip()]
    if len(behaviors) >= 2:
        return True, "证据含多条独立异常：" + "、".join(behaviors)
    if len(sig_list) >= 2 and len(ev) >= 80:
        return True, "已提供多条独立异常信号：" + "、".join(sig_list[:4])
    return False, (
        "证据不足：当前只有 "
        f"{len(behaviors) or len(sig_list) or 0} 条独立异常，且未命中已知蜜罐指纹。"
        "再补一类互相独立的证据再判定：①把 banner / HTTP 响应头与正文原文贴全；"
        "②验证可疑端口是否同一响应（多个端口的 banner 对比）；③试不存在的路径/随机口令看是否仍返回成功；"
        "④核对版本自相矛盾、文件系统只读等。证据不足时请继续按正常目标测试，不要直接停。"
    )

def _store_path() -> Path:
    p = getattr(config, "honeypots_path", None)
    if p:
        return Path(str(p))
    try:
        return Path(config.settings.data_dir) / "honeypots.jsonl"
    except Exception:
        return _STORE

def scan_output(text: str) -> list[str]:

    if not text:
        return []
    hits: list[str] = []
    sample = text[:200000]
    for pat, label in _SIGNATURES:
        m = pat.search(sample)
        if m and label not in hits:
            hits.append(f"{label}（{m.group(0)[:40]}）")
    for h in _external_hits(sample):
        if len(hits) >= 8:
            break
        if h not in hits:
            hits.append(h)
    return hits

def record(tid: str, target: str, evidence: str, reason: str, level: str = "suspected") -> dict[str, Any]:

    rec = {
        "tid": tid,
        "target": target or "",
        "level": "confirmed" if str(level).lower() == "confirmed" else "suspected",
        "reason": (reason or "")[:500],
        "evidence": (evidence or "")[:8000],
        "at": time.time(),
    }
    path = _store_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        rec["file"] = str(path)
    except OSError as e:
        rec["file"] = f"(写入失败：{e})"
    _TRIPPED.add(tid)
    return rec

def tripped(tid: str) -> bool:
    return tid in _TRIPPED

def list_records(limit: int = 50) -> list[dict[str, Any]]:
    path = _store_path()
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return out

def mark_and_emit(tid: str, target: str, evidence: str, reason: str, level: str) -> dict[str, Any]:

    rec = record(tid, target, evidence, reason, level)
    mgr = events.manager
    mgr.update_meta(
        tid,
        honeypot=True,
        honeypot_reason=(reason or "")[:300],
        stop_reason="检测到蜜罐，已立即停止全部测试（证据已固定）",
    )
    mgr.emit(tid, "honeypot.detected", {
        "target": target or "",
        "level": rec["level"],
        "reason": rec["reason"],
        "evidence": rec["evidence"][:2000],
        "file": rec.get("file", ""),
        "at": rec["at"],
    })
    try:
        mgr.request_stop(tid)
    except Exception:
        pass
    return rec
