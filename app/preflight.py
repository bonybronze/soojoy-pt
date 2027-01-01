from __future__ import annotations

import asyncio
import importlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from . import config, guard, skill_kb, skills_lib
from .runtime_settings import runtime

DATA_DIR = Path(config.settings.data_dir)
SNAP_PATH = DATA_DIR / "preflight.json"
STALE_DAYS = float(os.getenv("PREFLIGHT_STALE_DAYS", "8") or 8)
REPAIR_GAP = float(os.getenv("PREFLIGHT_REPAIR_GAP", "600") or 600)
KEEP_SNAPS = 12

def _opt(name: str):
    try:
        return importlib.import_module("." + name, __package__)
    except Exception:
        return None

kb_update = _opt("kb_update")
skill_drafts = _opt("skill_drafts")
model_chain = _opt("model_chain")
payloads = _opt("payloads")
cve_db = _opt("cve_db")
payload_index = _opt("payload_index")
honeypot = _opt("honeypot")

KB_TASKS = tuple(getattr(kb_update, "ALL_TASKS", ()) or ())

_LAST_REPAIR: dict[str, float] = {}
_CTX: dict[str, Any] = {}
_PENDING: list[str] = []
_WORKER: Any = None
_CACHE: dict[str, Any] = {"at": 0.0, "key": "", "snap": {}}

_REPAIR_ORDER = ("cve", "skills", "honeypot", "payload", "hexbrain")
_NUCLEI_RE = re.compile(r"v(\d+\.\d+\.\d+)")

def _num(n: Any) -> str:
    try:
        v = int(n or 0)
    except (TypeError, ValueError):
        return "0"
    return f"{v:,}"

def _age(at: Any) -> float:
    try:
        t = float(at or 0)
    except (TypeError, ValueError):
        return -1.0
    if t <= 0:
        return -1.0
    return max(0.0, (time.time() - t) / 86400.0)

def _at_str(at: Any) -> str:
    try:
        t = float(at or 0)
    except (TypeError, ValueError):
        return "从未更新"
    if t <= 0:
        return "从未更新"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))

def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0

def _rate(count: Any, at: Any) -> str:
    try:
        n = int(count or 0)
    except (TypeError, ValueError):
        n = 0
    age = _age(at)
    if n <= 0:
        return "missing"
    if age < 0 or (STALE_DAYS > 0 and age > STALE_DAYS):
        return "stale"
    return "ok"

def _item(iid: str, name: str, count_text: str, *, version: str = "", at: Any = 0,
          status: str = "ok", note: str = "", repair: bool = False,
          error: str = "") -> dict[str, Any]:
    return {
        "id": iid,
        "name": name,
        "count_text": count_text,
        "version": version,
        "at": float(at or 0),
        "at_str": _at_str(at),
        "age_days": round(_age(at), 1),
        "status": status,
        "note": note,
        "need_repair": bool(repair) and iid in KB_TASKS,
        "error": error[:200],
    }

def _row(tasks: list[dict], tid: str) -> dict[str, Any]:
    for t in tasks or []:
        if t.get("id") == tid:
            return t
    return {}

def _payload_item(row: dict) -> dict[str, Any]:
    live = row.get("live") or {}
    detail = row.get("detail") or {}
    m = _NUCLEI_RE.search(str(live.get("nuclei_version") or ""))
    nv = ("v" + m.group(1)) if m else ""
    tpl = int(live.get("templates") or detail.get("templates") or 0)
    edb = str(live.get("exploitdb") or detail.get("exploitdb") or "")
    at = row.get("at") or 0
    st = _rate(tpl, at)
    cnt = f"nuclei 模板 {_num(tpl)} 条" + (f" · ExploitDB {edb}" if edb else "")
    note = f"模板日期 {live.get('templates_date') or '未知'}" if tpl else "模板未就绪"
    return _item("payload", "Kali payload（nuclei 模板 / ExploitDB）", cnt, version=nv,
                 at=at, status=st, note=note, repair=st != "ok",
                 error=str(row.get("error") or ""))

def _cve_item(row: dict) -> dict[str, Any]:
    live = row.get("live") or {}
    cnt = int(live.get("count") or 0)
    at = float(live.get("downloaded_at") or row.get("at") or 0)
    st = _rate(cnt, at)
    note = f"{round(float(live.get('bytes') or 0) / 1048576, 1)} MB" if live.get("installed") else "未安装"
    return _item("cve", "NVD 全量 CVE 库", f"{_num(cnt)} 条",
                 version=str(live.get("version") or ""), at=at, status=st,
                 note=note, repair=st != "ok", error=str(row.get("error") or ""))

def _honeypot_item(row: dict) -> dict[str, Any]:
    live = row.get("live") or {}
    cnt = int(live.get("count") or 0)
    fam = int(live.get("families") or 0)
    pas = int(live.get("passive") or 0)
    at = float(live.get("mtime") or row.get("at") or 0)
    if honeypot is not None:
        try:
            honeypot.ensure()
            st_live = honeypot.fingerprint_stats()
        except Exception:
            st_live = {}
        if int(st_live.get("count") or 0) > cnt:
            cnt = int(st_live.get("count") or 0)
            fam = int(st_live.get("families") or 0)
            pas = int(st_live.get("passive") or 0)
            at = _mtime(honeypot._fp_path())
    st = _rate(cnt, at)
    note = "" if st == "ok" else ("正在从 97 拉取指纹库" if cnt == 0 else "缺失时只能凭行为证据判定，不能声称指纹命中")
    return _item("honeypot", "蜜罐指纹库", f"{_num(cnt)} 签名 / {fam} 家族 / {_num(pas)} 被动",
                 version=str(live.get("version") or ""), at=at, status=st,
                 note=note, repair=st != "ok", error=str(row.get("error") or ""))

def _hexbrain_item(row: dict) -> dict[str, Any]:
    live = row.get("live") or {}
    rep = int(live.get("reports") or 0)
    cves = int(live.get("cves") or 0)
    pl = int(live.get("payloads") or 0)
    sub = int(live.get("subdomains") or 0)
    at = float(live.get("mtime") or row.get("at") or 0)
    st = _rate(rep, at)
    cnt = f"{_num(rep)} 报告 / {_num(cves)} 案例 CVE / {_num(pl)} payload / {_num(sub)} 子域"
    return _item("hexbrain", "HexBrain 案例库", cnt, at=at, status=st,
                 note="" if st == "ok" else "案例库缺失时打法参考变薄",
                 repair=st != "ok", error=str(row.get("error") or ""))

def _skills_item(row: dict) -> dict[str, Any]:
    try:
        s = skill_kb.stats()
    except Exception as e:
        s = {"available": False, "total": 0, "error": f"{type(e).__name__}: {e}"}
    total = int(s.get("total") or 0)
    cats = len(s.get("categories") or {})
    off = int(s.get("offensive") or 0)
    at = row.get("at") or _mtime(Path(config.settings.skills_kb_dir))
    st = _rate(total, at)
    cnt = f"{_num(total)} 条 · {cats} 分类 · 攻防相关 {_num(off)}"
    note = str(s.get("notice") or "")[:80] if total <= 0 else ""
    return _item("skills", "安全技能知识库", cnt, at=at, status=st, note=note,
                 repair=st != "ok",
                 error=str(row.get("error") or s.get("error") or ""))

def _playbook_item(selected: list[str], preset: str) -> dict[str, Any]:
    try:
        cat = skills_lib.catalog()
        total = int(cat.get("count") or len(cat.get("entries") or []))
        groups = len(cat.get("groups") or [])
        ids = set((skills_lib.entry_map() or {}).keys())
    except Exception as e:
        return _item("playbook", "内置打法（技能文档）", "0 篇", status="missing",
                     note="打法目录读取失败", error=f"{type(e).__name__}: {e}")
    missing = [s for s in selected if s not in ids]
    if preset and preset not in ids:
        missing.append(preset)
    st = "ok" if total > 0 and not missing else "stale"
    note = ""
    if missing:
        note = "本次有 %d 个打法 id 找不到：%s" % (len(missing), "、".join(missing[:6]))
    cnt = f"{_num(total)} 篇 · {groups} 个分组"
    if selected:
        cnt += f" · 本轮注入 {len(selected)} 篇"
    return _item("playbook", "内置打法（技能文档）", cnt, status=st, note=note, at=time.time())

def _selflearn_item() -> dict[str, Any] | None:
    if skill_drafts is None:
        return None
    info = {"enabled": False, "drafts": 0, "custom": 0, "last": {}}
    try:
        d = skill_drafts.list_drafts()
        info["enabled"] = bool(d.get("enabled"))
        info["drafts"] = int(d.get("total") or 0)
    except Exception:
        pass
    try:
        info["custom"] = int((skill_kb.stats() or {}).get("custom") or 0)
    except Exception:
        pass
    try:
        info["last"] = skill_drafts.last_run()
    except Exception:
        info["last"] = {}
    last = info["last"] or {}
    note = ""
    if last:
        note = ("上次沉淀：" + str(last.get("result") or "?")
                + (("（" + str(last.get("reason"))[:60] + "）") if last.get("reason") else ""))
    elif info["enabled"]:
        note = "还没有任务沉淀过技能"
    if not info["enabled"]:
        note = "自学习已关闭（SKILL_DRAFT=0）"
    cnt = f"待审草稿 {info['drafts']} 份 · 已入库 {info['custom']} 条"
    return _item("selflearn", "自学习技能（草稿池）", cnt,
                 status="ok" if info["enabled"] else "missing", note=note, at=time.time())

def _model_item() -> dict[str, Any]:
    try:
        p = runtime.active_provider() or {}
    except Exception:
        p = {}
    label = p.get("label") or p.get("id") or ""
    model = p.get("model") or ""
    has = bool(p.get("api_key"))
    n = 0
    if has:
        try:
            n = len(model_chain.candidates(p)) if model_chain else 1
        except Exception:
            n = 1
    cnt = f"{label or '未配置'} / {model or '-'}" + (f" · 候选 {n} 个" if n else "")
    return _item("model", "AI 模型通道", cnt, status="ok" if has else "missing",
                 note="" if has else "未配置 API Key，无法启动 AI 测试", at=time.time())

def _idx_txt() -> str:
    if payload_index is None:
        return "未启用"
    try:
        payload_index.ensure()
        c = payload_index.count()
    except Exception:
        return "读取失败"
    if not c.get("cves"):
        return "无（首次更新会拉取）"
    return (f"{_num(c.get('cves'))} 条 CVE（EDB {_num(c.get('edb'))} / nuclei {_num(c.get('nuc'))} / "
            f"MSF {_num(c.get('msf'))} / PoC {_num(c.get('poc'))}，版本 {c.get('version') or '未知'}）")

def _verify_item() -> dict[str, Any]:
    pc = {"total": 0, "builtin": 0, "draft": 0}
    if payloads is not None:
        try:
            pc = payloads.count()
        except Exception:
            pc = {"total": 0, "builtin": 0, "draft": 0}
    ready, idx_count = False, 0
    if cve_db is not None:
        try:
            ready = bool(cve_db.index_ready())
            idx_count = (cve_db.meta() or {}).get("count") or 0
        except Exception:
            ready, idx_count = False, 0
    total = int(pc.get("total") or 0)
    msf_txt = "MSF 级 未启用"
    try:
        from . import msf as _msf
        msf_txt = "MSF 级 已启用（按编号自动接 check / 扫描）" if _msf.available() else "MSF 级 已关闭"
    except Exception:
        msf_txt = "MSF 级 不可用"
    if cve_db is None:
        cnt = (f"payload {_num(total)} 条（内置 {_num(pc.get('builtin'))} / 现写 {_num(pc.get('draft'))}）"
               f" · {msf_txt} · 在线索引 {_idx_txt()} · 编号索引 无（本版无 CVE 库，按技能库与 nuclei 模板）")
        return _item("verify", "批量漏洞复验（payload 库 + 编号索引）", cnt,
                     at=time.time(), status="ok" if total > 0 else "stale",
                     note="" if total > 0 else "payload 库为空，批量复验会退化为现写",
                     repair=False)
    cnt = (
        f"payload {_num(total)} 条（内置 {_num(pc.get('builtin'))} / 现写 {_num(pc.get('draft'))}）"
        f" · {msf_txt} · 在线索引 {_idx_txt()} · 编号索引 {'有' if ready else '无'} · CVE {_num(idx_count)} 条"
    )
    note = "" if total > 0 and ready else "编号索引未建，首次查编号会自动构建（数十秒）"
    return _item("verify", "批量漏洞复验（payload 库 + CVE 编号索引）", cnt,
                 at=time.time(), status="ok" if (total > 0 and ready) else "stale",
                 note=note, repair=not (total > 0 and ready))

def _collect(target: str = "", selected: list[str] | None = None,
             preset: str = "", ui_mode: str = "") -> dict[str, Any]:
    selected = [str(s).strip() for s in (selected or []) if str(s).strip()]
    _CTX.update({"target": target, "skills": selected, "preset": preset, "ui_mode": ui_mode})
    items: list[dict[str, Any]] = []
    running: list[str] = []
    auto = False
    next_run_str = ""
    err = ""
    skills_row: dict[str, Any] = {}
    if kb_update is not None:
        try:
            st = kb_update.stats()
            tasks = st.get("tasks") or []
            items.extend([
                _cve_item(_row(tasks, "cve")),
                _payload_item(_row(tasks, "payload")),
                _honeypot_item(_row(tasks, "honeypot")),
                _hexbrain_item(_row(tasks, "hexbrain")),
            ])
            skills_row = _row(tasks, "skills")
            running = list(st.get("running") or [])
            auto = bool(st.get("auto"))
            next_run_str = str(st.get("next_run_str") or "")
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
    items.append(_skills_item(skills_row))
    items.append(_playbook_item(selected, preset))
    items.append(_verify_item())
    sl = _selflearn_item()
    if sl:
        items.append(sl)
    items.append(_model_item())
    blockers: list[str] = []
    if next(i for i in items if i["id"] == "model").get("status") != "ok":
        blockers.append("未配置 AI API Key：先在「设置 → AI 提供商」填写后再开跑")
    if target:
        probe = target if "://" in target else "http://" + target
        try:
            ok, reason = guard.is_target_allowed(probe)
        except Exception as e:
            ok, reason = False, f"{type(e).__name__}: {e}"
        if not ok:
            blockers.append(f"目标不在授权白名单：{reason}")
        items.append(_item("target", "授权目标", target, status="ok" if ok else "missing",
                           note="" if ok else str(reason)[:120], at=time.time()))
    for it in items:
        if it.get("status") == "missing" and it["id"] in KB_TASKS:
            it["status"] = "stale"
            it["need_repair"] = True
    snap = {
        "ok": True,
        "at": time.time(),
        "at_str": time.strftime("%Y-%m-%d %H:%M:%S"),
        "stale_days": STALE_DAYS,
        "ui_mode": ui_mode,
        "target": target,
        "skills": selected,
        "preset": preset,
        "items": items,
        "blockers": blockers,
        "repairs": [],
        "running": running,
        "auto": auto,
        "next_run_str": next_run_str,
        "kb": kb_update is not None,
        "error": err,
    }
    snap["summary"] = _summary(snap)
    snap["counts"] = {i["id"]: i["count_text"] for i in items}
    return snap

def _summary(snap: dict) -> str:
    m = {i["id"]: i for i in snap.get("items") or []}
    parts: list[str] = []
    if "cve" in m:
        parts.append("CVE " + m["cve"]["count_text"].replace(" 条", ""))
    if "skills" in m:
        parts.append("技能库 " + m["skills"]["count_text"].split(" 条")[0] + " 条")
    if "honeypot" in m:
        parts.append("蜜罐 " + m["honeypot"]["count_text"].split(" 签名")[0] + " 签名")
    if "hexbrain" in m:
        parts.append("案例 " + m["hexbrain"]["count_text"].split(" 报告")[0] + " 报告")
    if "payload" in m:
        parts.append("模板 " + m["payload"]["count_text"].split(" 条")[0].replace("nuclei 模板 ", ""))
    if "verify" in m:
        parts.append("复验 payload " + m["verify"]["count_text"].split(" 条")[0].replace("payload ", "") + " 条")
    idx = "0"
    if payload_index is not None:
        try:
            idx = str(int((payload_index.count() or {}).get("cves") or 0))
        except Exception:
            idx = "0"
    if idx not in ("", "0"):
        parts.append("在线 payload " + _num(idx) + " 条")
    if "selflearn" in m:
        raw = m["selflearn"]["count_text"].split("待审草稿 ")[-1].split(" 份")[0]
        parts.append("自学草稿 " + str(int(raw or 0)) + " 份")
    return " · ".join(parts)

def _save(snap: dict) -> None:
    try:
        SNAP_PATH.parent.mkdir(parents=True, exist_ok=True)
        hist: list[dict[str, Any]] = []
        if SNAP_PATH.is_file():
            try:
                old = json.loads(SNAP_PATH.read_text(encoding="utf-8"))
                hist = list(old.get("history") or [])
            except (OSError, json.JSONDecodeError):
                hist = []
        hist.append({
            "at": snap.get("at"),
            "at_str": snap.get("at_str"),
            "summary": snap.get("summary"),
            "blockers": snap.get("blockers") or [],
            "repairs": snap.get("repairs") or [],
            "bad": [i["id"] for i in snap.get("items") or []
                    if i.get("status") in ("stale", "missing")],
        })
        data = dict(snap)
        data["history"] = hist[-KEEP_SNAPS:]
        tmp = SNAP_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, SNAP_PATH)
    except OSError:
        pass

def last() -> dict[str, Any]:
    try:
        data = json.loads(SNAP_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}

async def _refresh() -> None:
    try:
        snap = await asyncio.to_thread(
            _collect, _CTX.get("target") or "", _CTX.get("skills") or [],
            _CTX.get("preset") or "", _CTX.get("ui_mode") or "",
        )
        await asyncio.to_thread(_save, snap)
    except Exception:
        pass

async def _worker() -> None:
    while _PENDING:
        name = _PENDING.pop(0)
        try:
            await kb_update.run(name)
        except Exception:
            pass
    await _refresh()

async def build(target: str = "", selected: list[str] | None = None,
                preset: str = "", ui_mode: str = "") -> dict[str, Any]:
    key = f"{target}|{','.join(selected or [])}|{preset}|{ui_mode}"
    if _CACHE.get("key") == key and time.time() - float(_CACHE.get("at") or 0) < 20:
        return dict(_CACHE.get("snap") or {})
    snap = await asyncio.to_thread(_collect, target, selected or [], preset, ui_mode)
    names = [i["id"] for i in snap["items"] if i.get("need_repair")]
    if "verify" in names:
        names.remove("verify")
        if cve_db is not None and not cve_db.index_ready():
            try:
                asyncio.create_task(asyncio.to_thread(cve_db.build_index))
            except Exception:
                pass
    names.sort(key=lambda n: _REPAIR_ORDER.index(n) if n in _REPAIR_ORDER else 99)
    running = set(snap.get("running") or [])
    now = time.time()
    started: list[str] = []
    if kb_update is not None:
        for n in names:
            if n in running or n in _PENDING:
                continue
            if now - float(_LAST_REPAIR.get(n) or 0) < REPAIR_GAP:
                continue
            _LAST_REPAIR[n] = now
            _PENDING.append(n)
            started.append(n)
    global _WORKER
    if started and (_WORKER is None or _WORKER.done()):
        _WORKER = asyncio.create_task(_worker())
    if started:
        for it in snap["items"]:
            if it["id"] in started:
                it["status"] = "repairing"
        snap["repairs"] = started
        snap["summary"] = _summary(snap)
    await asyncio.to_thread(_save, snap)
    _CACHE.update({"at": time.time(), "key": key, "snap": snap})
    return snap

def toast_line(snap: dict) -> str:
    head = "库自检：" + str(snap.get("summary") or "")
    if snap.get("repairs"):
        head += "；正在后台补齐 " + "、".join(snap["repairs"]) + f"（{len(snap['repairs'])} 项）"
    else:
        bad = [i["name"] for i in snap.get("items") or []
               if i.get("status") in ("stale", "missing")]
        if bad:
            head += "；待更新：" + "、".join(bad[:4])
    return head
