from __future__ import annotations

import asyncio
import hashlib
import httpx
import json
import re
import time
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import access_hosts, agent, auth_store, batch, config, cve_db, events, feedback, findings, followup, graph, guard, honeypot, hosts_api, install_report, kb_update, msf, notify, preflight, proxy_manager, qa, reporting, scan, skill_drafts, skill_kb, skills_lib, terminal, updater, vpn_manager, wifi
from .kali import kali
from .runtime_settings import PROVIDER_PRESETS, REPORTS_DIR, runtime

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

runtime.load()

app = FastAPI(title="soojoy-pt", version="1.0.0")

class NoCacheStatic(StaticFiles):

    async def get_response(self, path, scope):
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
        return resp

app.mount("/static", NoCacheStatic(directory=str(STATIC_DIR)), name="static")
app.include_router(terminal.router)
app.include_router(hosts_api.router)
app.include_router(proxy_manager.router)
app.include_router(vpn_manager.router)
app.include_router(wifi.router)

@app.on_event("startup")
async def _start_proxy_manager():

    try:
        proxy_manager.start_background()
    except Exception as _e:
        print("[proxy] 后台任务启动失败：", _e, flush=True)

    try:
        asyncio.create_task(vpn_manager.auto_connect_if_enabled())
    except Exception as _e:
        print("[vpn] 自动连接任务启动失败：", _e, flush=True)

    try:
        asyncio.create_task(kali.normalize_mirror())
    except Exception as _e:
        print("[kali] 软件源自愈跳过：", _e, flush=True)

    try:
        asyncio.create_task(_recover_interrupted_reports())
    except Exception as _e:
        print("[report] 补报告任务启动失败：", _e, flush=True)

    try:
        kb_update.start_background()
    except Exception as _e:
        print("[kb] 周更调度启动失败：", _e, flush=True)

    try:
        from . import payload_index as _pi
        asyncio.create_task(asyncio.to_thread(_pi.ensure))
    except Exception as _e:
        print("[payloads] 在线库预热跳过：", _e, flush=True)

    try:
        from . import honeypot as _hp
        asyncio.create_task(asyncio.to_thread(_hp.ensure))
    except Exception as _e:
        print("[honeypot] 指纹库预热跳过：", _e, flush=True)

async def _recover_interrupted_reports(limit: int = 5):

    await asyncio.sleep(20)
    try:
        tasks = events.manager.list_meta() or []
    except Exception as _e:
        print("[report] 读取任务列表失败：", _e, flush=True)
        return
    from .runtime_settings import REPORTS_DIR as _REPORTS_DIR
    reports_dir = _REPORTS_DIR
    pend = []
    for m in tasks:
        tid = m.get("id") or ""
        meta = m.get("meta") if isinstance(m.get("meta"), dict) else m
        if not tid or (meta or {}).get("status") != "stopped":
            continue
        if not (meta or {}).get("interrupted"):
            continue
        if (reports_dir / f"{tid}.html").is_file():
            continue
        pend.append((meta.get("updated_at") or meta.get("created_at") or 0, tid, meta.get("target") or ""))
    pend.sort(reverse=True)
    for _, tid, target in pend[:limit]:
        try:
            t = events.manager.get(tid)
            if t and t.get("reporting"):
                continue
            print(f"[report] 为中断任务补生成报告：{tid} ({target})", flush=True)
            await agent._finalize_client_report(
                tid, target,
                "（该任务因服务重启被中断，以下内容基于中断前的真实事件流整理，"
                "未执行或无记录的环节如实标注为未获取。）",
            )
        except Exception as _e:
            print(f"[report] 补生成失败 {tid}：", _e, flush=True)

try:
    _auto_n = hosts_api.ah.migrate_auto_activate()
    if _auto_n:
        print(f"[hosts] 已自动激活 {_auto_n} 条历史待确认通道", flush=True)
except Exception as _e:
    print("[hosts] 存量通道自动激活迁移失败：", _e, flush=True)

_PUBLIC_API = {
    "/api/health",

    "/api/client-error",
    "/api/auth/status",
    "/api/auth/setup",
    "/api/auth/login",
    "/api/auth/verify",
    "/api/auth/logout",
}

def _cookie_value(header: str, name: str) -> str | None:
    if not header:
        return None
    for part in header.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            if key.strip() == name:
                return value.strip()
    return None

class AuthSessionMiddleware:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] == "http"
            and scope.get("path", "").startswith("/api/")
            and scope["path"] not in _PUBLIC_API
        ):
            cookie_header = ""
            for key, value in scope.get("headers", []):
                if key == b"cookie":
                    cookie_header = value.decode("latin1", "ignore")
                    break
            token = _cookie_value(cookie_header, auth_store.COOKIE_NAME)
            if not auth_store.get_session(token):
                body = json.dumps(
                    {
                        "ok": False,
                        "code": "unauthorized",
                        "error": "未登录或登录已过期，请重新输入密码",
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                await send({
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json; charset=utf-8"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"cache-control", b"no-store"),
                    ],
                })
                await send({"type": "http.response.body", "body": body})
                return

        path = scope.get("path", "")
        if (
            scope["type"] == "http"
            and path.startswith("/api/")
            and path not in _FORCE_GATE_EXACT
            and not path.startswith(_FORCE_GATE_PREFIXES)
            and updater.force_gate_active()
        ):
            snap = updater.get_force_state()
            body = json.dumps(
                {
                    "ok": False,
                    "code": "update_required",
                    "error": snap.get("message") or "需要更新到最新版本后才能继续使用",
                    "force_required": True,
                    "force": {
                        "message": snap.get("message", ""),
                        "target": snap.get("target", ""),
                        "latest": snap.get("latest", ""),
                        "current": snap.get("current", ""),
                        "min_version": snap.get("min_version", ""),
                        "updated_at": snap.get("updated_at", ""),
                    },
                },
                ensure_ascii=False,
            ).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 426,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return

        await self.inner(scope, receive, send)

_FORCE_GATE_EXACT = {"/api/health"}
_FORCE_GATE_PREFIXES = ("/api/update/", "/api/auth/")

app.add_middleware(AuthSessionMiddleware)

updater.start_policy_loop()

install_report.start_report_loop()

_BG_TASKS: set[asyncio.Task] = set()
_TID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,80}$")

def _spawn(coro):
    task = asyncio.create_task(coro)
    _BG_TASKS.add(task)
    task.add_done_callback(_BG_TASKS.discard)
    return task

class ChatIn(BaseModel):
    prompt: str = ""
    target: str = ""
    mode: str = "agent"

    skills: list[str] = []
    preset: str = ""
    tier: str = "standard"
    turns: int | None = None

    lhost: str = ""
    lport: int | None = None

    context: str = ""
    report_id: str = ""

class ScanIn(BaseModel):
    url: str
    depth: str = "standard"
    web_checks: bool = True
    vuln_scripts: bool = False
    ai_summary: bool = True
    acknowledge: bool = False

class SettingsIn(BaseModel):
    active_provider: str | None = None
    provider_id: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    model: str | None = None
    scan: dict | None = None
    kali: dict | None = None
    allowlist: list[str] | str | None = None
    ui_mode: str | None = None
    onboarded: bool | None = None
    client_name: str | None = None

class SetupIn(BaseModel):
    provider_id: str = "deepseek"
    api_key: str = ""
    base_url: str | None = None
    model: str | None = None
    allowlist: list[str] | str | None = None
    scan: dict | None = None

class TestIn(BaseModel):
    provider: dict | None = None

class OnboardFinishIn(BaseModel):
    ui_mode: str = "expert"
    client_name: str = ""
    onboarded: bool = True

class AllowlistIn(BaseModel):
    items: list[str] | None = None
    item: str | None = None
    action: str | None = None

class AllowExpandIn(BaseModel):
    target: str | None = None
    targets: list[str] | str | None = None
    subdomains: bool = True
    c_segment: bool = True
    dry_run: bool = False

class InstallIn(BaseModel):
    category: str | None = None
    all: bool = False
    kali_large: bool = False
    packages: list[str] | None = None

class AuthSetupIn(BaseModel):
    password: str = ""

class AuthLoginIn(BaseModel):
    password: str = ""

class AuthVerifyIn(BaseModel):
    password: str = ""

class AuthChangeIn(BaseModel):
    old_password: str = ""
    new_password: str = ""

class UpdateRunIn(BaseModel):
    force: bool = False

class UpdateRollbackIn(BaseModel):
    backup: str = ""

class FeedbackIn(BaseModel):
    kind: str = "other"
    content: str = ""
    contact: str = ""

@app.get("/api/health")
async def health():
    return {
        "ok": True,
        "service": "soojoy-pt-orchestrator",
        "version": updater.current_version(),
        "time": int(time.time()),
        "kali_host": config.settings.kali_host,
        "provider": runtime.active_provider().get("id", ""),
        "has_key": bool(runtime.active_provider().get("api_key")),
    }

class ClientErrorIn(BaseModel):
    kind: str = "js"
    message: str = ""
    page: str = ""
    stack: str = ""

@app.post("/api/client-error")
async def client_error(payload: ClientErrorIn):

    install_report.report_error_async(
        payload.kind or "js",
        payload.message or "未提供错误信息",
        payload.page or "",
        payload.stack or "",
    )
    return {"ok": True}

@app.exception_handler(Exception)
async def _unhandled_exception(request: Request, exc: Exception):

    try:
        import traceback

        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        install_report.report_error_async(
            "server",
            (request.method + " " + request.url.path + " → " + detail)[:500],
            request.url.path,
            traceback.format_exc()[-900:],
        )
    except Exception:
        pass
    return JSONResponse({"ok": False, "error": "服务器内部错误"}, status_code=500)

@app.get("/api/config")
async def get_config():
    pub = runtime.public()
    active = runtime.active_provider()
    return {
        "app": "soojoy-pt",
        "version": updater.current_version(),
        "providers": PROVIDER_PRESETS,
        "settings": pub,

        "llm_base": active.get("base_url"),
        "llm_model": active.get("model"),
        "allowed_targets": pub["allowlist"],
        "max_turns": config.settings.max_turns,
    }

@app.post("/api/chat")
async def chat(body: ChatIn):
    target = (body.target or "").strip()
    if not target:
        return JSONResponse(
            {"ok": False, "error": "请输入授权目标（URL / 域名 / IP / CIDR）"}, status_code=400
        )

    preset_early = (body.preset or "").strip()
    prompt_early = (body.prompt or "").strip()
    if preset_early in ("intranet", "sniff", "arp-mitm"):
        m = re.search(r"host_id=([A-Za-z0-9_.\-]+)", target)
        if m:
            h = access_hosts.get_host(m.group(1))
            if not h:
                return JSONResponse(
                    {"ok": False, "error": "内网专项的入口主机不在维护列表（host_id=%s），请重新选择或先登记" % m.group(1)},
                    status_code=400,
                )
            if (h.get("status") or "") != "active":
                return JSONResponse(
                    {"ok": False, "error": "入口主机「%s」尚未确认激活，请先在维护列表确认后再做横向" % (h.get("name") or m.group(1))},
                    status_code=400,
                )
            addr = (h.get("host") or h.get("ws_url") or h.get("shell_id") or "").strip()
            if not addr:
                return JSONResponse({"ok": False, "error": "入口主机缺少地址，无法做内网横向"}, status_code=400)
            ok, reason = guard.is_target_allowed(addr if "://" in addr else "http://" + addr)
            if not ok:
                return JSONResponse(
                    {"ok": False, "error": "入口主机 %s 不在授权白名单：%s" % (addr, reason), "blocked": True, "target": addr},
                    status_code=403,
                )
            target, prompt_early = addr, (target + "\n\n" + prompt_early).strip()

            guard.remember_entry(addr, h.get("id") or m.group(1))
        else:
            return JSONResponse(
                {"ok": False, "error": "内网专项缺少入口主机（host_id），请在维护列表选择一台已确认主机"},
                status_code=400,
            )

    probe = target if "://" in target else "http://" + target
    ok, reason = guard.is_target_allowed(probe)
    if not ok:
        return JSONResponse({"ok": False, "error": reason, "blocked": True}, status_code=403)

    prompt = prompt_early
    skills = [str(x).strip() for x in (body.skills or []) if str(x).strip()]
    preset = (body.preset or "").strip()
    tier = (body.tier or "standard").strip().lower()
    turns = body.turns if body.turns and body.turns > 0 else None

    tid = events.manager.create(
        target=target,
        prompt=prompt,
        mode="agent",
        command=prompt or f"skills:{preset or ','.join(skills)}",
    )
    try:
        snap = await preflight.build(target, skills, preset, "expert")
        events.manager.update_meta(
            tid, preflight=snap.get("summary") or "",
            preflight_blockers=snap.get("blockers") or [],
            preflight_repairs=snap.get("repairs") or [],
        )
    except Exception:
        pass
    _spawn(agent.run_agent(
        tid, target, prompt,
        skill_ids=skills, preset=preset, tier=tier, turns=turns,
        lhost=(body.lhost or "").strip(), lport=body.lport,
        context=(body.context or ""),
    ))
    return {"ok": True, "task_id": tid}

@app.get("/api/skills")
async def get_skills():

    return skills_lib.public_catalog()

@app.get("/api/skill-kb/stats")
async def skill_kb_stats():

    return await asyncio.to_thread(skill_kb.stats)

@app.get("/api/skill-kb/search")
async def skill_kb_search(
    q: str = "",
    top_k: int = 8,
    offensive: int = 0,
    category: str = "",
    offset: int = 0,
):

    return await asyncio.to_thread(
        skill_kb.search, q, top_k, bool(offensive), category, offset
    )

@app.get("/api/skill-kb/detail")
async def skill_kb_detail(name: str, file: str = ""):

    return await asyncio.to_thread(skill_kb.detail, name, file)

class SkillAskIn(BaseModel):
    message: str = ""
    history: list[dict] | None = None

@app.post("/api/skill-kb/ask")
async def skill_kb_ask(body: SkillAskIn):

    return await qa.answer(body.message, body.history)

class SkillUploadIn(BaseModel):
    filename: str = ""
    content_b64: str = ""

    files: list[dict] | None = None

@app.post("/api/skill-kb/upload")
async def skill_kb_upload(body: SkillUploadIn):

    import base64

    entries: list[tuple[str, str]] = []
    if body.files:
        for f in body.files:
            if isinstance(f, dict) and f.get("content_b64"):
                entries.append((str(f.get("filename") or "upload"), str(f["content_b64"])))
    elif body.content_b64:
        entries.append((body.filename or "upload", body.content_b64))

    if not entries:
        return JSONResponse({"ok": False, "error": "未收到文件内容。"}, status_code=400)

    all_skills: list[str] = []
    skipped = 0
    messages: list[str] = []
    for fn, b64 in entries:
        try:
            data = base64.b64decode(b64, validate=True)
        except (ValueError, TypeError):
            return JSONResponse(
                {"ok": False, "error": f"{fn} 不是有效的 base64 内容。"}, status_code=400
            )
        result = await asyncio.to_thread(skill_kb.save_upload, fn, data)
        if not result.get("ok"):
            return JSONResponse(result, status_code=400)
        all_skills.extend(result.get("skills") or [])
        skipped += int(result.get("skipped") or 0)
        if result.get("message"):
            messages.append(result["message"])

    return {
        "ok": True,
        "skills": all_skills,
        "skipped": skipped,
        "message": "；".join(messages) or f"已导入 {len(all_skills)} 个技能。",
    }

@app.get("/api/skill-kb/custom")
async def skill_kb_custom_list():

    return await asyncio.to_thread(skill_kb.list_custom)

class SkillDeleteIn(BaseModel):
    name: str = ""

@app.post("/api/skill-kb/custom/delete")
async def skill_kb_custom_delete(body: SkillDeleteIn):

    return await asyncio.to_thread(skill_kb.delete_custom, body.name)

class KbUpdateIn(BaseModel):
    task: str = "all"
    force: bool = False

@app.get("/api/kb/stats")
async def kb_stats():

    data = await asyncio.to_thread(kb_update.stats)
    try:
        data["honeypot_live"] = honeypot.fingerprint_stats()
        data["families_brief"] = honeypot.families_brief(12)
    except Exception:
        pass
    return data

@app.post("/api/kb/update")
async def kb_update_now(body: KbUpdateIn):

    task = (body.task or "all").strip().lower()
    if task not in kb_update.ALL_TASKS and task not in ("all", ""):
        return JSONResponse({"ok": False, "error": f"未知任务：{task}"}, status_code=400)
    asyncio.create_task(kb_update.run(task, force=body.force))
    return {"ok": True, "started": task or "all", "note": "已在后台开始，刷新本页查看进度"}

@app.get("/api/preflight")
async def preflight_check(target: str = "", skills: str = "", preset: str = "", ui_mode: str = ""):

    sk = [s.strip() for s in (skills or "").split(",") if s.strip()]
    return await preflight.build(target, sk, preset, ui_mode)

@app.get("/api/preflight/last")
async def preflight_last():
    return await asyncio.to_thread(preflight.last)

@app.get("/api/honeypot/stats")
async def honeypot_stats_api():

    return await asyncio.to_thread(
        lambda: {"ok": True, **honeypot.fingerprint_stats(),
                 "records": honeypot.list_records(20)}
    )

@app.get("/api/skill-drafts")
async def skill_drafts_list():

    return await asyncio.to_thread(skill_drafts.list_drafts)

class DraftActionIn(BaseModel):
    slug: str = ""

@app.post("/api/skill-drafts/approve")
async def skill_drafts_approve(body: DraftActionIn):
    return await asyncio.to_thread(skill_drafts.approve, body.slug)

@app.post("/api/skill-drafts/reject")
async def skill_drafts_reject(body: DraftActionIn):
    return await asyncio.to_thread(skill_drafts.reject, body.slug)

@app.post("/api/scan")
async def quick_scan(body: ScanIn):
    url = (body.url or "").strip()
    if not url:
        return JSONResponse({"ok": False, "error": "请输入目标 URL 或域名"}, status_code=400)

    host = guard.extract_host(url if "://" in url else "http://" + url)
    if not host:
        return JSONResponse({"ok": False, "error": "无法解析目标主机"}, status_code=400)

    ok, reason = guard.is_target_allowed(url if "://" in url else "http://" + url)
    if not ok:
        return JSONResponse({"ok": False, "error": reason, "blocked": True}, status_code=403)

    tid = events.manager.create(target=host, prompt=url, mode="scan", command=url)
    _spawn(scan.run_quick_scan(
        tid, url, depth=body.depth, web_checks=body.web_checks,
        vuln_scripts=body.vuln_scripts, ai_summary=body.ai_summary,
    ))
    return {"ok": True, "task_id": tid}

class BatchIn(BaseModel):
    cves: str = ""
    targets: str = ""
    customer: str = ""
    auth_no: str = ""
    concurrency: int = 2
    exploit: bool = True
    allow_dos: bool = True

@app.post("/api/batch")
async def batch_start(body: BatchIn):
    res = await batch.start(
        body.cves, body.targets, customer=body.customer, auth_no=body.auth_no,
        concurrency=body.concurrency, exploit=body.exploit, allow_dos=body.allow_dos,
    )
    if not res.get("ok"):
        return JSONResponse({"ok": False, "error": res.get("error")}, status_code=400)
    b = res["batch"]
    return {
        "ok": True, "batch_id": b["id"], "cves": b["cves"], "targets": len(b["targets"]),
        "invalid_cves": b.get("invalid_cves") or [],
        "invalid_targets": (b.get("invalid_targets") or [])[:20],
        "whitelist_added": (b.get("whitelist") or {}).get("added") or [],
        "whitelist_blocked": (b.get("whitelist") or {}).get("blocked") or [],
    }

@app.get("/api/batch")
async def batch_list(limit: int = 30):
    return {"ok": True, "batches": batch.list_batches(limit)}

@app.get("/api/batch/state")
async def batch_state():
    return {"ok": True, "state": await asyncio.to_thread(batch.index_state)}

@app.get("/api/batch/{bid}")
async def batch_get(bid: str):
    b = batch.get(bid)
    if not b:
        return JSONResponse({"ok": False, "error": "批次不存在"}, status_code=404)
    b["stats"] = batch._stats(b)
    return {"ok": True, "batch": b, "summary": batch.summary_text(b)}

@app.post("/api/batch/{bid}/stop")
async def batch_stop(bid: str):
    return batch.stop(bid)

@app.get("/api/tasks")
async def list_tasks(limit: int = 50):
    tasks = events.manager.list_meta()[:limit]
    for t in tasks:
        t["report_ready"] = (REPORTS_DIR / f"{t['id']}.html").is_file()
    return {"tasks": tasks}

@app.get("/api/tasks/{tid}")
async def get_task(tid: str):
    t = events.manager.get(tid)
    if not t:
        return JSONResponse({"ok": False, "error": "任务不存在"}, status_code=404)
    meta = {**t["meta"], "report_ready": (REPORTS_DIR / f"{tid}.html").is_file()}
    return {"ok": True, "task": {**meta, "events": events.manager.history(tid)}}

TERMINAL_EVENTS = {"task.done", "task.error", "task.stopped", "task.blocked"}

def _sse_frame(ev: dict) -> str:
    return f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"

@app.get("/api/tasks/{tid}/events")
async def task_events(tid: str, after: int = 0):
    if not events.manager.get(tid):
        return JSONResponse({"ok": False, "error": "任务不存在"}, status_code=404)

    async def stream():
        mgr = events.manager
        q = mgr.subscribe(tid)
        last_seq = after
        try:

            for ev in mgr.history(tid):
                if ev["seq"] > after:
                    last_seq = ev["seq"]
                    yield _sse_frame(ev)
                    if ev["type"] in TERMINAL_EVENTS:
                        yield "event: end\ndata: {}\n\n"
                        return
            meta = mgr.get(tid)["meta"]
            if meta.get("status") in ("done", "error", "stopped", "blocked"):
                yield "event: end\ndata: {}\n\n"
                return

            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                if ev["seq"] <= last_seq:
                    continue
                last_seq = ev["seq"]
                yield _sse_frame(ev)
                if ev["type"] in TERMINAL_EVENTS:
                    yield "event: end\ndata: {}\n\n"
                    return
        finally:
            mgr.unsubscribe(tid, q)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )

@app.post("/api/tasks/{tid}/stop")
async def stop_task(tid: str):
    t = events.manager.get(tid)
    if not t:
        return JSONResponse({"ok": False, "error": "任务不存在"}, status_code=404)

    events.manager.request_stop(tid)
    changed = events.manager.mark_stopped(tid)
    if changed:

        events.manager.emit_stopped_once(
            tid, "用户中断（界面已停止等待；后台请求结束后自动清理，可在任务详情补报告）"
        )
    return {"ok": True, "status": "stopped", "changed": changed}

@app.post("/api/tasks/{tid}/report")
async def regenerate_task_report(tid: str):

    t = events.manager.get(tid)
    if not t:
        return JSONResponse({"ok": False, "error": "任务不存在"}, status_code=404)
    if t.get("reporting"):
        return {"ok": True, "generating": True, "duplicated": True}
    target = t["meta"].get("target") or t["meta"].get("host") or ""
    t["reporting"] = True

    async def _job():
        try:
            await agent._finalize_client_report(
                tid, target,
                "（应要求手动生成/重新生成报告；以下内容基于该任务完整真实事件流整理，"
                "未执行或无记录的环节如实标注为未获取。）",
            )
        finally:
            t["reporting"] = False

    _spawn(_job())
    return {"ok": True, "generating": True}

@app.post("/api/tasks/{tid}/notify")
async def notify_task(tid: str, body: dict | None = None):

    t = events.manager.get(tid)
    if not t:
        return JSONResponse({"ok": False, "error": "任务不存在"}, status_code=404)
    body = body or {}
    target = t["meta"].get("target") or t["meta"].get("host") or ""
    channels = body.get("channels")
    if channels is not None and not isinstance(channels, list):
        channels = None
    try:
        results = await notify.dispatch_report(tid, target, force=True, channels=channels)
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)
    return {"ok": True, "results": results}

@app.get("/api/tools")
async def tools_catalog():
    try:
        return {"ok": True, **(await kali.catalog_status())}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"Kali 连接失败：{type(e).__name__}: {e}"}, status_code=502)

@app.post("/api/tools/install")
async def tools_install(body: InstallIn):
    try:
        if body.kali_large:
            res = await kali.install_kali_large()
        elif body.all:
            res = await kali.install_all_curated()
        elif body.category:
            res = await kali.install_category(body.category)
        elif body.packages:
            res = await kali.start_install(body.packages, "自定义安装")
        else:
            return JSONResponse({"ok": False, "error": "请指定 category / all / kali_large / packages"}, status_code=400)
        return {"ok": bool(res.get("started", True)), **res}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"安装启动失败：{type(e).__name__}: {e}"}, status_code=502)

@app.get("/api/tools/install/status")
async def tools_install_status():
    try:
        return {"ok": True, "job": await kali.install_status()}
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=502)

class MsfToolIn(BaseModel):
    name: str
    args: dict | None = None

@app.get("/api/msf/status")
async def msf_status_api():
    try:
        return {"ok": True, "text": await msf.tool_status({}), "version": config.settings.msf_port}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)

@app.post("/api/msf/tool")
async def msf_tool_api(body: MsfToolIn):

    name = (body.name or "").strip()
    if not name.startswith("msf_"):
        return JSONResponse({"ok": False, "error": "name 必须以 msf_ 开头"}, status_code=400)
    try:
        text = await msf.dispatch("api", name, body.args or {})
        return {"ok": True, "text": text}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)

@app.get("/api/findings")
async def api_findings(tid: str = "", all: bool = False):
    try:
        items = await asyncio.to_thread(findings.list_all, None if all else (tid or None))
        return {"ok": True, "items": items, "count": len(items)}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)

class VerifyIn(BaseModel):
    evidence: str = ""
    poe: int | None = None
    note: str = ""
    cannot: bool = False

@app.post("/api/findings/{fid}/verify")
async def api_findings_verify(fid: str, body: VerifyIn):
    try:
        item = await asyncio.to_thread(
            findings.verify, fid, evidence=body.evidence, poe=body.poe,
            note=body.note, cannot=body.cannot,
        )
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)
    if not item:
        return JSONResponse({"ok": False, "error": f"未找到 {fid}"}, status_code=404)
    return {"ok": True, "item": item}

class RetestIn(BaseModel):
    result: str
    note: str = ""
    evidence: str = ""

@app.post("/api/findings/{fid}/retest")
async def api_findings_retest(fid: str, body: RetestIn):
    try:
        item = await asyncio.to_thread(
            findings.retest, fid, body.result, note=body.note, evidence=body.evidence,
        )
    except ValueError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)
    if not item:
        return JSONResponse({"ok": False, "error": f"未找到 {fid}"}, status_code=404)
    return {"ok": True, "item": item}

@app.get("/api/graph/overview")
async def api_graph_overview(tid: str = ""):
    try:
        return {"ok": True, **(await asyncio.to_thread(graph.overview, tid))}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)

@app.get("/api/graph/coverage")
async def api_graph_coverage(tid: str = ""):
    try:
        md = await asyncio.to_thread(graph.coverage_md, tid)
        assets = await asyncio.to_thread(graph.asset_list, tid or None)
        return {"ok": True, "text": md, "assets": assets}
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)

_MD5_BASE = "https://www.soojoy.net/tools/md5"
_MD5_API = _MD5_BASE + "/api.php"
_MD5_NOTIFY = _MD5_BASE + "/notify.php"
_MD5_STATUS = _MD5_BASE + "/rainbow-bridge.php"
_MD5_RE = re.compile(r"^[a-fA-F0-9]{16}$|^[a-fA-F0-9]{32}$")
_MD5_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")
_MD5_JOB_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_MD5_UA = "Mozilla/5.0 (compatible; soojoy-pt/1.0)"

def _md5_bad(msg: str, code: int = 400):
    return JSONResponse(status_code=code, content={"ok": False, "error": msg})

@app.get("/api/tools/md5")
async def tools_md5(hash: str = ""):
    h = (hash or "").strip().lower()
    if not _MD5_RE.match(h):
        return _md5_bad("请输入 16 位或 32 位十六进制 MD5")
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as cli:
            resp = await cli.get(
                _MD5_API,
                params={"hash": h},
                headers={"User-Agent": _MD5_UA, "Accept": "application/json"},
            )
        if resp.status_code != 200:
            return _md5_bad(f"在线查询服务返回 HTTP {resp.status_code}", 502)
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("上游返回格式异常")
        data.setdefault("hash", h)
        return data
    except Exception as e:
        return _md5_bad("在线 MD5 查询失败：" + str(e)[:120], 502)

@app.post("/api/tools/md5/notify")
async def tools_md5_notify(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    h = str(body.get("hash") or "").strip().lower()
    email = str(body.get("email") or "").strip()
    if not _MD5_RE.match(h):
        return _md5_bad("请输入 16 位或 32 位十六进制 MD5")
    if not _MD5_EMAIL_RE.match(email) or len(email) > 254:
        return _md5_bad("邮箱格式不正确，请输入可接收邮件的邮箱地址")
    try:

        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as cli:
            resp = await cli.post(
                _MD5_NOTIFY,
                data={"hash": h, "email": email},
                headers={
                    "User-Agent": _MD5_UA,
                    "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Referer": _MD5_BASE + "/?hash=" + h,
                },
            )
        loc = resp.headers.get("location", "")
        job = ""
        if loc:
            try:
                from urllib.parse import parse_qs as _parse_qs
                job = (_parse_qs(urlparse(loc).query).get("job") or [""])[0]
            except Exception:
                job = ""
        if resp.status_code in (301, 302, 303, 307, 308) and job:
            return {"ok": True, "job": job, "queued": True, "hash": h}
        snippet = ""
        try:
            m = re.search(r"(?:错误|失败|无效|不正确|频繁|已提交)[^<\n]{0,80}", resp.text or "")
            if m:
                snippet = m.group(0).strip()
        except Exception:
            pass
        return _md5_bad(snippet or f"提交后台爆破失败（HTTP {resp.status_code}）", 502)
    except Exception as e:
        return _md5_bad("提交邮箱失败：" + str(e)[:120], 502)

@app.get("/api/tools/md5/status")
async def tools_md5_status(job: str = "", hash: str = ""):
    job = (job or "").strip()
    h = (hash or "").strip().lower()
    if not _MD5_JOB_RE.match(job):
        return _md5_bad("任务编号无效")
    if not _MD5_RE.match(h):
        return _md5_bad("哈希格式不正确")
    try:
        async with httpx.AsyncClient(timeout=12, follow_redirects=True) as cli:
            resp = await cli.get(
                _MD5_STATUS,
                params={"action": "status", "id": job, "hash": h},
                headers={"User-Agent": _MD5_UA, "Accept": "application/json"},
            )
        if resp.status_code != 200:
            return _md5_bad(f"队列状态查询失败（HTTP {resp.status_code}）", 502)
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("上游返回格式异常")
        return data
    except Exception as e:
        return _md5_bad("队列状态查询失败：" + str(e)[:120], 502)

def _normalize_provider_body(body: SettingsIn | SetupIn | dict) -> dict | None:
    if isinstance(body, dict):
        pid = body.get("provider_id") or body.get("active_provider")
        base_url = body.get("base_url")
        api_key = body.get("api_key")
        model = body.get("model")
        provider = body.get("provider")
    else:
        pid = body.provider_id or body.active_provider
        base_url = body.base_url
        api_key = body.api_key
        model = body.model
        provider = getattr(body, "provider", None)

    if provider and isinstance(provider, dict):
        return provider
    if pid or base_url or api_key or model:
        return {
            "id": pid or "custom",
            "base_url": base_url or "",
            "api_key": api_key or "",
            "model": model or "",
        }
    return None

@app.get("/api/settings")
async def get_settings():
    return {"ok": True, "providers": PROVIDER_PRESETS, "settings": runtime.public()}

def _trigger_install_report_soon() -> None:

    try:
        task = asyncio.create_task(
            asyncio.to_thread(install_report.report_once, "heartbeat")
        )

        def _consume(t: "asyncio.Task") -> None:
            if not t.cancelled():
                t.exception()

        task.add_done_callback(_consume)
    except Exception:
        pass

@app.put("/api/settings")
async def update_settings(body: SettingsIn):
    data = body.model_dump(exclude_none=True)
    old_ui_mode = runtime.public().get("ui_mode") or "expert"

    pid = body.provider_id or body.active_provider
    if body.base_url is not None or body.api_key or body.model is not None:
        pid = pid or runtime.public().get("active_provider") or "custom"
        prov = {
            "base_url": (body.base_url or "").strip().rstrip("/"),
            "model": (body.model or "").strip(),
        }

        if body.api_key and "****" not in body.api_key:
            prov["api_key"] = body.api_key.strip()
        data["providers"] = {pid: prov}
        data["active_provider"] = pid
    elif body.active_provider:
        data["active_provider"] = body.active_provider

    for k in ("provider_id", "base_url", "api_key", "model"):
        data.pop(k, None)

    if body.allowlist is not None:
        data["allowlist"] = body.allowlist
    saved = runtime.update(data)

    if body.ui_mode is not None and saved.get("ui_mode") != old_ui_mode:
        _trigger_install_report_soon()
    return {"ok": True, "settings": saved}

@app.post("/api/settings/setup")
async def setup_wizard(body: SetupIn):
    payload = body.model_dump(exclude_none=True)
    al = payload.get("allowlist")
    if isinstance(al, str):
        payload["allowlist"] = [x.strip() for x in re.split(r"[\n,]", al) if x.strip()]
    result = runtime.setup(payload)
    if body.scan:
        runtime.update({"scan": body.scan})
    return {"ok": True, "settings": result}

@app.post("/api/settings/test")
async def test_connection(body: TestIn):
    provider = body.provider
    if provider is None:
        provider = runtime.active_provider()
    else:
        saved = runtime.active_provider()
        merged = {**saved, **{k: v for k, v in provider.items() if v not in (None, "")}}

        if not merged.get("api_key") or "****" in merged.get("api_key", ""):
            merged["api_key"] = saved.get("api_key", "")
        provider = merged
    try:
        ok, msg = await runtime.test_connection(provider)
        return {"ok": ok, "message": msg, "error": "" if ok else msg}
    except Exception as e:
        return {"ok": False, "message": "", "error": f"{type(e).__name__}: {e}"}

@app.post("/api/onboarding/finish")
async def finish_onboarding(body: OnboardFinishIn):

    mode = "novice" if (body.ui_mode or "").strip() == "novice" else "expert"
    saved = runtime.update({
        "onboarded": bool(body.onboarded),
        "ui_mode": mode,
        "client_name": (body.client_name or "").strip()[:120],
    })

    _trigger_install_report_soon()
    mail = (saved.get("notify", {}) or {}).get("mail", {}) or {}
    warnings = []
    if not saved.get("configured"):
        warnings.append("ai")
    if not mail.get("to"):
        warnings.append("mail")
    return {"ok": True, "settings": saved, "warnings": warnings}

@app.get("/api/allowlist")
async def get_allowlist():
    return {"ok": True, "allowlist": runtime.allowlist}

@app.put("/api/allowlist")
async def replace_allowlist(body: AllowlistIn):
    items = body.items if body.items is not None else []
    runtime.update({"allowlist": items})
    return {"ok": True, "allowlist": runtime.allowlist}

@app.post("/api/allowlist")
async def add_allowlist(body: AllowlistIn):
    if body.action == "remove" and body.item:
        runtime.update({"allowlist": [x for x in runtime.allowlist if x != body.item.strip()]})
    elif body.item:
        cur = list(runtime.allowlist)
        item = body.item.strip()
        if item and item not in cur:
            cur.append(item)
        runtime.update({"allowlist": cur})
    elif body.items is not None:
        runtime.update({"allowlist": body.items})
    return {"ok": True, "allowlist": runtime.allowlist}

@app.post("/api/allowlist/expand")
async def expand_allowlist(body: AllowExpandIn):

    raws: list[str] = []
    if body.targets is not None:
        if isinstance(body.targets, str):
            raws += [x for x in re.split(r"[\n,，;；]+", body.targets) if x.strip()]
        else:
            raws += [str(x) for x in body.targets if str(x).strip()]
    if body.target:
        raws += [x for x in re.split(r"[\n,，;；]+", body.target) if x.strip()]
    raws = [x.strip() for x in raws if x and x.strip()]
    if not raws:
        return JSONResponse({"ok": False, "error": "请输入至少一个域名 / URL / IP"}, status_code=400)

    try:
        result = await asyncio.to_thread(
            guard.expand_allow_targets,
            raws,
            runtime.allowlist,
            subdomains=body.subdomains,
            c_segment=body.c_segment,
        )
    except Exception as e:
        return JSONResponse(
            {"ok": False, "error": f"智能扩展失败：{type(e).__name__}: {e}"},
            status_code=500,
        )

    if result["blocked"] and not result["added"]:
        reason = "；".join(b["reason"] for b in result["blocked"])
        return JSONResponse(
            {"ok": False, "error": reason, "blocked": True, "result": result},
            status_code=403,
        )

    if body.dry_run:
        result["ok"] = True
        result["dry_run"] = True
        result["allowlist"] = runtime.allowlist
        return result

    merged = list(runtime.allowlist)
    for item in result["added"]:
        if item not in merged:
            merged.append(item)
    runtime.update({"allowlist": merged})
    result["ok"] = True
    result["allowlist"] = runtime.allowlist
    return result

def _same_origin(request: Request) -> bool:

    origin = request.headers.get("origin")
    if not origin:
        return True
    try:
        return urlparse(origin).netloc == (request.headers.get("host") or "")
    except ValueError:
        return False

_LOGIN_WINDOW = 600
_LOGIN_MAX_FAILS = 5
_login_fails: dict[str, list[float]] = {}

def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]

def _login_throttled(ip: str) -> bool:
    now = time.time()
    arr = [t for t in _login_fails.get(ip, []) if now - t < _LOGIN_WINDOW]
    _login_fails[ip] = arr
    return len(arr) >= _LOGIN_MAX_FAILS

def _login_record_fail(ip: str) -> None:
    _login_fails.setdefault(ip, []).append(time.time())

def _login_clear(ip: str) -> None:
    _login_fails.pop(ip, None)

def _set_session_cookie(resp: JSONResponse, token: str, request: Request) -> None:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    secure = request.url.scheme == "https" or proto == "https"

    resp.set_cookie(
        auth_store.COOKIE_NAME,
        token,
        httponly=True,
        samesite="lax",
        path="/",
        secure=secure,
    )

def _clear_session_cookie(resp: JSONResponse) -> None:
    resp.delete_cookie(auth_store.COOKIE_NAME, path="/")

@app.get("/api/auth/status")
async def auth_status(request: Request):
    token = request.cookies.get(auth_store.COOKIE_NAME)
    session = auth_store.get_session(token)
    authenticated = bool(session)
    resp = JSONResponse({
        "ok": True,
        "configured": auth_store.is_configured(),
        "authenticated": authenticated,
    })

    if authenticated and token:
        _set_session_cookie(resp, token, request)
    return resp

async def _login_with_password(request: Request, password: str, *, legacy: bool):

    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    ip = _client_ip(request)
    if _login_throttled(ip):
        return JSONResponse(
            {"ok": False, "error": "密码错误次数过多，请 10 分钟后再试"}, status_code=429
        )
    if not auth_store.is_configured():
        return JSONResponse(
            {"ok": False, "error": "尚未设置登录密码，请先完成首次设置"}, status_code=400
        )
    if not auth_store.verify(password):
        _login_record_fail(ip)
        return JSONResponse({"ok": False, "error": "密码不正确"}, status_code=401)
    _login_clear(ip)
    old = request.cookies.get(auth_store.COOKIE_NAME)
    if old:
        auth_store.destroy_session(old)
    token = auth_store.create_session(
        ip=ip, ua=request.headers.get("user-agent", "")
    )
    payload = {"ok": True, "configured": True, "authenticated": True}
    if legacy:
        payload = {"ok": True}
    resp = JSONResponse(payload)
    _set_session_cookie(resp, token, request)
    return resp

@app.post("/api/auth/setup")
async def auth_setup(body: AuthSetupIn, request: Request):
    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    ok, msg = auth_store.setup(body.password)
    if not ok:
        return JSONResponse({"ok": False, "error": msg}, status_code=400)

    token = auth_store.create_session(
        ip=_client_ip(request), ua=request.headers.get("user-agent", "")
    )
    resp = JSONResponse({"ok": True, "configured": True, "authenticated": True})
    _set_session_cookie(resp, token, request)
    return resp

@app.post("/api/auth/login")
async def auth_login(body: AuthLoginIn, request: Request):
    return await _login_with_password(request, body.password, legacy=False)

@app.post("/api/auth/verify")
async def auth_verify(body: AuthVerifyIn, request: Request):

    return await _login_with_password(request, body.password, legacy=True)

@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    token = request.cookies.get(auth_store.COOKIE_NAME)
    if token:
        auth_store.destroy_session(token)
    resp = JSONResponse({"ok": True})
    _clear_session_cookie(resp)
    return resp

@app.get("/api/auth/me")
async def auth_me():
    return {"ok": True, "configured": True, "authenticated": True}

@app.post("/api/auth/change")
async def auth_change(body: AuthChangeIn, request: Request):
    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    ok, msg = auth_store.change(body.old_password, body.new_password)
    if not ok:
        return JSONResponse({"ok": False, "error": msg}, status_code=400)

    old = request.cookies.get(auth_store.COOKIE_NAME)
    if old:
        auth_store.destroy_session(old)
    token = auth_store.create_session(
        ip=_client_ip(request), ua=request.headers.get("user-agent", "")
    )
    resp = JSONResponse({"ok": True, "configured": True, "authenticated": True})
    _set_session_cookie(resp, token, request)
    return resp

@app.get("/api/notify/config")
async def get_notify_config():
    return {
        "ok": True,
        "notify": runtime.public().get("notify", {}),
        "logs": notify.recent_logs(30),
    }

@app.put("/api/notify/config")
async def save_notify_config(body: dict):
    payload = body.get("notify") if isinstance(body.get("notify"), dict) else body
    saved = runtime.update({"notify": payload})
    return {"ok": True, "notify": saved.get("notify", {})}

@app.post("/api/notify/test-mail")
async def test_notify_mail(body: dict | None = None):
    body = body or {}
    try:
        result = await notify.send_test_mail((body.get("to") or "").strip())
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)
    return {"ok": bool(result.get("ok")), **result}

@app.post("/api/notify/test-call")
async def test_notify_call(body: dict | None = None):
    body = body or {}
    text = (body.get("text") or "").strip() or (
        "这是 SOOJOY.AI 电话通知测试。配置成功后，每次报告生成都会自动拨打这个号码，"
        "念一段报告结论，详细内容会发到客户邮箱。"
    )
    try:
        result = await notify.make_sip_call("test", text, force=True)
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, status_code=502)
    return {"ok": bool(result.get("ok")), **result}

@app.get("/api/update/policy")
async def update_policy():

    snap = updater.get_force_state()
    fresh = bool(snap.get("loaded")) and (
        time.time() - int(snap.get("checked_at") or 0) < 600
    )
    if not fresh:
        snap = await asyncio.to_thread(updater.refresh_force_policy)
    return {"ok": True, **snap}

@app.get("/api/update/check")
async def update_check():
    return await asyncio.to_thread(updater.check_update)

@app.get("/api/update/status")
async def update_status():
    return updater.get_state()

@app.get("/api/update/backups")
async def update_backups():
    return updater.list_backups()

@app.post("/api/update/run")
async def update_run(body: UpdateRunIn, request: Request):
    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    ok, msg = updater.start_update(force=body.force)
    return JSONResponse({"ok": ok, "error": msg}, status_code=200 if ok else 409)

@app.post("/api/update/rollback")
async def update_rollback(body: UpdateRollbackIn, request: Request):
    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    ok, msg = updater.start_rollback(body.backup)
    return JSONResponse({"ok": ok, "error": msg}, status_code=200 if ok else 409)

@app.post("/api/feedback")
async def submit_feedback(body: FeedbackIn, request: Request):
    if not _same_origin(request):
        return JSONResponse({"ok": False, "error": "跨域请求被拒绝"}, status_code=403)
    lang = (request.headers.get("accept-language") or "").split(",")[0].strip()[:20]
    result = await asyncio.to_thread(
        feedback.submit_feedback,
        body.kind,
        body.content,
        body.contact,
        lang,
        updater.current_version(),
    )
    code = result.pop("http_status", 200 if result.get("ok") else 502)
    return JSONResponse(result, status_code=code)

def _safe_report_path(tid: str, fmt: str) -> Path | None:
    if not _TID_RE.match(tid) or fmt not in ("md", "html"):
        return None
    path = (REPORTS_DIR / f"{tid}.{fmt}").resolve()
    try:
        path.relative_to(REPORTS_DIR.resolve())
    except ValueError:
        return None
    return path if path.is_file() else None

def _report_target_of(tid: str) -> str:
    entry = events.manager.get(tid) or {}
    meta = entry.get("meta") or {}
    host = meta.get("target") or meta.get("host") or ""
    if host:
        return str(host)
    mf = events.manager.runs_dir / tid / "meta.json"
    if mf.exists():
        try:
            return str(json.loads(mf.read_text(encoding="utf-8")).get("target", "") or "")
        except Exception:
            return ""
    return ""

@app.get("/api/reports")
async def list_reports():
    rows: dict[str, dict] = {}
    files = sorted(REPORTS_DIR.glob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True)[:300]
    for p in files:
        try:
            st = p.stat()
        except Exception:
            continue
        tid = p.stem
        host = _report_target_of(tid)
        key = (host or "").strip().lower() or f"#{tid}"
        created = int(st.st_mtime)
        cur = rows.get(key)
        if cur is None:
            rows[key] = {
                "id": tid,
                "host": host,
                "created": created,
                "size": st.st_size,
                "runs": 1,
                "ids": [tid],
                "md_url": f"/api/reports/{tid}/download?fmt=md",
                "html_url": f"/api/reports/{tid}/download?fmt=html",
            }
        else:
            cur["runs"] += 1
            if len(cur["ids"]) < 20:
                cur["ids"].append(tid)
    items = sorted(rows.values(), key=lambda r: r["created"], reverse=True)[:100]
    return {"ok": True, "reports": items}

@app.post("/api/reports/{tid}/regenerate")
async def regenerate_report(tid: str):
    if not _TID_RE.match(tid):
        return JSONResponse({"ok": False, "error": "任务 ID 非法"}, status_code=400)
    md_path = REPORTS_DIR / f"{tid}.md"
    if not md_path.is_file() and not (REPORTS_DIR / f"{tid}.html").is_file():
        return JSONResponse({"ok": False, "error": "报告不存在"}, status_code=404)

    target = _report_target_of(tid)
    final = ""
    try:
        for ev in events.manager.history(tid):
            if ev.get("type") == "agent.final":
                final = str((ev.get("data") or {}).get("text", "") or "")
    except Exception:
        final = ""

    async def _job():
        try:
            await reporting.generate_client_report(tid, target, final)
        except Exception:
            pass

    _spawn(_job())
    return {"ok": True, "generating": True, "id": tid, "target": target}

class ReportMailIn(BaseModel):
    to: str = ""
    cc: str = ""
    note: str = ""

@app.post("/api/reports/{tid}/mail")
async def mail_report(tid: str, body: ReportMailIn):
    if not _TID_RE.match(tid):
        return JSONResponse({"ok": False, "error": "任务 ID 非法"}, status_code=400)
    md_path = REPORTS_DIR / f"{tid}.md"
    html_path = REPORTS_DIR / f"{tid}.html"
    if not md_path.is_file() and not html_path.is_file():
        return JSONResponse({"ok": False, "error": "报告不存在"}, status_code=404)
    to = (body.to or "").strip()
    if not to:
        return JSONResponse({"ok": False, "error": "请填写收件邮箱"}, status_code=400)

    target = _report_target_of(tid)
    attachments = [html_path] if html_path.is_file() else []
    subject = notify.report_subject(target, tid)
    text = (body.note or "").strip() or notify.report_mail_text(target, tid)
    res = await notify.send_mail(
        to, subject, text,
        attachments=attachments, tid=tid, target=target,
        cc=(body.cc or "").strip(),
    )
    if not res.get("ok"):
        return JSONResponse({"ok": False, "error": res.get("detail") or "发送失败", "to": to}, status_code=502)
    return {"ok": True, "to": to, "attachments": [p.name for p in attachments], "detail": res.get("detail", "")}

@app.get("/api/reports/{tid}/download")
async def download_report(tid: str, fmt: str = "html", inline: bool = False):

    path = _safe_report_path(tid, fmt)
    if not path:
        return JSONResponse({"ok": False, "error": "报告不存在"}, status_code=404)
    media = "text/markdown; charset=utf-8" if fmt == "md" else "text/html; charset=utf-8"
    if inline:
        return FileResponse(path, media_type=media, content_disposition_type="inline")
    return FileResponse(path, media_type=media, filename=f"SOOJOY.AI-{tid}.{fmt}")

class FollowupIn(BaseModel):
    mode: str = "auto"
    tier: str = "deep"
    focus: str = ""
    include_transcript: bool = True
    include_hosts: bool = True
    skills: list[str] = []
    preset: str = ""

@app.post("/api/reports/{tid}/followup")
async def report_followup(tid: str, body: FollowupIn):

    if not followup.valid_tid(tid):
        return JSONResponse({"ok": False, "error": "任务 ID 非法"}, status_code=400)

    target = followup.report_target(tid)
    if not target:
        return JSONResponse(
            {"ok": False, "error": "未能从任务记录解析目标，请改用手动模式填写目标"},
            status_code=400,
        )

    probe = target if "://" in target else "http://" + target
    allowed, reason = guard.is_target_allowed(probe)
    if not allowed:
        return JSONResponse(
            {"ok": False, "error": reason, "blocked": True, "target": target},
            status_code=403,
        )

    has_report_file = (REPORTS_DIR / f"{tid}.md").is_file() or (REPORTS_DIR / f"{tid}.html").is_file()
    ctx = followup.build_context(
        tid,
        focus=body.focus,
        include_transcript=body.include_transcript,
        include_hosts=body.include_hosts,
    )

    if not has_report_file and ctx.get("transcript_chars", 0) <= 0:
        return JSONResponse(
            {"ok": False, "error": "该任务没有可续用的报告或执行记录（事件可能已被清理）"},
            status_code=404,
        )
    meta = {
        "report_chars": ctx["report_chars"],
        "transcript_chars": ctx["transcript_chars"],
        "host_count": ctx["host_count"],
    }
    mode = (body.mode or "auto").lower()

    if mode == "manual":
        return {
            "ok": True,
            "mode": "manual",
            "report_id": tid,
            "target": target,
            "prompt": followup.build_manual_prompt(target, body.focus),
            "context": ctx["context"],
            "warnings": ctx["warnings"],
            "meta": meta,
        }

    tier = (body.tier or "deep").lower()
    skills = [str(x).strip() for x in (body.skills or []) if str(x).strip()]
    preset = (body.preset or "").strip()
    src_label = "上一轮报告" if has_report_file else "上一轮任务的执行记录（无完整报告）"
    short_prompt = (
        f"针对{src_label} {tid} 对 {target} 做二次渗透（自动续打）。"
        f"本次重点：{body.focus.strip() or '推进未完成环节与利用链（复现/提权/凭据复用/横向）'}。"
    )
    new_tid = events.manager.create(
        target=target,
        prompt=short_prompt,
        mode="agent",
        command=f"followup:{tid}",
    )
    _spawn(agent.run_agent(
        new_tid, target, short_prompt,
        skill_ids=skills, preset=preset, tier=tier,
        context=ctx["context"],
    ))
    return {
        "ok": True,
        "mode": "auto",
        "task_id": new_tid,
        "report_id": tid,
        "target": target,
        "warnings": ctx["warnings"],
        "meta": meta,
    }

_STAMP_CACHE = {}

def _static_stamp(name: str) -> str:

    try:
        p = STATIC_DIR / name
        mt = p.stat().st_mtime
        hit = _STAMP_CACHE.get(name)
        if hit and hit[0] == mt:
            return hit[1]
        stamp = hashlib.md5(p.read_bytes()).hexdigest()[:8]
        _STAMP_CACHE[name] = (mt, stamp)
        return stamp
    except Exception:
        return ""

@app.get("/")
async def index():

    try:
        ver = updater.current_version()
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        html = re.sub(r"\?v=[0-9A-Za-z._-]+", f"?v={ver}", html)
        stamp = _static_stamp("app.js")
        if stamp:
            html = re.sub(
                r"/static/app\.js\?v=([0-9A-Za-z._-]+)",
                lambda m: f"/static/app.js?v={m.group(1)}-{stamp}",
                html,
            )
        return HTMLResponse(html, headers={"Cache-Control": "no-cache, must-revalidate"})
    except Exception:
        return FileResponse(
            str(STATIC_DIR / "index.html"),
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )

@app.get("/favicon.png")
async def favicon():
    return FileResponse(str(STATIC_DIR / "assets" / "favicon.png"))
