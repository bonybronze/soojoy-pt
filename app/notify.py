from __future__ import annotations

import asyncio
import base64
import html
import json
import os
import re
import shlex
import shutil
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import events
from .runtime_settings import DEFAULT_NOTIFY, DATA_DIR, REPORTS_DIR, runtime

TTS_URL = "https://openspeech.bytedance.com/api/v1/tts"
DEFAULT_TTS_APPID = "4306861243"
DEFAULT_TTS_VOICE = "S_H5x8IrWj2"
DEFAULT_TTS_CLUSTER = "volcano_icl"
DRIVER_SRC = Path(__file__).resolve().parent / "sip_driver.py"
NOTIFY_DIR = DATA_DIR / "notify"
NOTIFY_DIR.mkdir(parents=True, exist_ok=True)
DRIVER_DST = NOTIFY_DIR / "sip_driver.py"
LOG_PATH = NOTIFY_DIR / "notify-log.jsonl"

SITE_MAIL_TOKEN = "aa881005df538205146aa2f8f4547860ad1aae9b365aac13"
SITE_MAIL_URL = os.getenv("SITE_MAIL_URL") or "https://www.soojoy.net/admin/pt-mail-send.php"

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
CN_TZ = timezone(timedelta(hours=8))

MAIL_FROM_NAME = "SOOJOY.AI 渗透测试报告"
MAIL_SUBJECT_PREFIX = "【SOOJOY.AI 渗透测试报告】"

def mail_config() -> dict:
    saved = (runtime.get().get("notify") or {}).get("mail") or {}
    m = {**DEFAULT_NOTIFY["mail"], **saved}
    m["site_mail_url"] = (os.getenv("SITE_MAIL_URL") or SITE_MAIL_URL).strip()
    m["site_mail_token"] = (os.getenv("SITE_MAIL_TOKEN") or SITE_MAIL_TOKEN).strip()
    return m

def call_config() -> dict:
    saved = (runtime.get().get("notify") or {}).get("call") or {}
    c = {**DEFAULT_NOTIFY["call"], **saved}
    c["tts_appid"] = os.getenv("SITE_TTS_APPID") or DEFAULT_TTS_APPID
    c["tts_token"] = os.getenv("SITE_TTS_TOKEN", "")
    c["tts_voice"] = c.get("tts_voice") or os.getenv("SITE_TTS_VOICE") or DEFAULT_TTS_VOICE
    c["tts_cluster"] = c.get("tts_cluster") or DEFAULT_TTS_CLUSTER
    try:
        c["sip_port"] = int(c.get("sip_port") or 5060)
    except (TypeError, ValueError):
        c["sip_port"] = 5060
    try:
        c["call_timeout"] = int(c.get("call_timeout") or 75)
    except (TypeError, ValueError):
        c["call_timeout"] = 75
    return c

def auto_enabled() -> bool:
    return bool((runtime.get().get("notify") or {}).get("auto_on_report", True))

def log_notify(rec: dict) -> dict:
    rec = {"ts": time.time(), **rec}
    try:
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass
    return rec

def recent_logs(limit: int = 30) -> list[dict]:
    if not LOG_PATH.exists():
        return []
    try:
        lines = LOG_PATH.read_text(encoding="utf-8").splitlines()[-limit:]
    except Exception:
        return []
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except Exception:
            continue
    return list(reversed(out))

def _emit(tid: str, etype: str, data: dict) -> None:
    if tid:
        try:
            events.manager.emit(tid, etype, data)
        except Exception:
            pass

def _meta_notify(tid: str) -> dict:
    if not tid:
        return {}
    t = events.manager.get(tid)
    return ((t or {}).get("meta") or {}).get("notify") or {}

def _save_meta_notify(tid: str, part: dict) -> None:
    if not tid:
        return
    cur = dict(_meta_notify(tid))
    cur.update(part)
    events.manager.update_meta(tid, notify=cur)

def _md_to_html(md: str) -> str:
    body = html.escape(md or "").replace("\r\n", "\n")
    body = re.sub(r"\n{2,}", "\n\n", body)
    body = body.replace("\n", "<br>")
    return (
        '<div style="max-width:760px;margin:0 auto;font-family:-apple-system,\'Microsoft YaHei\',sans-serif;'
        'color:#1f2933;font-size:14px;line-height:1.8">'
        f'<pre style="white-space:pre-wrap;word-break:break-word;font-family:inherit;margin:0">{body}</pre>'
        "</div>"
    )

def _report_payload(text: str, attachments: list[Path] | None, archive_md: Path | None = None) -> dict:

    payload: dict = {"body": (text or "")[:60000]}
    for p in attachments or []:
        try:
            if not p.is_file():
                continue
            suf = p.suffix.lower()
            if suf == ".md":
                payload["report_md"] = p.read_text(encoding="utf-8", errors="replace")[:524288]
            elif suf in (".html", ".htm"):
                payload["report_html"] = p.read_text(encoding="utf-8", errors="replace")[:524288]
        except Exception:
            continue
    if archive_md is not None:
        try:
            if archive_md.is_file():
                payload["report_md_archive"] = archive_md.read_text(encoding="utf-8", errors="replace")[:524288]
        except Exception:
            pass
    return payload

async def _post_site_mail(payload: dict) -> dict:

    m = mail_config()
    url = (m.get("site_mail_url") or "").strip()
    token = (m.get("site_mail_token") or "").strip()
    if not url.startswith("https://"):
        return {"ok": False, "detail": "站点发信接口地址不可用"}
    if not token:
        return {"ok": False, "detail": "站点发信令牌缺失"}
    try:
        async with httpx.AsyncClient(timeout=90) as cli:
            r = await cli.post(
                url,
                headers={"X-PT-Token": token, "Content-Type": "application/json"},
                json=payload,
            )
        try:
            data = r.json()
        except Exception:
            data = {}
        ok = bool(r.status_code == 200 and data.get("ok"))
        detail = str(data.get("detail") or data.get("error") or f"HTTP {r.status_code}")[:300]
        return {"ok": ok, "status": r.status_code, "detail": detail, "id": data.get("id", "")}
    except Exception as e:
        return {"ok": False, "detail": f"{type(e).__name__}: {e}"[:300]}

async def send_mail(to: str, subject: str, text: str, *,
                   attachments: list[Path] | None = None,
                   tid: str = "", channel: str = "mail",
                   target: str = "", cc: str = "") -> dict:
    m = mail_config()
    to = (to or "").strip()
    if not _EMAIL_RE.match(to):
        return {"ok": False, "skipped": "no_recipient", "detail": "收件邮箱格式不正确或未填写"}

    att_list = [p for p in (attachments or []) if p.is_file()]
    att_names = [p.name for p in att_list]
    cc_val = (cc or m.get("cc", "") or "").strip()
    payload = {
        "to": to,
        "cc": cc_val,
        "subject": subject,
        "tid": tid,
        "target": target,
        **_report_payload(text, att_list, (REPORTS_DIR / f"{tid}.md") if tid else None),
    }

    _emit(tid, "notify.mail", {"status": "sending", "to": to})
    r = await _post_site_mail(payload)
    ok = bool(r.get("ok"))
    detail = ("站点已发送" if ok else "") or r.get("detail", "")
    rec = log_notify({
        "channel": channel, "tid": tid, "target": target, "to": to,
        "cc": m.get("cc", ""), "subject": subject, "ok": ok,
        "detail": detail, "attachments": att_names, "via": "site",
    })
    if not ok:
        _emit(tid, "notify.mail", {"status": "failed", "to": to, "detail": detail})
        return {"ok": False, "detail": detail, "via": "site"}

    _emit(tid, "notify.mail", {"status": "sent", "to": to, "subject": subject, "ts": rec["ts"]})
    return {"ok": True, "to": to, "ts": rec["ts"], "via": "site", "detail": detail}

def report_subject(target: str, tid: str) -> str:

    ts = datetime.now(CN_TZ).strftime("%m-%d %H:%M")
    tail = (tid.split("-")[-1] if tid else "")[:6]
    tag = "#" + (tail or "------")
    return f"渗透测试报告：{target or '授权目标'} · {tag} {ts}"

def report_mail_text(target: str, tid: str) -> str:

    ts = datetime.now(CN_TZ).strftime("%Y-%m-%d %H:%M")
    return (
        f"目标：{target or '授权目标'}\n"
        f"任务：{tid or '未记录'} · {ts}\n\n"
        "报告内容：漏洞清单、危害说明、复现 PoC、获取到的凭据与反弹 Shell 复现方式，以及修复建议。\n"
        "附件：报告 HTML 一份（可直接双击打开查看）。\n\n"
        "说明：本报告由 SOOJOY.AI 渗透测试控制台在授权范围内自动生成，只覆盖探测与验证到的风险，"
        "不代表目标不存在其他问题；报告含明文凭据，请勿公开转发。\n\n"
        "如果这份报告对你有帮助，欢迎打赏支持：https://www.soojoy.net/s/\n\n"
        "—— SOOJOY.AI\n"
    )

async def send_report_mail(tid: str, target: str, *, force: bool = False,
                          to_override: str = "") -> dict:
    m = mail_config()
    to = (to_override or m.get("to") or "").strip()
    if not to:
        detail = "尚未保存客户邮箱，请在左侧「邮件通知」填写收件邮箱"
        log_notify({"channel": "mail", "tid": tid, "ok": False, "skipped": "no_recipient", "detail": detail})
        _emit(tid, "notify.skipped", {"channel": "mail", "reason": "no_recipient", "message": detail})
        return {"ok": False, "skipped": "no_recipient", "detail": detail}

    if not force and (_meta_notify(tid).get("mail") or {}).get("ok"):
        return {"ok": True, "skipped": "already_sent"}

    subject = report_subject(target, tid)
    text = report_mail_text(target, tid)
    attachments = []
    if m.get("attach_html", True):
        p = REPORTS_DIR / f"{tid}.html"
        if p.is_file():
            attachments.append(p)

    result = await send_mail(to, subject, text, attachments=attachments, tid=tid, target=target)
    _save_meta_notify(tid, {"mail": {"ts": time.time(), **result}})
    return result

async def send_test_mail(to: str = "") -> dict:
    m = mail_config()
    to = (to or m.get("to") or "").strip()
    return await send_mail(
        to,
        "【SOOJOY.AI】邮件通知测试",
        "这是一封来自 SOOJOY.AI 渗透控制台的测试邮件。\n\n"
        "收到本邮件说明客户报告自动发信已配置成功；报告生成时会把 HTML 报告作为附件发送到该邮箱。",
        tid="",
    )

async def synthesize_tts(text: str, out_path: Path) -> None:
    c = call_config()
    if not c.get("tts_token"):
        raise RuntimeError("未配置站点 TTS token（SITE_TTS_TOKEN）")
    payload = {
        "app": {"appid": c["tts_appid"], "token": c["tts_token"], "cluster": c["tts_cluster"]},
        "user": {"uid": "soojoy-pt"},
        "audio": {"voice_type": c["tts_voice"], "encoding": "wav",
                  "speed_ratio": 1.0, "rate": 24000},
        "request": {"reqid": str(uuid.uuid4()), "text": text, "operation": "query"},
    }
    async with httpx.AsyncClient(timeout=60) as cli:
        r = await cli.post(
            TTS_URL,
            headers={"Authorization": f"Bearer;{c['tts_token']}",
                     "Content-Type": "application/json"},
            json=payload,
        )
        data = r.json()
    if data.get("code") != 3000:
        raise RuntimeError(f"TTS 返回 code={data.get('code')} message={data.get('message')}")
    out_path.write_bytes(base64.b64decode(data["data"]))

def build_speak_text(target: str) -> str:
    c = call_config()
    custom = (c.get("speak_text") or "").strip()
    if custom:
        text = custom.replace("{target}", target or "授权目标")
    else:
        text = (
            f"客户您好，{target or '本次渗透测试'}的报告已经生成，"
            "里面有漏洞复现、凭据和修复建议，邮件也发到您邮箱了，细节请看邮件。"
        )

    if len(text) > 170:
        text = text[:168] + "。"
    return text

async def make_sip_call(tid: str, text: str, *, force: bool = False) -> dict:
    c = call_config()
    missing = []
    if not c.get("sip_host"):
        missing.append("SIP 服务器地址")
    if not c.get("sip_user") and not c.get("caller_id"):
        missing.append("SIP 分机/账号（或免注册外显号）")
    if not c.get("called_number"):
        missing.append("被叫号码/分机")
    if missing:
        detail = "电话通知未配置完整：缺少" + "、".join(missing) + "，请在左侧「电话通知」填写客户自建 SIP 服务器信息"
        log_notify({"channel": "call", "tid": tid, "ok": False, "skipped": "no_sip_config", "detail": detail})
        _emit(tid, "notify.skipped", {"channel": "call", "reason": "no_sip_config", "message": detail})
        return {"ok": False, "skipped": "no_sip_config", "detail": detail, "missing": missing}

    if not force and (_meta_notify(tid).get("call") or {}).get("ok"):
        return {"ok": True, "skipped": "already_called"}

    _emit(tid, "notify.call", {"status": "tts", "message": "正在合成语音…"})
    wav = NOTIFY_DIR / f"{tid or 'test'}.wav"
    try:
        await synthesize_tts(text, wav)
    except Exception as e:
        detail = f"语音合成失败：{type(e).__name__}: {e}"
        log_notify({"channel": "call", "tid": tid, "ok": False, "detail": detail})
        _emit(tid, "notify.call", {"status": "failed", "detail": detail})
        return {"ok": False, "detail": detail}

    try:
        shutil.copyfile(DRIVER_SRC, DRIVER_DST)
    except Exception:
        pass

    args = {
        "tid": tid or "test",
        "host": c["sip_host"],
        "port": c["sip_port"],
        "transport": c.get("transport", "udp"),
        "user": c.get("sip_user", ""),
        "password": c.get("sip_pass", ""),
        "caller_id": c.get("caller_id", ""),
        "number": c.get("called_number", ""),
        "register": bool(c.get("register", True)),
        "wav": str(wav),
        "timeout": c.get("call_timeout", 75),
    }
    cmd = f"python3 {shlex.quote(str(DRIVER_DST))} {shlex.quote(json.dumps(args, ensure_ascii=False))}"
    _emit(tid, "notify.call", {"status": "calling", "number": c.get("called_number"),
                              "host": c.get("sip_host")})
    from .kali import kali

    try:
        output = await kali.run_simple(cmd, timeout=int(c.get("call_timeout", 75)) + 45)
    except Exception as e:
        detail = f"Kali 外呼执行失败：{type(e).__name__}: {e}"
        log_notify({"channel": "call", "tid": tid, "ok": False, "detail": detail})
        _emit(tid, "notify.call", {"status": "failed", "detail": detail})
        return {"ok": False, "detail": detail}

    result = None
    for line in reversed(output.splitlines()):
        if line.startswith("RESULT "):
            try:
                result = json.loads(line[len("RESULT "):])
                break
            except Exception:
                continue
    if result is None:
        detail = "外呼驱动未返回结果：" + output[-400:]
        result = {"ok": False, "detail": detail}

    result["text"] = text
    log_notify({"channel": "call", "tid": tid, "number": c.get("called_number"),
                "host": c.get("sip_host"), "ok": bool(result.get("ok")),
                "detail": result.get("detail", "")})
    _emit(tid, "notify.call", {
        "status": "sent" if result.get("ok") else "failed",
        "number": c.get("called_number"),
        "detail": result.get("detail", ""),
    })
    _save_meta_notify(tid, {"call": {"ts": time.time(), **result}})
    return result

async def dispatch_report(tid: str, target: str, *, force: bool = False,
                          channels: list[str] | None = None) -> dict:

    cfg = runtime.get().get("notify") or {}
    m = mail_config()
    c = call_config()
    if not force and not auto_enabled():
        return {"skipped": "auto_disabled"}

    want = set(channels or ["mail", "call"])
    results: dict = {}

    if "mail" in want:
        if force or m.get("enabled"):
            results["mail"] = await send_report_mail(tid, target, force=force)
        elif not m.get("to"):
            detail = "尚未保存客户邮箱，请在左侧「邮件通知」填写收件邮箱"
            _emit(tid, "notify.skipped", {"channel": "mail", "reason": "disabled", "message": detail})

    if "call" in want:
        if force or c.get("enabled"):
            text = build_speak_text(target)
            results["call"] = await make_sip_call(tid, text, force=force)
        else:
            missing = []
            if not c.get("sip_host"):
                missing.append("SIP 服务器")
            if not c.get("called_number"):
                missing.append("被叫号码")
            if missing:
                detail = "尚未配置客户 SIP 服务器（" + "、".join(missing) + "），请在左侧「电话通知」设置；或先在「邮件通知」留邮箱"
                _emit(tid, "notify.skipped", {"channel": "call", "reason": "disabled", "message": detail})

    if not force and not m.get("enabled") and not c.get("enabled"):
        _emit(tid, "notify.hint", {
            "message": "报告已生成：尚未启用邮件/电话通知。可在左侧「邮件通知」保存客户邮箱，"
                       "或在「电话通知」配置客户自建 SIP 服务器；也可点报告卡「发送通知」手动发送。"
        })

    return results
