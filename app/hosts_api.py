from __future__ import annotations

import re

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import access_hosts as ah, autofix, revshell
from .kali import kali

router = APIRouter(prefix="/api/hosts", tags=["hosts"])

class HostIn(BaseModel):
    name: str = ""
    customer: str = ""
    kind: str = "ssh"
    channel: str = "regular"
    host: str = ""
    port: int | None = None
    username: str = ""
    password: str | None = None
    private_key: str | None = None
    ws_url: str = ""
    ws_param: str = "cmd"
    ws_type: str = "php-cmd"
    ws_pass: str | None = None
    shell_id: str = ""
    tags: list[str] = []
    notes: str = ""
    expires_at: str = ""
    cleanup_note: str = ""
    authorized: bool = True

class ExecIn(BaseModel):
    cmd: str = ""
    timeout: int = 60

class FsWriteIn(BaseModel):
    path: str
    content: str = ""

class FsPathIn(BaseModel):
    path: str = ""
    is_dir: bool = False
    new_path: str = ""

class RevPayloadIn(BaseModel):
    lhost: str = ""
    shell: str = "auto"

class FixIn(BaseModel):
    mode: str = ""
    plan: str = ""

@router.get("")
async def list_hosts(status: str = ""):
    return ah.list_hosts(status=status or "")

@router.post("")
async def create_host(body: HostIn):
    if not (body.host or body.ws_url or body.shell_id):
        return JSONResponse(status_code=400, content={"ok": False, "error": "至少填写主机地址 / Webshell URL / 反弹会话标识"})
    if body.kind == "webshell" and not body.ws_url:
        return JSONResponse(status_code=400, content={"ok": False, "error": "Webshell 类型必须填写 URL"})
    h = ah.add_host(body.model_dump(), status="active", auth_source="manual", actor="web")
    ah.add_audit("host.create", h["id"], f"手动新增 {h['kind']}/{h['channel']}", "web")
    return {"ok": True, "host": h}

@router.post("/{hid}/confirm")
async def confirm_host(hid: str):
    h = ah.confirm_host(hid, actor="web")
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    return {"ok": True, "host": h}

@router.patch("/{hid}")
async def update_host(hid: str, body: dict):
    h = ah.update_host(hid, body, actor="web")
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    return {"ok": True, "host": h}

@router.post("/{hid}/status")
async def set_status(hid: str, body: dict):
    status = str(body.get("status", ""))
    h = ah.set_status(hid, status, actor="web")
    if not h:
        return JSONResponse(status_code=400, content={"ok": False, "error": "状态非法或主机不存在"})
    return {"ok": True, "host": h}

@router.delete("/{hid}")
async def delete_host(hid: str):
    ok = ah.delete_host(hid, actor="web")
    if not ok:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    return {"ok": True}

@router.post("/{hid}/test")
async def test_host(hid: str):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    result = await ah.test_host(h)
    ah.add_audit("host.test", hid, ("成功：" if result["ok"] else "失败：") + result.get("info", "")[:300], "web")
    return result

def _rev_port(h: dict) -> int:

    try:
        p = int(h.get("port") or 0)
        if 1024 <= p <= 65535:
            return p
    except (TypeError, ValueError):
        pass
    m = re.search(r"(\d{4,5})", str(h.get("shell_id") or ""))
    return int(m.group(1)) if m else revshell.DEFAULT_PORT

@router.get("/{hid}/revstatus")
async def rev_status(hid: str):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    if h.get("kind") != "revshell":
        return JSONResponse(status_code=400, content={"ok": False, "error": "仅反弹 Shell 通道支持监听状态查询"})
    port = _rev_port(h)
    try:
        out = await kali.run_simple(revshell.listener_status_one_cmd(port), timeout=20)
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})
    running = bool(re.search(rf"RUNNING\s+port={port}\b", out or ""))
    ah.add_audit("host.revstatus", hid, f"查询监听 :{port} running={running}", "web")
    return {
        "ok": True, "running": running, "port": port,
        "output": (out or "")[-4000:],
        "rev_lhost": h.get("rev_lhost", ""),
        "rev_payload": h.get("rev_payload", ""),
    }

@router.post("/{hid}/revstop")
async def rev_stop(hid: str):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    if h.get("kind") != "revshell":
        return JSONResponse(status_code=400, content={"ok": False, "error": "仅反弹 Shell 通道支持停止监听"})
    port = _rev_port(h)
    try:
        out = await kali.run_simple(revshell.listener_stop_cmd(port), timeout=20)
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})
    ah.add_audit("host.revstop", hid, f"停止监听 :{port}：{(out or '')[:200]}", "web")
    return {"ok": True, "port": port, "output": out}

@router.post("/{hid}/revpayload")
async def rev_payload(hid: str, body: RevPayloadIn):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    if h.get("kind") != "revshell":
        return JSONResponse(status_code=400, content={"ok": False, "error": "仅反弹 Shell 通道支持生成 Payload"})
    lhost = (body.lhost or h.get("rev_lhost") or "").strip()
    if not lhost:
        return JSONResponse(status_code=400, content={"ok": False, "error": "请填写 LHOST（目标可达的 Kali/中继 IP 或域名）"})
    port = _rev_port(h)
    try:
        text = revshell.build_payload_text(lhost, port, shell=(body.shell or "auto"))
    except ValueError as e:
        return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
    ah.update_host(hid, {"rev_lhost": lhost, "rev_payload": text}, actor="web")
    ah.add_audit("host.revpayload", hid, f"生成 Payload LHOST={lhost}:{port}", "web")
    return {"ok": True, "payload": text, "rev_lhost": lhost, "port": port}

@router.post("/{hid}/exec")
async def exec_host(hid: str, body: ExecIn):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    if h.get("status") not in ("active",):
        return JSONResponse(status_code=409, content={"ok": False, "error": "该主机未处于已入库状态（可能已归档/已清理），请先在维护列表面板激活或重新登记"})
    cmd = (body.cmd or "").strip()
    if not cmd:
        return JSONResponse(status_code=400, content={"ok": False, "error": "命令不能为空"})
    ah.add_audit("host.exec", hid, cmd[:500], "web")
    try:
        r = await ah.exec_on_host(h, cmd, timeout=max(5, min(int(body.timeout or 60), 300)))
        return {"ok": r.get("rc") == 0, **r}
    except Exception as e:
        ah.add_audit("host.exec_error", hid, f"{type(e).__name__}: {e}"[:300], "web")
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.post("/{hid}/fix")
async def set_fix(hid: str, body: FixIn):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    mode = (body.mode or "").strip().lower()
    if mode == "auto":
        r = await autofix.auto_fix(h)
        code = 200 if r.get("ok") else 502
        return JSONResponse(status_code=code, content=r)
    if mode == "manual":
        return autofix.manual_fix(h, body.plan)
    if mode == "clear":
        ah.update_host(hid, {"fix_mode": "", "fix_log": ""}, actor="web")
        ah.add_audit("host.fix_clear", hid, "清除修复方式选择", "web")
        return {"ok": True, "mode": ""}
    return JSONResponse(status_code=400, content={"ok": False, "error": "mode 只能是 auto / manual / clear"})

@router.get("/{hid}/fs/list")
async def fs_list(hid: str, path: str = ""):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    if h.get("kind") != "ssh":
        return JSONResponse(status_code=400, content={"ok": False, "error": "当前文件管理仅支持 SSH/SFTP 通道；Webshell 文件管理将在后续版本提供，可先用终端命令操作"})
    try:
        items = await ah.sftp_list(h, path)
        return {"ok": True, "path": path or ".", "items": items}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.get("/{hid}/fs/read")
async def fs_read(hid: str, path: str):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    try:
        r = await ah.sftp_read(h, path)
        return {"ok": True, **r}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.post("/{hid}/fs/write")
async def fs_write(hid: str, body: FsWriteIn):
    h = ah.get_host(hid)
    if not h:
        return JSONResponse(status_code=404, content={"ok": False, "error": "主机不存在"})
    try:
        r = await ah.sftp_write(h, body.path, body.content)
        ah.add_audit("host.fs_write", hid, body.path, "web")
        return {"ok": True, **r}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.post("/{hid}/fs/mkdir")
async def fs_mkdir(hid: str, body: FsPathIn):
    h = ah.get_host(hid)
    try:
        return {"ok": True, **(await ah.sftp_mkdir(h, body.path))}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.post("/{hid}/fs/delete")
async def fs_delete(hid: str, body: FsPathIn):
    h = ah.get_host(hid)
    try:
        r = await ah.sftp_delete(h, body.path, body.is_dir)
        ah.add_audit("host.fs_delete", hid, body.path, "web")
        return {"ok": True, **r}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})

@router.post("/{hid}/fs/rename")
async def fs_rename(hid: str, body: FsPathIn):
    h = ah.get_host(hid)
    try:
        return {"ok": True, **(await ah.sftp_rename(h, body.path, body.new_path))}
    except Exception as e:
        return JSONResponse(status_code=502, content={"ok": False, "error": f"{type(e).__name__}: {e}"})
