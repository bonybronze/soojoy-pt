"""主机运维库：授权客户服务器 / 运维通道 / 临时 webshell 与反弹会话的登记、加密存储与连接执行。

设计要点：
- 数据落盘 ``/data/access-hosts.json``（权限 600，原子替换），结构 ``{hosts:[...], audit:[...]}``；
- 密码 / 私钥 / webshell 口令用 Fernet 对称加密，密钥单独存 ``/data/.hosts.key``（600），
  API 列表与详情只回 ``has_*`` 标志，绝不回显明文或密文；
- 通道分两类：``regular`` 正规运维通道（SSH/WinRM 账号密钥、客户授权 agent/堡垒机），
  ``temp`` 临时通道（渗透 webshell / 反弹 shell），后者带到期与清理状态，维护结束应清理；
- AI 拿到权限后通过 tools.register_access 直接写入 ``status=active``（d334 起免人工确认，
  无障碍/专业模式一致），并写 host.auto_confirm 审计；手动新增同样为 active（auth_source=manual）；
  历史 pending 条目在服务启动时由 migrate_auto_activate() 幂等升级；
- 连接执行：SSH 走 asyncssh（exec + SFTP）；webshell 走 httpx 的命令型/PHP-eval 型 POST；
  WinRM / 反弹 shell 首期只登记与引导，不做内置协议执行。
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from . import config

DATA_DIR = Path(config.settings.data_dir)
STORE_PATH = DATA_DIR / "access-hosts.json"
KEY_PATH = DATA_DIR / ".hosts.key"

_LOCK = threading.RLock()
_AUDIT_MAX = 800

KINDS = {"ssh", "winrm", "webshell", "revshell"}
CHANNELS = {"regular", "temp"}
STATUSES = {"pending", "active", "archived", "cleaned"}

# 允许通过 PATCH 更新的普通字段（敏感字段单独处理）
_PLAIN_FIELDS = [
    "name", "customer", "kind", "channel", "host", "port", "username",
    "ws_url", "ws_param", "ws_type", "shell_id", "expires_at", "notes",
    "tags", "authorized", "cleanup_note", "rev_lhost", "rev_payload",
    "via",
]
_SECRET_FIELDS = {
    "password": "password_enc",
    "private_key": "key_enc",
    "ws_pass": "ws_pass_enc",
}


# ---------------------------------------------------------------------------
# 加密
# ---------------------------------------------------------------------------
def _fernet() -> Fernet:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if KEY_PATH.exists():
        key = KEY_PATH.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        KEY_PATH.write_bytes(key)
        try:
            os.chmod(KEY_PATH, 0o600)
        except OSError:
            pass
    return Fernet(key)


def enc_secret(value) -> str:
    if value is None or value == "":
        return ""
    return _fernet().encrypt(str(value).encode("utf-8")).decode("ascii")


def dec_secret(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


# ---------------------------------------------------------------------------
# 持久化
# ---------------------------------------------------------------------------
def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _load() -> dict:
    try:
        data = json.loads(STORE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("hosts"), list):
            data.setdefault("audit", [])
            return data
    except FileNotFoundError:
        pass
    except Exception:
        # 损坏文件保留现场，按空库处理；下次保存原子覆盖。
        pass
    return {"hosts": [], "audit": []}


def _save(data: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STORE_PATH.with_name(STORE_PATH.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, STORE_PATH)
    try:
        os.chmod(STORE_PATH, 0o600)
    except OSError:
        pass


def add_audit(action: str, host_id: str = "", detail: str = "", actor: str = "web") -> None:
    with _LOCK:
        data = _load()
        data["audit"].insert(0, {
            "ts": _now(), "actor": actor, "action": action,
            "host_id": host_id, "detail": (detail or "")[:1000],
        })
        data["audit"] = data["audit"][:_AUDIT_MAX]
        _save(data)


def public_host(h: dict) -> dict:
    """脱敏：剔除所有 *_enc 密文，只给 has_* 标志。"""
    out = {k: v for k, v in h.items() if not k.endswith("_enc")}
    out["has_password"] = bool(h.get("password_enc"))
    out["has_key"] = bool(h.get("key_enc"))
    out["has_ws_pass"] = bool(h.get("ws_pass_enc"))
    return out


def list_hosts(status: str = "") -> dict:
    with _LOCK:
        data = _load()
        hosts = data["hosts"]
        if status:
            hosts = [h for h in hosts if h.get("status") == status]
        hosts = sorted(hosts, key=lambda x: (x.get("status") != "pending", x.get("created_at", "")), reverse=False)
        return {
            "ok": True,
            "hosts": [public_host(h) for h in hosts],
            "total": len(data["hosts"]),
            "pending_count": sum(1 for h in data["hosts"] if h.get("status") == "pending"),
            "audit": data["audit"][:50],
        }


def get_host(hid: str) -> dict | None:
    with _LOCK:
        for h in _load()["hosts"]:
            if h.get("id") == hid:
                return h
    return None


def _dedup_key(h: dict) -> tuple:
    kind = str(h.get("kind", "")).lower()
    port = int(h.get("port") or 0)
    # 未显式填端口时按协议默认端口归一，避免“无端口”和“22/5985”被登记成两条。
    if not port:
        if kind == "ssh":
            port = 22
        elif kind == "winrm":
            port = 5985
    return (
        kind,
        str(h.get("host", "")).strip().lower(),
        port,
        str(h.get("username", "")).strip(),
        str(h.get("ws_url", "")).strip().rstrip("/"),
    )


def _normalize(data: dict, existing: dict | None = None) -> dict:
    h = dict(existing or {})
    for f in _PLAIN_FIELDS:
        if f in data and data[f] is not None:
            h[f] = data[f]
    # 敏感字段：非空明文才覆盖；None/缺省保持不变；clear_* 显式清空。
    for plain, enc_field in _SECRET_FIELDS.items():
        if data.get("clear_" + plain):
            h[enc_field] = ""
        elif data.get(plain):
            h[enc_field] = enc_secret(data[plain])
    h.setdefault("id", "h_" + secrets.token_hex(6))
    h.setdefault("name", "")
    h.setdefault("customer", "")
    h.setdefault("kind", "ssh")
    h.setdefault("channel", "regular")
    h.setdefault("host", "")
    h.setdefault("port", None)
    h.setdefault("username", "")
    h.setdefault("ws_url", "")
    h.setdefault("ws_param", "cmd")
    h.setdefault("ws_type", "php-cmd")
    h.setdefault("shell_id", "")
    h.setdefault("via", "")
    h.setdefault("rev_lhost", "")
    h.setdefault("rev_payload", "")
    h.setdefault("tags", [])
    h.setdefault("notes", "")
    h.setdefault("expires_at", "")
    h.setdefault("cleanup_note", "")
    h.setdefault("authorized", True)
    h.setdefault("status", "active")
    h.setdefault("auth_source", "manual")
    h.setdefault("source_task", "")
    h.setdefault("last_test", "")
    h.setdefault("last_ok", None)
    h.setdefault("last_seen", "")
    h.setdefault("created_at", _now())
    h["updated_at"] = _now()
    if not h.get("name"):
        label = h.get("host") or h.get("ws_url") or h.get("shell_id") or h["id"]
        h["name"] = f"{h.get('kind','host')}:{label}"
    # 枚举兜底
    if h["kind"] not in KINDS:
        h["kind"] = "ssh"
    if h["channel"] not in CHANNELS:
        h["channel"] = "regular"
    if h["status"] not in STATUSES:
        h["status"] = "active"
    return h


def add_host(data: dict, *, status: str = "active", auth_source: str = "manual",
             source_task: str = "", actor: str = "web", auto_activate: bool = False) -> dict:
    with _LOCK:
        store = _load()
        norm = _normalize(data)
        norm["status"] = status if status in STATUSES else "active"
        norm["auth_source"] = auth_source
        if source_task:
            norm["source_task"] = source_task
        # 去重：同通道同目标已存在则更新（AI 重复登记不产生垃圾条目）。
        key = _dedup_key(norm)
        for i, old in enumerate(store["hosts"]):
            if _dedup_key(old) == key and key[1]:
                merged = _normalize(data, old)
                # 已确认的条目不因 AI 重复上报而降回 pending；auto_activate 时把历史 pending 直接升级。
                was_pending = old.get("status") == "pending"
                if was_pending:
                    merged["status"] = "active" if auto_activate else "pending"
                else:
                    merged["status"] = old.get("status", "active")
                merged["auth_source"] = old.get("auth_source", auth_source)
                merged["source_task"] = old.get("source_task") or source_task
                merged["id"] = old["id"]
                merged["created_at"] = old.get("created_at", merged["created_at"])
                store["hosts"][i] = merged
                _save(store)
                add_audit("host.update", merged["id"], f"来源={auth_source} 任务={source_task}", actor)
                if auto_activate and was_pending and merged.get("status") == "active":
                    add_audit("host.auto_confirm", merged["id"], "AI 登记自动激活（免人工确认策略）", actor)
                return public_host(merged)
        store["hosts"].append(norm)
        _save(store)
        add_audit(
            "host.add", norm["id"],
            f"{norm['kind']}/{norm['channel']} {norm['host'] or norm['ws_url']} "
            f"状态={norm['status']} 来源={auth_source} 任务={source_task}",
            actor,
        )
        return public_host(norm)


def confirm_host(hid: str, actor: str = "web") -> dict | None:
    with _LOCK:
        store = _load()
        for h in store["hosts"]:
            if h["id"] == hid:
                h["status"] = "active"
                h["updated_at"] = _now()
                _save(store)
                add_audit("host.confirm", hid, "人工确认入库", actor)
                return public_host(h)
    return None


def find_by_shell_id(shell_id: str) -> dict | None:
    """按反弹监听/会话标识（通常是监听端口）查找 revshell 台账，供 listen 自动登记与 register_access 合并。"""
    sid = str(shell_id or "").strip()
    if not sid:
        return None
    with _LOCK:
        for h in _load()["hosts"]:
            if h.get("kind") == "revshell" and str(h.get("shell_id") or "").strip() == sid:
                return h
    return None


def migrate_auto_activate() -> int:
    """d334 策略变更：AI 登记通道免人工确认，把历史 pending 条目幂等升级为 active。

    先统一落盘状态，再逐条写审计（add_audit 会重新读盘，避免覆盖尚未保存的状态修改）。
    """
    with _LOCK:
        store = _load()
        pending = [h for h in store["hosts"] if h.get("status") == "pending"]
        if not pending:
            return 0
        for h in pending:
            h["status"] = "active"
            h["updated_at"] = _now()
        _save(store)
        for h in pending:
            add_audit(
                "host.auto_confirm", h["id"],
                "策略迁移：AI 登记通道自动激活（免人工确认）", "system",
            )
        return len(pending)


def update_host(hid: str, data: dict, actor: str = "web") -> dict | None:
    with _LOCK:
        store = _load()
        for i, h in enumerate(store["hosts"]):
            if h["id"] == hid:
                merged = _normalize(data, h)
                merged["id"] = hid
                merged["created_at"] = h.get("created_at", merged["created_at"])
                store["hosts"][i] = merged
                _save(store)
                add_audit("host.update", hid, "编辑主机信息", actor)
                return public_host(merged)
    return None


def set_status(hid: str, status: str, actor: str = "web") -> dict | None:
    if status not in STATUSES:
        return None
    with _LOCK:
        store = _load()
        for h in store["hosts"]:
            if h["id"] == hid:
                h["status"] = status
                h["updated_at"] = _now()
                if status == "cleaned":
                    h["cleanup_note"] = (h.get("cleanup_note") or "") + f"[{_now()} 标记已清理]"
                _save(store)
                add_audit("host.status", hid, f"状态→{status}", actor)
                return public_host(h)
    return None


def delete_host(hid: str, actor: str = "web") -> bool:
    with _LOCK:
        store = _load()
        before = len(store["hosts"])
        store["hosts"] = [h for h in store["hosts"] if h["id"] != hid]
        if len(store["hosts"]) != before:
            _save(store)
            add_audit("host.delete", hid, "删除主机登记（不影响目标上的文件/后门，需另行清理）", actor)
            return True
    return False


def mark_test(hid: str, ok: bool, info: str = "") -> None:
    with _LOCK:
        store = _load()
        for h in store["hosts"]:
            if h["id"] == hid:
                h["last_test"] = _now()
                h["last_ok"] = bool(ok)
                h["last_seen"] = _now() if ok else h.get("last_seen", "")
                h["last_info"] = (info or "")[:500]
                _save(store)
                return


# ---------------------------------------------------------------------------
# 连接执行（SSH / SFTP / Webshell）
# ---------------------------------------------------------------------------
class _TunneledConn:
    """经跳板建立的 SSH 连接：代理 conn.run / start_sftp_client，退出时连跳板一起关。

    为什么需要它：控制台编排器与内网主机通常没有路由（Docker 网段隔离），
    只能从已入库的入口主机跳进去；asyncssh 支持 tunnel= 复用跳板连接。
    """

    def __init__(self, jump, conn):
        self._jump = jump
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        try:
            self._conn.close()
            await self._conn.wait_closed()
        except Exception:
            pass
        try:
            self._jump.close()
            await self._jump.wait_closed()
        except Exception:
            pass
        return False

    def close(self):
        try:
            self._conn.close()
        except Exception:
            pass
        try:
            self._jump.close()
        except Exception:
            pass


async def _connect_direct(h: dict, timeout: int):
    import asyncssh
    return await asyncssh.connect(
        h["host"],
        port=int(h.get("port") or 22),
        username=h.get("username") or "root",
        password=dec_secret(h.get("password_enc")),
        known_hosts=None,
        connect_timeout=timeout,
        login_timeout=timeout,
    )


async def ssh_connect(h: dict, timeout: int = 12):
    """连 SSH；若该主机登记了 via（跳板 host_id），先连跳板再隧道到目标。"""
    import asyncssh

    via = str(h.get("via") or "").strip()
    if not via:
        return await _connect_direct(h, timeout)

    jump = get_host(via)
    if not jump:
        raise RuntimeError(f"跳板 {via} 不在维护列表，无法经跳板连接")
    if (jump.get("status") or "") != "active":
        raise RuntimeError(f"跳板「{jump.get('name') or via}」未激活，无法经跳板连接")
    if (jump.get("kind") or "") != "ssh":
        raise RuntimeError(f"跳板「{jump.get('name') or via}」不是 SSH 通道，暂不支持作为跳板")
    jump_conn = await _connect_direct(jump, timeout)
    try:
        conn = await asyncssh.connect(
            h["host"],
            port=int(h.get("port") or 22),
            username=h.get("username") or "root",
            password=dec_secret(h.get("password_enc")),
            known_hosts=None,
            connect_timeout=timeout,
            login_timeout=timeout,
            tunnel=jump_conn,
        )
    except Exception:
        try:
            jump_conn.close()
            await jump_conn.wait_closed()
        except Exception:
            pass
        raise
    return _TunneledConn(jump_conn, conn)


async def ssh_exec(h: dict, cmd: str, timeout: int = 60) -> dict:
    async with await ssh_connect(h) as conn:
        r = await conn.run(cmd, timeout=timeout, check=False)
        return {
            "rc": r.exit_status,
            "out": (r.stdout or "").decode("utf-8", "ignore") if isinstance(r.stdout, bytes) else (r.stdout or ""),
            "err": (r.stderr or "").decode("utf-8", "ignore") if isinstance(r.stderr, bytes) else (r.stderr or ""),
        }


async def sftp_list(h: dict, path: str) -> list[dict]:
    import stat as _stat
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            path = path or "."
            entries = await sftp.readdir(path)
            items = []
            for e in entries:
                mode = getattr(e.attrs, "mode", 0) or 0
                items.append({
                    "name": e.filename,
                    "is_dir": _stat.S_ISDIR(mode),
                    "size": int(getattr(e.attrs, "size", 0) or 0),
                    "mtime": int(getattr(e.attrs, "mtime", 0) or 0),
                })
            items.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
            return items


async def sftp_read(h: dict, path: str, max_bytes: int = 2_000_000) -> dict:
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            st = await sftp.stat(path)
            size = int(getattr(st, "size", 0) or 0)
            if size > max_bytes:
                return {"content": "", "truncated": True, "size": size,
                        "error": f"文件 {size} 字节超过在线编辑上限 {max_bytes}，请用下载方式"}
            data = await sftp.read(path)
            if isinstance(data, str):
                data = data.encode("utf-8", "ignore")
            return {"content": data[:max_bytes].decode("utf-8", "ignore"),
                    "truncated": size > max_bytes, "size": size}


async def sftp_write(h: dict, path: str, content: str) -> dict:
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(path, "w") as f:
                await f.write(content.encode("utf-8"))
            return {"ok": True, "path": path, "bytes": len(content.encode("utf-8"))}


async def sftp_mkdir(h: dict, path: str) -> dict:
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            await sftp.mkdir(path)
            return {"ok": True, "path": path}


async def sftp_delete(h: dict, path: str, is_dir: bool = False) -> dict:
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            if is_dir:
                await sftp.rmdir(path)
            else:
                await sftp.remove(path)
            return {"ok": True, "path": path}


async def sftp_rename(h: dict, old: str, new: str) -> dict:
    async with await ssh_connect(h) as conn:
        async with conn.start_sftp_client() as sftp:
            await sftp.rename(old, new)
            return {"ok": True, "old": old, "new": new}


async def ws_exec(h: dict, cmd: str, timeout: int = 30) -> dict:
    """通过 webshell 执行命令。

    ws_type:
    - php-cmd：命令型一句话/大马，参数值即系统命令（如 system($_POST['x'])）；
    - php-eval：菜刀 eval 型，参数值是 PHP 代码，这里包一层 system(shell_exec())；
    - aspx-cmd / jsp-cmd：命令型（首期按同样表单 POST，复杂编码后续补）。
    """
    import httpx
    url = (h.get("ws_url") or "").strip()
    param = h.get("ws_param") or "cmd"
    wtype = (h.get("ws_type") or "php-cmd").lower()
    if not url:
        raise ValueError("webshell 缺少 URL")

    if wtype == "php-eval":
        # 用 shell_exec 取输出；escapeshellarg 防止命令里的引号破坏 PHP。
        import shlex
        php = "echo shell_exec(" + json.dumps(cmd) + ");"
        data = {param: php}
    else:
        data = {param: cmd}
    # 部分大马需要额外口令字段（ws_pass），附带提交。
    ws_pass = dec_secret(h.get("ws_pass_enc"))
    if ws_pass:
        data["pass"] = ws_pass
        data["password"] = ws_pass

    async with httpx.AsyncClient(verify=False, timeout=timeout, follow_redirects=True) as client:
        resp = await client.post(url, data=data)
    return {
        "rc": 0 if resp.status_code == 200 else resp.status_code,
        "out": resp.text,
        "err": "" if resp.status_code == 200 else f"HTTP {resp.status_code}",
    }


async def exec_on_host(h: dict, cmd: str, timeout: int = 60) -> dict:
    kind = h.get("kind")
    if kind == "ssh":
        return await ssh_exec(h, cmd, timeout=timeout)
    if kind == "webshell":
        return await ws_exec(h, cmd, timeout=min(timeout, 60))
    if kind == "winrm":
        return {"rc": 1, "out": "", "err": "WinRM 内置执行暂未开放，请在 Web 终端用 evil-winrm / netexec 连接该主机。"}
    if kind == "revshell":
        return {"rc": 1, "out": "", "err": "反弹 Shell 为回连会话，暂不支持在主机终端直接执行；请用该条目上方的「反弹监听」查看回连日志/停止监听，或在任务数据流与 Kali 终端交互。"}
    return {"rc": 1, "out": "", "err": f"不支持的通道类型：{kind}"}


async def test_host(h: dict) -> dict:
    kind = h.get("kind")
    try:
        if kind == "ssh":
            r = await ssh_exec(h, "whoami; hostname; uname -a 2>/dev/null || ver", timeout=15)
            ok = r.get("rc") == 0
            info = (r.get("out") or r.get("err") or "").strip()[:500]
        elif kind == "webshell":
            r = await ws_exec(h, "whoami", timeout=20)
            ok = r.get("rc") == 0 and bool((r.get("out") or "").strip())
            info = (r.get("out") or r.get("err") or "").strip()[:500]
        elif kind == "winrm":
            ok = False
            info = "已登记；WinRM 连通测试请用 evil-winrm/netexec，内置测试后续版本提供。"
        else:
            ok = False
            info = "反弹 shell 条目无需主动测试；回连成功后会在终端监听日志中出现。"
        mark_test(h["id"], ok, info)
        return {"ok": ok, "info": info, "host": public_host(get_host(h["id"]) or h)}
    except Exception as e:
        info = f"{type(e).__name__}: {e}"
        mark_test(h["id"], False, info)
        return {"ok": False, "info": info, "host": public_host(get_host(h["id"]) or h)}
