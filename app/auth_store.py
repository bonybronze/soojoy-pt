"""本机锁屏 / 登录密码存储（d23）+ 登录会话（d326）。

- PBKDF2-HMAC-SHA256（21 万轮）+ 每密码随机 salt，只存哈希，不存明文；
- 落盘到数据卷 ``/data/auth.json``，权限 600，原子替换；
- ``clock`` 锁屏与控制台登录共用同一密码；
- d326 起登录成功下发 HttpOnly Cookie（``pt_session``），会话表存
  ``/data/sessions.json``（权限 600），后端 /api/* 强制鉴权；
- 忘记密码时，删除数据卷内 ``auth.json``（建议同时删 ``sessions.json``）后重新设置，
  删除 auth.json 后所有会话立即失效。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from . import config

AUTH_PATH = Path(config.settings.data_dir) / "auth.json"
_LOCK = threading.Lock()
_ITERATIONS = 210_000
_MIN_LEN = 6
_MAX_LEN = 128


def _hash_password(password: str, salt_hex: str, iterations: int = _ITERATIONS) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        iterations,
    )
    return dk.hex()


def _load() -> dict:
    try:
        data = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except Exception:
        # 损坏文件保留现场，按未配置处理；设置时会原子覆盖。
        return {}
    if isinstance(data, dict) and data.get("salt") and data.get("hash"):
        return data
    return {}


def _save(data: dict) -> None:
    AUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = AUTH_PATH.with_name(AUTH_PATH.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, AUTH_PATH)
    try:
        os.chmod(AUTH_PATH, 0o600)
    except OSError:
        pass


def _valid_password(password: str) -> bool:
    return isinstance(password, str) and _MIN_LEN <= len(password) <= _MAX_LEN


def is_configured() -> bool:
    return bool(_load().get("hash"))


def setup(password: str) -> tuple[bool, str]:
    """首次设置密码；已设置时拒绝（修改走 change）。"""
    with _LOCK:
        if is_configured():
            return False, "密码已设置；如需修改请使用「修改密码」"
        if not _valid_password(password):
            return False, f"密码长度需 {_MIN_LEN}-{_MAX_LEN} 位"
        salt = secrets.token_hex(16)
        _save({
            "version": 1,
            "salt": salt,
            "iterations": _ITERATIONS,
            "hash": _hash_password(password, salt),
            "created_at": int(time.time()),
        })
        # 首次设置（或删除 auth.json 后的重置）：清空所有旧会话。
        destroy_all_sessions()
        return True, ""


def verify(password: str) -> bool:
    data = _load()
    if not data.get("hash") or not isinstance(password, str):
        return False
    try:
        iterations = int(data.get("iterations") or _ITERATIONS)
        candidate = _hash_password(password, data["salt"], iterations)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, data["hash"])


def change(old_password: str, new_password: str) -> tuple[bool, str]:
    with _LOCK:
        data = _load()
        if not data.get("hash"):
            return False, "尚未设置密码，请先设置"
        if not verify(old_password):
            return False, "原密码不正确"
        if not _valid_password(new_password):
            return False, f"新密码长度需 {_MIN_LEN}-{_MAX_LEN} 位"
        if old_password == new_password:
            return False, "新密码不能与原密码相同"
        salt = secrets.token_hex(16)
        data.update({
            "salt": salt,
            "iterations": _ITERATIONS,
            "hash": _hash_password(new_password, salt),
            "updated_at": int(time.time()),
        })
        _save(data)
        return True, ""


# ---------------------------------------------------------------------------
# 登录会话（d326）：服务端会话表 + HttpOnly Cookie
# ---------------------------------------------------------------------------
COOKIE_NAME = "pt_session"
SESSION_TTL = 12 * 3600        # 滑动空闲有效期：12 小时无请求过期
_SESSION_TOUCH = 60            # last 落盘节流（秒），避免每个 API 请求都写盘
_SESSION_MAX = 200
_SESSIONS_PATH = AUTH_PATH.parent / "sessions.json"
_sess_lock = threading.Lock()


def _load_sessions() -> dict:
    try:
        data = json.loads(_SESSIONS_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, "sessions": {}}
    except Exception:
        return {"version": 1, "sessions": {}}
    if isinstance(data, dict) and isinstance(data.get("sessions"), dict):
        return data
    return {"version": 1, "sessions": {}}


def _save_sessions(data: dict) -> None:
    _SESSIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = _SESSIONS_PATH.with_name(_SESSIONS_PATH.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, _SESSIONS_PATH)
    try:
        os.chmod(_SESSIONS_PATH, 0o600)
    except OSError:
        pass


def _prune_sessions(data: dict, now: int) -> None:
    sess = data.get("sessions") or {}
    dead = [
        t for t, s in sess.items()
        if not isinstance(s, dict) or now - int(s.get("last", 0)) > SESSION_TTL
    ]
    for t in dead:
        sess.pop(t, None)
    if len(sess) > _SESSION_MAX:
        for t, _ in sorted(sess.items(), key=lambda kv: int(kv[1].get("last", 0)))[:-_SESSION_MAX]:
            sess.pop(t, None)


def create_session(ip: str = "", ua: str = "") -> str:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with _sess_lock:
        data = _load_sessions()
        _prune_sessions(data, now)
        data["sessions"][token] = {
            "created": now,
            "last": now,
            "ip": (ip or "")[:64],
            "ua": (ua or "")[:160],
        }
        _save_sessions(data)
    return token


def get_session(token: str | None) -> dict | None:
    if not token:
        return None
    # 密码文件被删除（忘记密码重置）后，即使会话表还在也一律失效。
    if not is_configured():
        return None
    now = int(time.time())
    with _sess_lock:
        data = _load_sessions()
        sess = data.get("sessions", {}).get(token)
        if not isinstance(sess, dict):
            return None
        if now - int(sess.get("last", 0)) > SESSION_TTL:
            data.get("sessions", {}).pop(token, None)
            _save_sessions(data)
            return None
        if now - int(sess.get("last", 0)) >= _SESSION_TOUCH:
            sess["last"] = now
            _save_sessions(data)
        return sess


def destroy_session(token: str | None) -> None:
    if not token:
        return
    with _sess_lock:
        data = _load_sessions()
        if token in data.get("sessions", {}):
            data["sessions"].pop(token, None)
            _save_sessions(data)


def destroy_all_sessions(keep: str | None = None) -> None:
    with _sess_lock:
        data = _load_sessions()
        if keep:
            data["sessions"] = {
                k: v for k, v in data.get("sessions", {}).items() if k == keep
            }
        else:
            data["sessions"] = {}
        _save_sessions(data)
