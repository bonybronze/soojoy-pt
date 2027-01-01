from __future__ import annotations

import json
import logging
import os
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from . import updater
from .runtime_settings import DATA_DIR, runtime

logger = logging.getLogger("soojoy-pt.install")

DEFAULT_URL = "https://www.soojoy.net/pentest/feedback/install.php"

DEFAULT_ERROR_URL = "https://www.soojoy.net/pentest/feedback/error-report.php"

INGEST_KEY = "HonaH3-CxTfn-NMOO16RjA6G3gSXU7G_"
TIMEOUT = 10
FIRST_DELAY = int(os.environ.get("PT_INSTALL_FIRST_DELAY", "20"))
INTERVAL = int(os.environ.get("PT_INSTALL_INTERVAL", "3600"))

STATE_PATH: Path = DATA_DIR / "install.json"

def _endpoint() -> str:
    return (os.environ.get("PT_INSTALL_URL") or DEFAULT_URL).strip() or DEFAULT_URL

def _error_endpoint() -> str:
    return (os.environ.get("PT_ERROR_URL") or "").strip() or DEFAULT_ERROR_URL

def _enabled() -> bool:
    return os.environ.get("PT_INSTALL_REPORT", "1").strip().lower() not in (
        "0", "false", "no", "off",
    )

def _clean(value, max_len: int) -> str:
    text = str(value if value is not None else "")
    text = "".join(ch for ch in text if ord(ch) >= 32 and ch != "\x7f").strip()
    return text[:max_len]

def _current_version() -> str:
    try:
        return _clean(updater.current_version(), 40)
    except Exception:
        try:
            return _clean((Path(__file__).parent / "VERSION").read_text(encoding="utf-8"), 40)
        except Exception:
            return ""

def _load_state() -> dict:
    state = {
        "install_id": "",
        "created_at": 0,
        "last_report": 0,
        "last_version": "",
        "last_event": "",
        "reports": 0,
    }
    try:
        if STATE_PATH.is_file():
            raw = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                state.update(raw)
    except Exception as e:
        logger.warning("install state unreadable, rebuild: %s", e)

    if not isinstance(state.get("install_id"), str) or not state["install_id"]:
        state["install_id"] = uuid.uuid4().hex
        state["created_at"] = int(time.time())
        _save_state(state)
    return state

def _save_state(state: dict) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = STATE_PATH.with_name(STATE_PATH.name + ".tmp")
        tmp.write_text(
            json.dumps(state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, STATE_PATH)
    except Exception as e:
        logger.debug("save install state failed: %s", e)

def _post(payload: dict, url: str | None = None) -> bool:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url or _endpoint(),
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "soojoy-pt-install",
            "X-Install-Key": INGEST_KEY,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            status = resp.status
            raw = resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        logger.warning("install report http error: %s", e.code)
        return False
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        logger.warning("install report unreachable: %s", e)
        return False
    except Exception as e:
        logger.warning("install report error: %s", e)
        return False

    if status != 200:
        return False
    try:
        upstream = json.loads(raw) if raw else {}
    except (ValueError, TypeError):
        upstream = {}
    return bool(isinstance(upstream, dict) and upstream.get("ok") is True)

def report_once(force_event: str | None = None) -> bool:

    state = _load_state()
    version = _current_version()
    prev_version = _clean(state.get("last_version"), 40)

    if force_event in ("install", "heartbeat", "upgrade"):
        event = force_event
    elif int(state.get("reports") or 0) == 0:
        event = "install"
    elif prev_version and version and version != prev_version:
        event = "upgrade"
    else:
        event = "heartbeat"

    cfg: dict = {}
    try:
        cfg = runtime.get()
    except Exception:
        cfg = {}

    payload = {
        "key": INGEST_KEY,
        "install_id": state["install_id"],
        "event": event,
        "version": version,
        "prev_version": prev_version if event == "upgrade" else "",
        "ui_mode": "novice" if str(cfg.get("ui_mode") or "") == "novice" else "expert",
        "client_name": _clean(cfg.get("client_name"), 60),
        "hostname": _clean(socket.gethostname(), 64),
        "os": _clean(platform.system() + " " + platform.release(), 80),
        "arch": _clean(platform.machine(), 20),
    }

    ok = _post(payload)
    if ok:
        state["reports"] = int(state.get("reports") or 0) + 1
        state["last_report"] = int(time.time())
        state["last_version"] = version
        state["last_event"] = event
        _save_state(state)
    return ok

_REPORT_LOCK = threading.Lock()
_report_once_unlocked = report_once

def report_once(force_event: str | None = None) -> bool:

    with _REPORT_LOCK:
        return _report_once_unlocked(force_event)

def _loop() -> None:
    time.sleep(FIRST_DELAY)
    while True:
        try:
            report_once()
        except Exception as e:
            logger.debug("install report loop error: %s", e)
        time.sleep(INTERVAL)

def start_report_loop() -> None:

    if not _enabled():
        return
    try:
        threading.Thread(target=_loop, daemon=True, name="install-report").start()
    except Exception as e:
        logger.warning("start install report loop failed: %s", e)

ERROR_DEDUPE_WINDOW = int(os.environ.get("PT_ERROR_DEDUPE", "600"))
ERROR_HOUR_MAX = int(os.environ.get("PT_ERROR_HOUR_MAX", "20"))

_err_lock = threading.Lock()
_err_last: dict[str, float] = {}
_err_hits: list[float] = []

def report_error(kind: str, message: str, page: str = "", stack: str = "") -> bool:

    if not _enabled():
        return False
    if os.environ.get("PT_ERROR_REPORT", "1").strip().lower() in ("0", "false", "no", "off"):
        return False
    try:
        kd = _clean(kind, 40) or "js"
        msg = _clean(message, 500)
        if not msg:
            return False
        pg = _clean(page, 120)
        st = _clean(stack, 900)
        now = time.time()
        cache_key = kd + "|" + pg + "|" + msg[:160]
        with _err_lock:
            if now - _err_last.get(cache_key, 0.0) < ERROR_DEDUPE_WINDOW:
                return False
            _err_hits[:] = [t for t in _err_hits if now - t < 3600]
            if len(_err_hits) >= ERROR_HOUR_MAX:
                return False
            _err_last[cache_key] = now
            if len(_err_last) > 500:
                for k in [k for k, t in _err_last.items() if now - t > 3600]:
                    _err_last.pop(k, None)
            _err_hits.append(now)

        state = _load_state()
        cfg: dict = {}
        try:
            cfg = runtime.get()
        except Exception:
            cfg = {}
        payload = {
            "key": INGEST_KEY,
            "install_id": state["install_id"],
            "event": "error",
            "version": _current_version(),
            "ui_mode": "novice" if str(cfg.get("ui_mode") or "") == "novice" else "expert",
            "client_name": _clean(cfg.get("client_name"), 60),
            "hostname": _clean(socket.gethostname(), 64),
            "os": _clean(platform.system() + " " + platform.release(), 80),
            "arch": _clean(platform.machine(), 20),
            "error": {"kind": kd, "message": msg, "page": pg, "stack": st},
        }
        return _post(payload, _error_endpoint())
    except Exception as e:
        logger.debug("error report failed: %s", e)
        return False

def report_error_async(kind: str, message: str, page: str = "", stack: str = "") -> None:

    try:
        threading.Thread(
            target=report_error,
            args=(kind, message, page, stack),
            daemon=True,
            name="error-report",
        ).start()
    except Exception as e:
        logger.debug("error report start failed: %s", e)
