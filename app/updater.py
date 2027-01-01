from __future__ import annotations

import compileall
import hashlib
import json
import os
import re
import shutil
import signal
import threading
import time
import zipfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin
from urllib.request import Request, ProxyHandler, build_opener

APP_DIR = Path(__file__).resolve().parent
BACKUP_DIR = APP_DIR / ".update-backups"
STAGING_ROOT = APP_DIR / ".update-staging"
STATE_FILE = BACKUP_DIR / "state.json"
LOG_FILE = BACKUP_DIR / "update-log.jsonl"
LAST_MANIFEST_FILE = BACKUP_DIR / "last-manifest.json"
VERSION_FILE = APP_DIR / "VERSION"

DEFAULT_RELEASE_BASE = "https://www.soojoy.net/pentest/pt-release/"

_BUILTIN_BASES = [
    DEFAULT_RELEASE_BASE,
]

def _norm_base(url: str) -> str:
    u = (url or "").strip()
    return u if u.endswith("/") else u + "/"

_env_single = (os.environ.get("PT_UPDATE_URL") or "").strip()
_env_list = (os.environ.get("PT_UPDATE_URLS") or "").strip()
if _env_single:
    RELEASE_BASES = [_norm_base(_env_single)]
elif _env_list:
    RELEASE_BASES = [_norm_base(u) for u in _env_list.split(",") if u.strip()]
else:
    RELEASE_BASES = [_norm_base(u) for u in _BUILTIN_BASES]
RELEASE_BASE = RELEASE_BASES[0]
ACTIVE_BASE = RELEASE_BASE

POLICY_URL = (os.environ.get("PT_POLICY_URL") or "").strip() or urljoin(
    DEFAULT_RELEASE_BASE, "../feedback/force-policy.php"
)

MAX_PACKAGE_BYTES = 60 * 1024 * 1024
MAX_FILE_BYTES = 25 * 1024 * 1024
HTTP_TIMEOUT = 20
KEEP_BACKUPS = 10

EXCLUDE_DIR_NAMES = {".update-backups", ".update-staging", "__pycache__", ".git"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_VER_RE = re.compile(r"^(\d{8})([a-z]?)(\d*)$")

def _safe_rel_path(name: str) -> str | None:

    if not isinstance(name, str) or not name.strip():
        return None
    rel = name.replace("\\", "/").strip()
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return None
    parts = rel.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):

        return None
    return "/".join(parts)

def _safe_base_dir(base: str) -> str | None:

    rel = _safe_rel_path(str(base or "").strip().strip("/"))
    if not rel or rel.startswith("."):
        return None
    return rel

_state_lock = threading.Lock()
_state: dict = {
    "running": False,
    "stage": "idle",
    "percent": 0,
    "message": "",
    "current": "",
    "latest": "",
    "started_at": 0,
    "finished_at": 0,
    "ok": None,
    "error": "",
    "backup": "",
    "restarting": False,
}

DEFAULT_FORCE_MESSAGE = "检测到重要更新，请立即升级到最新版本后再继续使用。"
_force_lock = threading.Lock()
_force_cache: dict = {
    "loaded": False,
    "force": False,
    "required": False,
    "message": DEFAULT_FORCE_MESSAGE,
    "min_version": "",
    "target": "",
    "current": "",
    "latest": "",
    "updated_at": "",
    "updated_by": "",
    "checked_at": 0,
    "error": "",
}

def current_version() -> str:
    try:
        v = VERSION_FILE.read_text(encoding="utf-8").strip()
        if v:
            return v
    except OSError:
        pass
    return "1.0.0"

def _version_tuple(v: str):
    m = _VER_RE.match((v or "").strip())
    if not m:
        return None
    letter = m.group(2)
    return (int(m.group(1)), ord(letter) - 96 if letter else 0, int(m.group(3) or 0))

def is_newer(latest: str, current: str) -> bool:
    a, b = _version_tuple(latest), _version_tuple(current)
    if a and b:
        return a > b
    return (latest or "") != (current or "") and (latest or "") > (current or "")

def _force_snapshot() -> dict:
    with _force_lock:
        return dict(_force_cache)

def _evaluate_force(latest: str, current: str, policy: dict | None) -> dict:

    base = {
        "loaded": True,
        "force": False,
        "required": False,
        "message": DEFAULT_FORCE_MESSAGE,
        "min_version": "",
        "target": latest or "",
        "current": current or "",
        "latest": latest or "",
        "updated_at": "",
        "updated_by": "",
        "error": "",
    }
    if not isinstance(policy, dict):

        base["loaded"] = False
        return base

    force_on = bool(policy.get("force"))
    minv = str(policy.get("min_version") or "").strip()
    if minv and not _VER_RE.match(minv):

        minv = ""
    message = str(policy.get("message") or "").strip() or DEFAULT_FORCE_MESSAGE
    message = message[:200]

    outdated = bool(latest) and is_newer(latest, current)
    below_min = True
    if minv:
        below_min = is_newer(minv, current)

    base.update({
        "force": force_on,
        "required": bool(force_on and outdated and below_min),
        "message": message,
        "min_version": minv,
        "target": latest or "",
        "updated_at": str(policy.get("updated_at") or ""),
        "updated_by": str(policy.get("updated_by") or ""),
    })
    return base

def fetch_policy() -> dict | None:

    sep = "&" if "?" in POLICY_URL else "?"
    url = POLICY_URL + sep + "t=" + str(int(time.time()))
    try:
        raw = _http_get(url, timeout=10)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None

def refresh_force_policy() -> dict:

    current = current_version()
    latest = ""
    manifest_ok = False
    try:
        manifest = fetch_manifest()
        latest = str(manifest.get("version") or "")
        manifest_ok = bool(latest)
    except Exception:
        manifest_ok = False

    policy = fetch_policy()
    if not manifest_ok or policy is None:
        with _force_lock:
            _force_cache.update({
                "loaded": False,
                "force": False,
                "required": False,
                "current": current,
                "latest": latest,
                "target": latest,
                "checked_at": int(time.time()),
                "error": "manifest unavailable" if not manifest_ok else "policy unavailable",
            })
        return _force_snapshot()

    ev = _evaluate_force(latest, current, policy)
    ev["checked_at"] = int(time.time())
    with _force_lock:
        _force_cache.update(ev)
    return _force_snapshot()

def get_force_state() -> dict:
    return _force_snapshot()

def force_gate_active() -> bool:
    return bool(_force_snapshot().get("required"))

def start_policy_loop(interval: int = 600) -> None:

    if os.environ.get("PT_FORCE_POLICY_LOOP") == "0":
        return

    def _loop() -> None:
        time.sleep(15)
        while True:
            try:
                refresh_force_policy()
            except Exception:
                pass
            time.sleep(interval)

    threading.Thread(target=_loop, daemon=True, name="force-policy").start()

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def _safe_label(v: str) -> str:
    return _SAFE_NAME_RE.sub("_", (v or "unknown"))[:60] or "unknown"

_DIRECT_OPENER = build_opener(ProxyHandler({}))

def _http_get(url: str, timeout: int = HTTP_TIMEOUT) -> bytes:
    req = Request(url, headers={
        "User-Agent": "soojoy-pt-updater/1.0",
        "Cache-Control": "no-cache",
    })
    with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
        return resp.read()

def _http_download(url: str, dest: Path, max_bytes: int, on_progress) -> int:
    req = Request(url, headers={"User-Agent": "soojoy-pt-updater/1.0"})
    got = 0
    with _DIRECT_OPENER.open(req, timeout=HTTP_TIMEOUT) as resp, dest.open("wb") as f:
        total = int(resp.headers.get("Content-Length") or 0)
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            got += len(chunk)
            if got > max_bytes:
                raise RuntimeError("更新包超过 60MB 大小上限，已中止")
            f.write(chunk)
            if total and on_progress:
                on_progress(min(0.99, got / total))
    return got

def _set(**kw) -> None:
    with _state_lock:
        _state.update(kw)

def _persist_state() -> None:
    try:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        with _state_lock:
            snap = dict(_state)
        tmp = STATE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(STATE_FILE)
    except OSError:
        pass

def _clear_stale_restart_flag() -> None:

    try:
        if STATE_FILE.is_file():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if data.get("restarting"):
                data["restarting"] = False
                STATE_FILE.write_text(
                    json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
                )
    except (OSError, json.JSONDecodeError):
        pass

_clear_stale_restart_flag()

def _append_log(entry: dict) -> None:
    try:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        entry = dict(entry)
        entry["ts"] = int(time.time())
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass

def get_state() -> dict:
    with _state_lock:
        snap = dict(_state)

    if not snap.get("started_at") and STATE_FILE.is_file():
        try:
            snap["last"] = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return snap

def list_backups() -> dict:
    items = []
    if BACKUP_DIR.is_dir():
        for p in sorted(BACKUP_DIR.glob("app-*.zip"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                st = p.stat()
            except OSError:
                continue
            items.append({"name": p.name, "size": st.st_size, "mtime": int(st.st_mtime)})
    history = []
    if LOG_FILE.is_file():
        try:
            lines = LOG_FILE.read_text(encoding="utf-8").splitlines()[-20:]
            for line in lines:
                try:
                    history.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
    return {"ok": True, "backups": items[:KEEP_BACKUPS], "history": list(reversed(history))}

def fetch_manifest() -> dict:

    global ACTIVE_BASE
    raw = None
    last_err: Exception | None = None
    cands: list[str] = []
    try:
        from . import mirrors

        cands = list(mirrors.bases("update"))
    except Exception:
        cands = []
    for b in RELEASE_BASES:
        if b not in cands:
            cands.append(b)
    for base in cands:
        try:
            raw = _http_get(base + "manifest.json?t=" + str(int(time.time())), timeout=6)
            ACTIVE_BASE = base
            break
        except (URLError, HTTPError, TimeoutError, OSError, RuntimeError) as e:
            last_err = e
            raw = None
            continue
    if raw is None:
        raise RuntimeError(f"所有更新源均不可用（最后错误：{last_err}）")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise RuntimeError(f"manifest.json 不是合法 JSON：{e}") from e
    if not isinstance(data, dict):
        raise RuntimeError("manifest.json 格式错误")
    if not data.get("version"):
        raise RuntimeError("manifest.json 缺少字段 version")

    mode = str(data.get("mode") or "").strip().lower()
    files_base = _safe_base_dir(data.get("files_base") or "")
    has_files = isinstance(data.get("files"), list) and bool(data["files"])

    if mode == "files" or (not mode and files_base and has_files):

        if not files_base:
            raise RuntimeError("files 模式缺少合法的 files_base 字段")
        if not has_files:
            raise RuntimeError("files 模式缺少 files 文件清单")
        data["mode"] = "files"
        data["files_base"] = files_base
        return data

    data["mode"] = "zip"
    for key in ("package", "package_sha256"):
        if not data.get(key):
            raise RuntimeError(f"manifest.json 缺少字段 {key}")
    pkg = str(data["package"])
    if "/" in pkg or "\\" in pkg or ".." in pkg or pkg.startswith("."):
        raise RuntimeError("manifest 中的包名非法")
    return data

def _manifest_entries(manifest: dict) -> list[tuple[str, dict]]:

    out: list[tuple[str, dict]] = []
    for item in manifest.get("files") or []:
        if not isinstance(item, dict):
            continue
        rel = _safe_rel_path(str(item.get("path") or ""))
        if not rel:
            raise RuntimeError(f"清单包含非法文件路径：{item.get('path')!r}")
        out.append((rel, item))
    return out

def _local_file_matches(rel: str, item: dict) -> bool:

    p = APP_DIR / rel
    if not p.is_file():
        return False
    try:
        if item.get("size") and p.stat().st_size != int(item["size"]):
            return False
        want = str(item.get("sha256") or "").lower()
        if want and _sha256_file(p) != want:
            return False
    except OSError:
        return False
    return True

def check_update() -> dict:
    current = current_version()
    try:
        manifest = fetch_manifest()
    except (URLError, HTTPError, TimeoutError, OSError, RuntimeError) as e:

        with _force_lock:
            _force_cache.update({
                "loaded": False, "force": False, "required": False,
                "current": current, "checked_at": int(time.time()),
                "error": "manifest unavailable",
            })
        return {
            "ok": False,
            "current": current,
            "source": ACTIVE_BASE,
            "error": f"无法连接更新源：{e}",
            "force_required": False,
            "force": _force_snapshot(),
        }
    latest = str(manifest["version"])
    newer = is_newer(latest, current)
    same = latest == current

    ahead = (not newer) and (not same)

    mode = manifest.get("mode", "zip")
    file_count = 0
    changed_count = 0
    changed_bytes = 0
    files_base = manifest.get("files_base") or ""
    if mode == "files":
        entries = _manifest_entries(manifest)
        file_count = len(entries)
        for rel, item in entries:
            if not _local_file_matches(rel, item):
                changed_count += 1
                try:
                    changed_bytes += int(item.get("size") or 0)
                except (TypeError, ValueError):
                    pass

    try:
        policy = fetch_policy()
        force = _evaluate_force(latest, current, policy)
    except Exception:
        force = {
            "loaded": False, "force": False, "required": False,
            "message": DEFAULT_FORCE_MESSAGE, "min_version": "",
            "target": latest, "current": current, "latest": latest,
            "updated_at": "", "updated_by": "", "error": "policy evaluate failed",
        }
    force["checked_at"] = int(time.time())
    with _force_lock:
        _force_cache.update(force)

    return {
        "ok": True,
        "current": current,
        "latest": latest,
        "has_update": newer,
        "same_version": same,
        "ahead": ahead,
        "mode": mode,
        "files_base": files_base,
        "file_count": file_count,
        "changed_count": changed_count,
        "changed_bytes": changed_bytes,
        "notes": manifest.get("notes", ""),
        "released_at": manifest.get("released_at", ""),
        "package_size": manifest.get("package_size"),
        "package_sha256": manifest.get("package_sha256"),
        "source": ACTIVE_BASE,
        "checked_at": int(time.time()),
        "force_required": bool(force.get("required")),
        "force": force,
    }

def _iter_app_files(root: Path):
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in EXCLUDE_DIR_NAMES for part in rel.parts):
            continue
        if p.suffix.lower() in EXCLUDE_SUFFIXES:
            continue
        yield p, rel

def _prune_backups() -> None:
    try:
        zips = sorted(BACKUP_DIR.glob("app-*.zip"), key=lambda x: x.stat().st_mtime, reverse=True)
        for old in zips[KEEP_BACKUPS:]:
            old.unlink(missing_ok=True)
    except OSError:
        pass

def make_backup(label_version: str) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = BACKUP_DIR / f"app-{_safe_label(label_version)}-{ts}.zip"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for p, rel in _iter_app_files(APP_DIR):
            zf.write(p, rel.as_posix())
    _prune_backups()
    return dest

def _safe_extract(zf: zipfile.ZipFile, dest: Path) -> None:
    dest = dest.resolve()
    for info in zf.infolist():
        name = info.filename.replace("\\", "/")
        if not name or name.endswith("/"):
            continue
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in Path(name).parts:
            raise RuntimeError(f"压缩包包含非法路径：{info.filename}")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise RuntimeError(f"压缩包包含符号链接，已拒绝：{info.filename}")
        target = (dest / name).resolve()
        if target != dest and dest not in target.parents:
            raise RuntimeError(f"压缩包路径越界：{info.filename}")
        zf.extract(info, dest)

def _verify_manifest_files(staging: Path, files) -> None:
    if not isinstance(files, list):
        return
    for item in files:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        rel = str(item["path"]).replace("\\", "/")
        p = (staging / rel).resolve()
        if not p.is_file():
            raise RuntimeError(f"更新包缺少清单文件：{rel}")
        if item.get("sha256"):
            actual = _sha256_file(p)
            if actual != str(item["sha256"]).lower():
                raise RuntimeError(f"文件 SHA256 校验失败：{rel}")
        if item.get("size") and p.stat().st_size != int(item["size"]):
            raise RuntimeError(f"文件大小不符：{rel}")

def _compile_check(staging: Path) -> None:
    ok = compileall.compile_dir(str(staging), quiet=1, maxlevels=30, force=True)
    if not ok:
        raise RuntimeError("新包 Python 语法检查未通过，已中止更新（当前版本未改动）")

def _apply_staging(staging: Path) -> int:
    copied = 0
    for src, rel in _iter_app_files(staging):
        dst = APP_DIR / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied += 1

    for d in APP_DIR.rglob("__pycache__"):
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
    return copied

def _restore_backup(backup_zip: Path) -> int:

    staging = STAGING_ROOT / f"rollback-{int(time.time())}"
    staging.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(backup_zip) as zf:
            bad = zf.testzip()
            if bad:
                raise RuntimeError(f"备份压缩包损坏：{bad}")
            _safe_extract(zf, staging)
        _compile_check(staging)
        return _apply_staging(staging)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

def _schedule_restart(delay: float = 2.0) -> None:
    def _do() -> None:
        time.sleep(delay)
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:
            os._exit(0)
        time.sleep(8)
        os._exit(0)

    threading.Thread(target=_do, daemon=True).start()

def start_update(force: bool = False) -> tuple[bool, str]:
    with _state_lock:
        if _state.get("running"):
            return False, "更新正在进行中，请等待完成"
        _state.update({
            "running": True, "stage": "check", "percent": 2,
            "message": "正在检查更新…", "current": current_version(), "latest": "",
            "started_at": int(time.time()), "finished_at": 0, "ok": None,
            "error": "", "backup": "", "restarting": False,
        })
    threading.Thread(target=_run_update, args=(force,), daemon=True).start()
    return True, ""

def _run_update(force: bool) -> None:
    backup_path: Path | None = None
    current = current_version()
    try:
        _set(stage="check", percent=5, message="获取版本清单…")
        manifest = fetch_manifest()
        latest = str(manifest["version"])
        _set(latest=latest, current=current)
        if not force and not is_newer(latest, current):
            if latest == current:
                raise RuntimeError(f"当前已是最新版本 {current}，无需更新")
            raise RuntimeError(
                f"本地版本 {current} 高于线上 {latest}（该版本尚未发布），无需更新；"
                "如需回到线上版本请使用备份回滚。"
            )

        if manifest.get("mode") == "files":
            _run_files_update(manifest, current, force)
            return

        _set(stage="download", percent=14, message=f"下载更新包 {manifest['package']} …")
        STAGING_ROOT.mkdir(parents=True, exist_ok=True)
        tmp_zip = STAGING_ROOT / f"pkg-{int(time.time())}.zip"
        url = ACTIVE_BASE + str(manifest["package"])

        def _dl_progress(pct: float) -> None:
            _set(percent=14 + int(pct * 30), message=f"下载更新包… {int(pct * 100)}%")

        got = _http_download(url, tmp_zip, MAX_PACKAGE_BYTES, _dl_progress)
        if manifest.get("package_size") and got != int(manifest["package_size"]):
            raise RuntimeError("更新包大小与清单不符，已中止")
        if manifest.get("package_sha256"):
            actual = _sha256_file(tmp_zip)
            if actual != str(manifest["package_sha256"]).lower():
                raise RuntimeError("更新包 SHA256 校验失败，已中止")

        _set(stage="extract", percent=48, message="解压并校验文件清单…")
        staging = STAGING_ROOT / f"ext-{int(time.time())}"
        staging.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(tmp_zip) as zf:
            bad = zf.testzip()
            if bad:
                raise RuntimeError(f"更新包损坏：{bad}")
            _safe_extract(zf, staging)
        _verify_manifest_files(staging, manifest.get("files") or [])
        _compile_check(staging)

        _set(stage="backup", percent=62, message="备份当前版本…")
        backup_path = make_backup(current)
        _set(backup=backup_path.name)

        _set(stage="replace", percent=74, message="替换程序文件…")
        try:
            copied = _apply_staging(staging)
        except Exception as e:
            _set(message="替换失败，正在自动回滚到备份…")
            if backup_path and backup_path.is_file():
                _restore_backup(backup_path)
            raise RuntimeError(f"替换文件失败，已自动回滚：{e}") from e

        shutil.rmtree(staging, ignore_errors=True)
        tmp_zip.unlink(missing_ok=True)

        _append_log({
            "action": "update", "ok": True, "from": current, "to": latest,
            "backup": backup_path.name if backup_path else "", "files": copied,
        })
        _set(
            stage="restart", percent=100, restarting=True, running=False, ok=True,
            message=f"已更新到 {latest}，服务正在重启…", finished_at=int(time.time()),
        )
        _persist_state()
        _schedule_restart()
    except Exception as e:
        msg = str(e) or type(e).__name__
        _append_log({
            "action": "update", "ok": False, "from": current,
            "backup": backup_path.name if backup_path else "", "error": msg,
        })
        _set(
            running=False, ok=False, stage="error", percent=100,
            message="更新失败：" + msg, error=msg, finished_at=int(time.time()),
        )
        _persist_state()
    finally:

        pass

def _run_files_update(manifest: dict, current: str, force: bool) -> None:

    backup_path: Path | None = None
    latest = str(manifest.get("version") or "")
    try:
        files_base = _safe_base_dir(manifest.get("files_base") or "")
        if not files_base:
            raise RuntimeError("files 模式缺少合法的 files_base")
        entries = _manifest_entries(manifest)
        if not entries:
            raise RuntimeError("files 模式缺少 files 文件清单")

        STAGING_ROOT.mkdir(parents=True, exist_ok=True)
        staging = STAGING_ROOT / f"files-{int(time.time())}"
        staging.mkdir(parents=True, exist_ok=True)

        todo: list[tuple[str, dict]] = []
        total_bytes = 0
        for rel, item in entries:
            if not force and _local_file_matches(rel, item):
                continue
            todo.append((rel, item))
            try:
                total_bytes += int(item.get("size") or 0)
            except (TypeError, ValueError):
                pass
        if total_bytes > MAX_PACKAGE_BYTES:
            raise RuntimeError("本次增量文件总大小超过 60MB 上限，已中止")

        if not todo:
            _set(stage="download", percent=50, message="本地文件与清单完全一致，无需下载")
        else:
            _set(
                stage="download", percent=16,
                message=f"对比完成：需下载 {len(todo)} 个文件（约 {total_bytes / 1024:.0f} KB）…",
            )
            span = max(1, int(34 / len(todo)))
            for idx, (rel, item) in enumerate(todo, start=1):
                url = ACTIVE_BASE + files_base + "/" + quote(rel, safe="/")
                dest = staging / rel
                dest.parent.mkdir(parents=True, exist_ok=True)

                def _progress(pct: float, _idx=idx, _rel=rel) -> None:
                    base = 16 + int(34 * (_idx - 1) / max(1, len(todo)))
                    _set(percent=min(50, base + int(pct * span)),
                         message=f"下载 {_rel}（{_idx}/{len(todo)}）")

                got = _http_download(url, dest, MAX_FILE_BYTES, _progress)
                if item.get("size") and got != int(item["size"]):
                    raise RuntimeError(f"文件大小不符：{rel}（{got} != {item['size']}）")
                if item.get("sha256"):
                    actual = _sha256_file(dest)
                    if actual != str(item["sha256"]).lower():
                        raise RuntimeError(f"文件 SHA256 校验失败：{rel}")
                _set(percent=16 + int(34 * idx / len(todo)),
                     message=f"已下载 {rel}（{idx}/{len(todo)}）")

        _set(stage="extract", percent=54, message="校验文件并做 Python 语法检查…")
        if todo:
            _verify_manifest_files(staging, [item for _, item in todo])
            _compile_check(staging)

        _set(stage="backup", percent=64, message="备份当前版本…")
        backup_path = make_backup(current)
        _set(backup=backup_path.name)

        _set(stage="replace", percent=76, message="替换程序文件…")
        copied = 0
        try:
            for rel, _item in todo:
                src = staging / rel
                if not src.is_file():
                    continue
                dst = APP_DIR / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                copied += 1

            for d in APP_DIR.rglob("__pycache__"):
                if d.is_dir():
                    shutil.rmtree(d, ignore_errors=True)
        except Exception as e:
            _set(message="替换失败，正在自动回滚到备份…")
            if backup_path and backup_path.is_file():
                _restore_backup(backup_path)
            raise RuntimeError(f"替换文件失败，已自动回滚：{e}") from e

        shutil.rmtree(staging, ignore_errors=True)
        try:
            LAST_MANIFEST_FILE.parent.mkdir(parents=True, exist_ok=True)
            LAST_MANIFEST_FILE.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            pass

        _append_log({
            "action": "update-files", "ok": True, "from": current, "to": latest,
            "backup": backup_path.name if backup_path else "",
            "files": copied, "changed": len(todo), "force": bool(force),
        })
        _set(
            stage="restart", percent=100, restarting=True, running=False, ok=True,
            message=(f"已增量更新到 {latest}（替换 {copied} 个文件），服务正在重启…"
                     if copied else f"已是 {latest}，服务正在重启…"),
            finished_at=int(time.time()),
        )
        _persist_state()
        _schedule_restart()
    except Exception as e:
        msg = str(e) or type(e).__name__
        _append_log({
            "action": "update-files", "ok": False, "from": current, "to": latest,
            "backup": backup_path.name if backup_path else "", "error": msg,
        })
        _set(
            running=False, ok=False, stage="error", percent=100,
            message="更新失败：" + msg, error=msg, finished_at=int(time.time()),
        )
        _persist_state()

def start_rollback(backup_name: str) -> tuple[bool, str]:
    name = (backup_name or "").strip()
    if not re.fullmatch(r"app-[A-Za-z0-9._-]+\.zip", name) or ".." in name:
        return False, "备份文件名非法"
    backup = (BACKUP_DIR / name).resolve()
    try:
        backup.relative_to(BACKUP_DIR.resolve())
    except ValueError:
        return False, "备份路径非法"
    if not backup.is_file():
        return False, "备份不存在"
    with _state_lock:
        if _state.get("running"):
            return False, "更新/回滚正在进行中"
        _state.update({
            "running": True, "stage": "rollback", "percent": 2,
            "message": f"正在回滚到 {name} …", "current": current_version(), "latest": "",
            "started_at": int(time.time()), "finished_at": 0, "ok": None,
            "error": "", "backup": name, "restarting": False,
        })
    threading.Thread(target=_run_rollback, args=(backup,), daemon=True).start()
    return True, ""

def _run_rollback(backup: Path) -> None:
    current = current_version()
    safety = None
    try:
        _set(stage="backup", percent=12, message="先备份当前版本（回滚保险）…")
        safety = make_backup(f"pre-rollback-{current}")
        _set(backup=backup.name)
        _set(stage="replace", percent=35, message="恢复备份文件…")
        copied = _restore_backup(backup)
        _append_log({
            "action": "rollback", "ok": True, "from": current,
            "to": backup.name, "safety_backup": safety.name if safety else "", "files": copied,
        })
        _set(
            stage="restart", percent=100, restarting=True, running=False, ok=True,
            message=f"已回滚到 {backup.name}，服务正在重启…", finished_at=int(time.time()),
        )
        _persist_state()
        _schedule_restart()
    except Exception as e:
        msg = str(e) or type(e).__name__
        _append_log({
            "action": "rollback", "ok": False, "from": current,
            "backup": backup.name, "safety_backup": safety.name if safety else "", "error": msg,
        })
        _set(
            running=False, ok=False, stage="error", percent=100,
            message="回滚失败：" + msg, error=msg, finished_at=int(time.time()),
        )
        _persist_state()
