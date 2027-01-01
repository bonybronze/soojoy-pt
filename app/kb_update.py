from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from . import config, hexbrain_fetch, honeypot, skill_kb
from .kali import kali

try:
    from . import payload_index
except Exception:
    payload_index = None

DATA_DIR = Path(config.settings.data_dir)
STATE_PATH = DATA_DIR / "kb-versions.json"
SKILLS_ROOT = Path(config.settings.skills_kb_dir)
SKILLS_INCOMING = Path(os.getenv("SKILLS_INCOMING_DIR", str(DATA_DIR / "skills-incoming")))
SKILLS_PACK_MANIFEST = os.getenv(
    "SKILLS_PACK_MANIFEST_URL", "https://www.soojoy.net/pentest/kb/skills-pack.json"
)
CVE_ROOT = Path(os.getenv("CVE_DB_DIR", str(DATA_DIR / "cve")))
CVE_MANIFEST_URL = os.getenv(
    "CVE_DB_MANIFEST_URL", "https://www.soojoy.net/pentest/cve/manifest.json"
)
HONEYPOT_ROOT = Path(os.getenv("HONEYPOT_DIR", str(DATA_DIR / "honeypot")))
HONEYPOT_SOURCES = [
    "https://cdn.jsdelivr.net/gh/referefref/honeydet@master/signatures.yaml",
    "https://raw.githubusercontent.com/referefref/honeydet/master/signatures.yaml",
]
HONEYPOT_MIRRORS = [
    "http://221.13.65.143:10240/pentest/honeypot/fingerprints.json",
    "https://www.soojoy.net/pentest/honeypot/fingerprints.json",
]
HEXBRAIN_DB = Path(config.settings.hexbrain_db)

ALL_TASKS = ("payload", "skills", "hexbrain", "cve", "honeypot")
TASK_CN = {
    "payload": "Kali payload（nuclei 模板 / ExploitDB）",
    "skills": "安全技能知识库",
    "hexbrain": "HexBrain 案例库",
    "cve": "NVD 全量 CVE 库",
    "honeypot": "蜜罐指纹库",
}
WEEK_SECONDS = 7 * 24 * 3600

_RUNNING: dict[str, float] = {}
_STATE_LOCK = asyncio.Lock()
_SCHEDULER_STARTED = False

def _log(msg: str) -> None:
    print(f"[kb] {msg}", flush=True)

def _empty_state() -> dict[str, Any]:
    return {"updated_at": 0, "next_run": 0, "tasks": {}, "version": 1}

def load_state() -> dict[str, Any]:
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("tasks"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return _empty_state()

def _save_state(state: dict[str, Any]) -> None:
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, STATE_PATH)
    except OSError as e:
        _log(f"状态写入失败：{e}")

def running() -> list[str]:
    return sorted(_RUNNING)

def _file_meta(path: Path) -> dict[str, Any]:
    try:
        st = path.stat()
    except OSError:
        return {"exists": False}
    return {
        "exists": True,
        "bytes": st.st_size,
        "mtime": st.st_mtime,
        "mtime_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
    }

def _skills_stats() -> dict[str, Any]:
    try:
        st = skill_kb.stats()
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    total = int(st.get("total") or 0)
    return {
        "ok": bool(st.get("available")),
        "available": bool(st.get("available")),
        "total": total,
        "builtin": int(st.get("builtin") or 0),
        "custom": int(st.get("custom") or 0),
        "root": str(SKILLS_ROOT),
        "index": _file_meta(SKILLS_ROOT / "index.csv"),
        "mtime_str": _file_meta(SKILLS_ROOT).get("mtime_str", ""),
    }

def _hexbrain_stats() -> dict[str, Any]:
    out: dict[str, Any] = {"installed": HEXBRAIN_DB.is_file(), **_file_meta(HEXBRAIN_DB)}
    vj = HEXBRAIN_DB.parent / "version.json"
    if vj.is_file():
        try:
            v = json.loads(vj.read_text(encoding="utf-8"))
            for k in ("reports", "cves", "payloads", "subdomains", "fetched_at"):
                if k in v:
                    out[k] = v[k]
            out["warnings"] = v.get("warnings") or []
        except (OSError, json.JSONDecodeError):
            pass
    return out

def _cve_stats() -> dict[str, Any]:
    gz = CVE_ROOT / "cve_db.jsonl.gz"
    meta: dict[str, Any] = {}
    mf = CVE_ROOT / "meta.json"
    if mf.is_file():
        try:
            meta = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
    return {"installed": gz.is_file(), **_file_meta(gz), **meta}

def _honeypot_stats() -> dict[str, Any]:
    fp = HONEYPOT_ROOT / "fingerprints.json"
    meta: dict[str, Any] = {}
    if fp.is_file():
        try:
            meta = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
    return {
        "installed": fp.is_file(),
        **_file_meta(fp),
        "version": meta.get("version") or "",
        "count": int(meta.get("count") or 0),
        "families": int(meta.get("families") or 0),
        "passive": len(meta.get("passive") or []),
        "source": meta.get("source") or "",
        "fetched_at": meta.get("fetched_at") or "",
    }

def stats() -> dict[str, Any]:
    state = load_state()
    tasks = state.get("tasks") or {}
    rows = []
    live = {
        "payload": state.get("payload") or {},
        "skills": _skills_stats(),
        "hexbrain": _hexbrain_stats(),
        "cve": _cve_stats(),
        "honeypot": _honeypot_stats(),
    }
    for name in ALL_TASKS:
        t = tasks.get(name) or {}
        rows.append({
            "id": name,
            "name": TASK_CN[name],
            "ok": bool(t.get("ok")),
            "at": float(t.get("at") or 0),
            "at_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(float(t.get("at") or 0)))
            if t.get("at") else "从未更新",
            "duration": float(t.get("duration") or 0),
            "error": str(t.get("error") or "")[:400],
            "detail": t.get("detail") or {},
            "live": live.get(name) or {},
            "running": name in _RUNNING,
        })
    return {
        "ok": True,
        "updated_at": float(state.get("updated_at") or 0),
        "updated_at_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(float(state.get("updated_at") or 0)))
        if state.get("updated_at") else "从未更新",
        "next_run": float(state.get("next_run") or 0),
        "next_run_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(float(state.get("next_run") or 0)))
        if state.get("next_run") else "",
        "auto": bool(_auto_enabled()),
        "running": running(),
        "tasks": rows,
    }

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_APT_MIRROR = os.getenv("KB_APT_MIRROR", "http://mirrors.tuna.tsinghua.edu.cn/kali")
_APT_MIRROR_CMD = (
    "set -e; "
    f"echo 'deb {_APT_MIRROR} kali-rolling main contrib non-free non-free-firmware' "
    "> /etc/apt/sources.list; "
    "mkdir -p /etc/apt/sources.list.d; "
    "for f in /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do "
    "[ -e \"$f\" ] && mv -f \"$f\" /root/ 2>/dev/null || true; done; "
    "grep -m1 '^deb' /etc/apt/sources.list"
)

_TPL_MIRRORS = [
    "https://ghproxy.net/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip",
    "https://gh-proxy.com/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip",
]
_TPL_FALLBACK_CMD = (
    "set -e; "
    "command -v unzip >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y unzip >/dev/null; "
    "rm -rf /tmp/nt /tmp/nt.zip; "
    "curl -fL --retry 2 --max-time 800 -o /tmp/nt.zip '{url}'; "
    "mkdir -p /tmp/nt && unzip -q /tmp/nt.zip -d /tmp/nt; "
    "mkdir -p /data; rm -rf /data/nuclei-templates; "
    "mv /tmp/nt/nuclei-templates-main /data/nuclei-templates; "
    "mkdir -p /root/.local; ln -sfn /data/nuclei-templates /root/.local/nuclei-templates; "
    "find /data/nuclei-templates -name '*.yaml' | wc -l"
)

TPL_ROOT = "/data/nuclei-templates"

async def _template_count() -> int:
    try:
        cnt = await kali.run_simple(
            f"find {TPL_ROOT} /root/.local/nuclei-templates /root/nuclei-templates "
            "-name '*.yaml' 2>/dev/null | wc -l",
            timeout=90,
        )
        return int((cnt or "0").strip().splitlines()[-1] or 0)
    except Exception:
        return 0

async def _kali_status_bundle() -> dict[str, Any]:

    detail: dict[str, Any] = {}
    try:
        ver = await kali.run_simple("nuclei -version 2>&1 | head -5", timeout=60)
        detail["nuclei_version"] = _ANSI_RE.sub("", " ".join((ver or "").split()))[:160]
    except Exception as e:
        detail["nuclei_version"] = f"(获取失败：{type(e).__name__})"
    try:
        cnt = await kali.run_simple(
            f"find {TPL_ROOT} /root/.local/nuclei-templates /root/nuclei-templates "
            "-name '*.yaml' 2>/dev/null | wc -l",
            timeout=90,
        )
        detail["templates"] = int((cnt or "0").strip().splitlines()[-1] or 0)
    except Exception:
        detail["templates"] = 0
    try:
        dt = await kali.run_simple(
            f"find {TPL_ROOT} -type f -printf '%TY-%Tm-%Td %TH:%TM\\n' "
            "2>/dev/null | sort | tail -1",
            timeout=90,
        )
        detail["templates_date"] = (dt or "").strip()
    except Exception:
        detail["templates_date"] = ""
    try:
        edb = await kali.run_simple(
            "git -C /usr/share/exploitdb log -1 --format='%h %ci' 2>/dev/null || "
            "(dpkg -s exploitdb 2>/dev/null | grep -E '^Version' | cut -d' ' -f2)",
            timeout=40,
        )
        detail["exploitdb"] = " ".join((edb or "").split())[:120]
    except Exception:
        detail["exploitdb"] = ""
    return detail

async def _run_payload(log: list[str]) -> dict[str, Any]:
    steps = [
        ("Kali 国内源", _APT_MIRROR_CMD, 120),
        ("apt 索引", "DEBIAN_FRONTEND=noninteractive apt-get update -qq", 420),
        ("nuclei 安装", "command -v nuclei >/dev/null || "
                       "DEBIAN_FRONTEND=noninteractive apt-get install -y nuclei", 900),
        ("nuclei 模板", "nuclei -update-templates -silent -nc 2>&1 | tail -5", 150),
        ("ExploitDB 安装", "command -v searchsploit >/dev/null || "
                          "DEBIAN_FRONTEND=noninteractive apt-get install -y exploitdb", 900),
    ]
    for label, cmd, tmo in steps:
        log.append(f"· {label} …")
        try:
            out = await kali.run_simple(cmd, timeout=tmo)
        except Exception as e:
            out = f"(异常：{type(e).__name__}: {e})"
        tail = " ".join((out or "").split())[-160:]
        log.append(f"  {label} 完成 {tail}")

    tpl_now = await _template_count()
    if tpl_now <= 0:
        for url in _TPL_MIRRORS:
            log.append(f"· 模板兜底拉取 {url}")
            try:
                out = await kali.run_simple(_TPL_FALLBACK_CMD.format(url=url), timeout=900)
                log.append(f"  {out or ''}"[:200])
            except Exception as e:
                log.append(f"  失败：{type(e).__name__}: {e}")
                continue
            if await _template_count() > 0:
                break
    detail = await _kali_status_bundle()
    log.append("· 在线 payload 索引（EDB / nuclei / MSF / PoC）…")
    if payload_index is None:
        detail["index"] = {}
        log.append("  本版无在线索引模块，跳过")
    else:
        try:
            idx = await asyncio.to_thread(payload_index.refresh, True, log)
        except Exception as e:
            idx = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        if idx.get("ok"):
            cnt = idx.get("meta") or {}
            detail["index"] = cnt
            log.append(
                f"  在线索引就绪：{cnt.get('cves') or 0} 条 CVE（EDB {cnt.get('edb') or 0} / "
                f"nuclei {cnt.get('nuc') or 0} / MSF {cnt.get('msf') or 0} / PoC {cnt.get('poc') or 0}），"
                f"版本 {cnt.get('version') or '未知'}"
            )
        else:
            detail["index"] = {}
            log.append(f"  在线索引未更新：{idx.get('error') or '-'} {(idx.get('detail') or [''])[0]}")
    ok = int(detail.get("templates") or 0) > 0 and bool(detail.get("exploitdb"))
    err = ""
    if not ok:
        missing = []
        if not int(detail.get("templates") or 0):
            missing.append("nuclei 模板")
        if not detail.get("exploitdb"):
            missing.append("ExploitDB")
        err = f"{'、'.join(missing)} 未就绪（检查 Kali 软件源/网络）"
    return {"ok": ok, "detail": detail, "error": err}

def _import_skill_dirs(src: Path, root: Path, limit: int = 4000) -> tuple[int, int]:

    imported = skipped = 0
    if not src.is_dir():
        return 0, 0
    queue = [src]

    while queue and imported < limit:
        base = queue.pop(0)
        for d in sorted(base.iterdir()):
            if not d.is_dir():
                continue
            if (d / "SKILL.md").is_file():
                dst = root / d.name
                if dst.exists():
                    skipped += 1
                    continue
                try:
                    shutil.copytree(d, dst)
                    imported += 1
                except (OSError, shutil.Error):
                    skipped += 1
            elif any((c / "SKILL.md").is_file() for c in d.iterdir() if c.is_dir()):
                queue.append(d)
    return imported, skipped

async def _download(url: str, dest: Path, max_bytes: int = 400 * 1024 * 1024) -> tuple[str, int]:
    h = hashlib.sha256()
    done = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, read=300.0), follow_redirects=True) as c:
        async with c.stream("GET", url) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                async for chunk in r.aiter_bytes(1 << 20):
                    done += len(chunk)
                    if done > max_bytes:
                        raise RuntimeError(f"下载超过上限 {max_bytes} 字节")
                    h.update(chunk)
                    f.write(chunk)
    return h.hexdigest(), done

async def _run_skills(log: list[str]) -> dict[str, Any]:
    root = SKILLS_ROOT
    root.mkdir(parents=True, exist_ok=True)
    imported = skipped = 0
    source = ""
    if SKILLS_INCOMING.is_dir() and any(SKILLS_INCOMING.iterdir()):
        imported, skipped = _import_skill_dirs(SKILLS_INCOMING, root)
        source = str(SKILLS_INCOMING)
        log.append(f"· 从本地待导入目录导入：新增 {imported}，跳过 {skipped}")
    if imported == 0:

        try:
            man: dict[str, Any] = {}
            man_url = ""
            async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, read=180.0), follow_redirects=True) as c:
                for u in _skills_manifests():
                    log.append(f"· 读取技能包清单 {u}")
                    try:
                        obj = (await c.get(u)).json()
                        if isinstance(obj, dict) and obj.get("url"):
                            man = obj
                            man_url = u
                            break
                    except Exception as e:
                        log.append(f"· 清单不可用：{type(e).__name__}")
            if not man:
                raise RuntimeError("技能包清单全部不可用")
            url = man.get("url") or "skills-pack.zip"
            if not str(url).startswith("http"):
                url = man_url.rsplit("/", 1)[0] + "/" + str(url).lstrip("/")
            log.append(f"· 下载站点技能包 {url}")
            tmp_zip = SKILLS_INCOMING / ".skills-pack.zip.tmp"
            sha, size = await _download(url, tmp_zip, max_bytes=120 * 1024 * 1024)
            want = str(man.get("sha256") or "")
            if want and sha.lower() != want.lower():
                tmp_zip.unlink(missing_ok=True)
                raise RuntimeError(f"技能包校验失败（sha256 {sha[:12]} != {want[:12]}）")
            log.append(f"· 技能包 {size / 1048576:.1f} MB 校验通过，解压中 …")
            extract_to = SKILLS_INCOMING / "_pack"
            if extract_to.exists():
                shutil.rmtree(extract_to, ignore_errors=True)
            extract_to.mkdir(parents=True, exist_ok=True)
            import zipfile

            with zipfile.ZipFile(tmp_zip) as z:
                z.extractall(extract_to)
            tmp_zip.unlink(missing_ok=True)
            imported, skipped = _import_skill_dirs(extract_to, root)
            source = url
            log.append(f"· 导入完成：新增 {imported}，跳过 {skipped}")
            shutil.rmtree(extract_to, ignore_errors=True)
        except Exception as e:
            log.append(f"· 站点技能包不可用：{type(e).__name__}: {e}")
    if imported or skipped:
        r = skill_kb.reload()
        log.append(f"· 索引已重建：{r.get('total')} 条")
    st = _skills_stats()
    ok = st.get("total", 0) > 0
    return {
        "ok": ok,
        "detail": {"total": st.get("total", 0), **st, "source": source,
                   "imported": imported, "skipped": skipped},
        "error": "" if ok else "技能库仍为空：本地无待导入目录，且站点技能包不可用",
    }

async def _run_hexbrain(log: list[str], force: bool = False) -> dict[str, Any]:
    if not HEXBRAIN_DB.is_file() and not force and not _mirror_urls("hexbrain", "hexbrain.db.gz"):
        return {"ok": True, "skipped": True, "detail": _hexbrain_stats(),
                "error": "库未安装且无镜像源，按策略不直连 GitHub 拉 126MB（可在页面点「安装/强制更新」）"}
    log.append("· 拉取 HexBrain 库（校验失败自动保留旧库）…")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "app.hexbrain_fetch", *(["--force"] if force else []),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    out_buf: list[str] = []

    async def pump():
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            txt = line.decode("utf-8", "ignore").rstrip()
            out_buf.append(txt)
            if len(out_buf) > 200:
                out_buf.pop(0)
            log.append("  " + txt)

    await asyncio.gather(pump(), proc.wait())
    ok = proc.returncode == 0
    st = _hexbrain_stats()
    return {"ok": ok, "detail": st,
            "error": "" if ok else (" ".join(out_buf[-3:])[:400] or f"hexbrain_fetch 退出码 {proc.returncode}")}

def _count_jsonl_gz(path: Path, hash_gz: bool = True) -> tuple[int, str]:
    h = hashlib.sha256()
    count = 0
    with open(path, "rb") as raw:
        if hash_gz:
            for block in iter(lambda: raw.read(1 << 20), b""):
                h.update(block)
            raw.seek(0)
        with gzip.open(raw, "rb") as gz:
            for line in gz:
                if line.strip():
                    count += 1
    return count, h.hexdigest()

def _mirror_urls(channel: str, tail: str) -> list[str]:
    try:
        from . import mirrors

        return mirrors.manifest_urls(channel, tail)
    except Exception:
        return []

def _cve_manifests() -> list[str]:
    out = _mirror_urls("cve", "manifest.json")
    if CVE_MANIFEST_URL not in out:
        out.append(CVE_MANIFEST_URL)
    return out

def _skills_manifests() -> list[str]:
    out = _mirror_urls("skills", "skills-pack.json")
    if SKILLS_PACK_MANIFEST not in out:
        out.append(SKILLS_PACK_MANIFEST)
    return out

async def _run_cve(log: list[str]) -> dict[str, Any]:
    cands = _cve_manifests()
    man: dict[str, Any] = {}
    man_url = ""
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, read=60.0), follow_redirects=True) as c:
        for u in cands:
            log.append(f"· 读取清单 {u}")
            try:
                r = await c.get(u)
                r.raise_for_status()
                obj = r.json()
                if isinstance(obj, dict) and obj.get("sha256"):
                    man = obj
                    man_url = u
                    break
            except Exception as e:
                log.append(f"· 清单不可用：{type(e).__name__}")
        if not man:
            return {"ok": False, "detail": _cve_stats(), "error": "全部清单地址不可用，保留旧库"}
    version = str(man.get("version") or "")
    want_sha = str(man.get("sha256") or "").lower()
    want_count = int(man.get("count") or 0)
    url = str(man.get("url") or "cve_db.jsonl.gz")
    if not url.startswith("http"):
        url = man_url.rsplit("/", 1)[0] + "/" + url.lstrip("/")
    local_meta_path = CVE_ROOT / "meta.json"
    local_meta: dict[str, Any] = {}
    if local_meta_path.is_file():
        try:
            local_meta = json.loads(local_meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            local_meta = {}
    if want_sha and local_meta.get("sha256") == want_sha and (CVE_ROOT / "cve_db.jsonl.gz").is_file():
        log.append(f"· 已是最新（{version or 'unknown'}），跳过下载")
        return {"ok": True, "detail": _cve_stats(), "error": ""}
    CVE_ROOT.mkdir(parents=True, exist_ok=True)
    tmp = CVE_ROOT / ".cve_db.jsonl.gz.tmp"
    log.append(f"· 下载 {url}")
    sha, size = await _download(url, tmp, max_bytes=1024 * 1024 * 1024)
    if want_sha and sha != want_sha:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "detail": _cve_stats(),
                "error": f"sha256 校验失败（{sha[:12]} != {want_sha[:12]}），保留旧库"}
    log.append(f"· {size / 1048576:.1f} MB，校验行数与 gzip 完整性 …")
    try:
        count, _ = await asyncio.to_thread(_count_jsonl_gz, tmp, False)
    except (OSError, EOFError, gzip.BadGzipFile) as e:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "detail": _cve_stats(), "error": f"库文件损坏（{e}），保留旧库"}
    if want_count and count != want_count:
        tmp.unlink(missing_ok=True)
        return {"ok": False, "detail": _cve_stats(),
                "error": f"CVE 条数不符（{count} != {want_count}），保留旧库"}
    final = CVE_ROOT / "cve_db.jsonl.gz"
    if final.is_file():
        try:
            bak = CVE_ROOT / "cve_db.jsonl.gz.bak"
            bak.unlink(missing_ok=True)
            final.replace(bak)
        except OSError:
            pass
    os.replace(tmp, final)
    meta = {
        "version": version or datetime.now().strftime("%Y%m%d"),
        "count": count,
        "sha256": sha,
        "bytes": size,
        "downloaded_at": time.time(),
        "downloaded_at_str": time.strftime("%Y-%m-%d %H:%M"),
        "source": url,
    }
    local_meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log.append(f"· 安装完成：{count} 条 CVE")
    try:
        from . import cve_db

        cve_db.reset_cache()
    except Exception:
        pass
    return {"ok": True, "detail": meta, "error": ""}

_KNOWN_FAMILIES: list[tuple[str, str]] = [
    (r"cowrie", "Cowrie"), (r"kippo", "Kippo"), (r"dionaea", "Dionaea"), (r"conpot", "Conpot"),
    (r"glastopf", "Glastopf"), (r"honeyd\b", "Honeyd"), (r"hfish", "HFish"),
    (r"opencanary|canarytoken|canary\s*token", "OpenCanary/CanaryToken"), (r"thinkst", "Thinkst Canary"),
    (r"t-?pot", "T-Pot"), (r"elastic\s*honey", "Elastic Honey"), (r"wordpot", "WordPot"),
    (r"wowhoneypot", "WOWHoneypot"), (r"honeypy", "HoneyPy"), (r"hellpot", "HellPot"),
    (r"endlessh", "Endlessh"), (r"mailoney", "Mailoney"), (r"\bdbf\b", "DBF"),
    (r"bearftp", "BearFTP"), (r"ftphoney|ftp-?honey", "FTPHoney"), (r"node-ftp", "node-ftp-honeypot"),
    (r"twisted", "Twisted 蜜罐"), (r"imap-honey", "imap-honey"), (r"smtp-honey", "smtp-honey"),
    (r"express", "Express 蜜罐"), (r"gaspot", "Gaspot"), (r"mtpot", "MTPot"), (r"amun", "Amun"),
    (r"nepenthes", "Nepenthes"), (r"heralding", "Heralding"), (r"honssh", "HonSSH"),
    (r"ssh-?honey", "SSH Honey"), (r"sentrypeer", "SentryPeer"), (r"h0neytr4p", "h0neytr4p"),
]

def _family_of(text: str) -> str:
    low = (text or "").lower()
    for pat, name in _KNOWN_FAMILIES:
        if re.search(pat, low):
            return name
    return "其他（未归类）"

def _parse_honeydet(text: str) -> dict[str, Any]:
    import yaml

    data = yaml.safe_load(text) or {}
    sigs = data.get("signatures") or []
    passive: list[dict[str, Any]] = []
    families: set[str] = set()
    clean: list[dict[str, Any]] = []
    for sig in sigs:
        if not isinstance(sig, dict):
            continue
        name = str(sig.get("name") or "").strip()
        if not name:
            continue
        comment = str(sig.get("comment") or "")
        family = _family_of(f"{name} {comment}")
        families.add(family)
        steps = []
        for st in sig.get("steps") or []:
            if not isinstance(st, dict):
                continue
            steps.append({
                "input_type": st.get("input_type") or "string",
                "input": str(st.get("input") or "")[:400],
                "match_type": st.get("output_match_type") or "string",
                "output": str(st.get("output") or "")[:400],
                "invert": bool(st.get("invert_match")),
            })

            out = str(st.get("output") or "")
            if (
                str(sig.get("confidence") or "").lower() == "high"
                and not st.get("invert_match")
                and (st.get("output_match_type") or "") in ("string", "regex")
                and len(out.strip()) >= 14
                and not out.strip().isdigit()
                and not honeypot.weak_pattern(out.strip())
            ):
                passive.append({
                    "label": f"{family} 指纹",
                    "family": family,
                    "signature": name,
                    "pattern": out.strip()[:200],
                    "regex": bool(st.get("output_match_type") == "regex"),
                })
        clean.append({
            "name": name,
            "family": family,
            "port": sig.get("port"),
            "proto": str(sig.get("proto") or "").lower(),
            "confidence": str(sig.get("confidence") or ""),
            "comment": comment[:300],
            "steps": steps,
        })

    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for p in passive:
        if p["pattern"] in seen:
            continue
        seen.add(p["pattern"])
        uniq.append(p)
    return {"signatures": clean, "passive": uniq, "families": sorted(families)}

def _honeypot_urls() -> list[str]:
    out = _mirror_urls("honeypot", "fingerprints.json")
    for u in HONEYPOT_MIRRORS:
        if u not in out:
            out.append(u)
    return out

def _install_honeypot(payload: dict[str, Any], used: str, raw_sha: str, log: list[str]) -> dict[str, Any]:
    sigs = payload.get("signatures") if isinstance(payload, dict) else None
    if not isinstance(sigs, list):
        return {"ok": False, "detail": _honeypot_stats(), "error": "指纹库格式异常（缺 signatures），保留旧库"}
    if len(sigs) < 20:
        return {"ok": False, "detail": _honeypot_stats(),
                "error": f"指纹数量异常（{len(sigs)} < 20），保留旧库"}
    fams = payload.get("families")
    if not isinstance(fams, int):
        fl = payload.get("family_list")
        fams = len(fl) if isinstance(fl, list) else 0
    HONEYPOT_ROOT.mkdir(parents=True, exist_ok=True)
    fp = HONEYPOT_ROOT / "fingerprints.json"
    payload = dict(payload)
    payload["version"] = str(payload.get("version") or datetime.now().strftime("%Y%m%d"))
    payload["count"] = len(sigs)
    payload["families"] = fams
    payload["source"] = used
    payload["fetched_at"] = time.strftime("%Y-%m-%d %H:%M")
    payload["raw_sha256"] = raw_sha
    if fp.is_file():
        try:
            shutil.copy2(fp, fp.with_suffix(".json.bak"))
        except OSError:
            pass
    tmp = fp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, fp)
    try:
        honeypot.reload()
    except Exception:
        pass
    log.append(f"· 指纹库更新：{len(sigs)} 个签名 / {fams} 个家族，"
               f"被动特征 {len(payload.get('passive') or [])} 条 ← {used}")
    return {"ok": True, "detail": _honeypot_stats(), "error": ""}

async def _run_honeypot(log: list[str]) -> dict[str, Any]:
    errs: list[str] = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, read=60.0), follow_redirects=True) as c:
        for u in _honeypot_urls():
            log.append(f"· 拉取蜜罐指纹 {u}")
            try:
                r = await c.get(u)
                r.raise_for_status()
                raw = r.content
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    raise ValueError("不是 JSON 对象")
            except Exception as e:
                errs.append(f"{type(e).__name__}: {e}")
                log.append(f"  失败：{type(e).__name__}: {e}")
                continue
            return _install_honeypot(obj, u, hashlib.sha256(raw).hexdigest(), log)
        text = ""
        used = ""
        for url in HONEYPOT_SOURCES:
            log.append(f"· 回落到公开源 {url}")
            try:
                r = await c.get(url)
                r.raise_for_status()
                text = r.text
                used = url
                break
            except Exception as e:
                errs.append(f"{type(e).__name__}: {e}")
                log.append(f"  失败：{type(e).__name__}: {e}")
    if not text:
        return {"ok": False, "detail": _honeypot_stats(),
                "error": f"指纹库拉取失败（保留旧库）：{errs[-1] if errs else '未知错误'}"
                         "｜已优先试 97 镜像与官网，公开源需能解析 jsdelivr / raw.githubusercontent"}
    try:
        parsed = _parse_honeydet(text)
    except Exception as e:
        return {"ok": False, "detail": _honeypot_stats(),
                "error": f"指纹库解析失败（保留旧库）：{type(e).__name__}: {e}"}
    fam_list = [f for f in parsed["families"] if not f.startswith("其他")]
    payload = {
        "version": datetime.now().strftime("%Y%m%d"),
        "families": len(fam_list),
        "family_list": fam_list[:200],
        "passive": parsed["passive"][:900],
        "signatures": parsed["signatures"][:2500],
    }
    return _install_honeypot(payload, used, hashlib.sha256(text.encode("utf-8")).hexdigest(), log)

def _auto_enabled() -> bool:
    return os.getenv("KB_AUTO_UPDATE", "1").strip().lower() not in ("0", "false", "off", "no")

def _next_run_ts(now: float | None = None) -> float:
    now = now or time.time()
    hour = int(os.getenv("KB_UPDATE_HOUR", "4").strip() or 4)
    minute = int(os.getenv("KB_UPDATE_MINUTE", "10").strip() or 10)
    d = datetime.fromtimestamp(now)
    nxt = d.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if nxt.timestamp() <= now:
        nxt += timedelta(days=1)
    return nxt.timestamp()

async def run(task: str, force: bool = False, log: list[str] | None = None) -> dict[str, Any]:

    task = (task or "all").strip().lower()
    names = ALL_TASKS if task in ("all", "", "*") else (task,)
    for n in names:
        if n not in ALL_TASKS:
            return {"ok": False, "error": f"未知任务：{n}", "tasks": ALL_TASKS}
        if n in _RUNNING and not force:
            return {"ok": False, "error": f"{n} 正在更新中，请稍后再试", "running": running()}
    log = log if log is not None else []
    results: dict[str, Any] = {}
    for n in names:
        if n in _RUNNING:
            results[n] = {"ok": False, "error": "已在运行"}
            continue
        _RUNNING[n] = time.time()
        started = time.time()
        _log(f"开始 {n}")
        try:
            if n == "payload":
                res = await _run_payload(log)
            elif n == "skills":
                res = await _run_skills(log)
            elif n == "hexbrain":
                res = await _run_hexbrain(log, force=force)
            elif n == "cve":
                res = await _run_cve(log)
            else:
                res = await _run_honeypot(log)
        except Exception as e:
            res = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        finally:
            _RUNNING.pop(n, None)
        res["duration"] = round(time.time() - started, 1)
        res["at"] = time.time()
        results[n] = res
        _log(f"{n} 结束 ok={res.get('ok')} {res.get('error') or ''}")
        async with _STATE_LOCK:
            state = load_state()
            state["tasks"][n] = {
                "ok": bool(res.get("ok")),
                "at": res["at"],
                "duration": res["duration"],
                "error": str(res.get("error") or "")[:500],
                "skipped": bool(res.get("skipped")),
                "detail": res.get("detail") or {},
            }
            state["updated_at"] = time.time()
            if n == "payload" and isinstance(res.get("detail"), dict):
                state["payload"] = res["detail"]
            if res.get("ok") and not state.get("next_run") and n == names[-1]:
                state["next_run"] = _next_run_ts()
            _save_state(state)
    ok = all(bool(v.get("ok")) for v in results.values()) if results else False
    return {"ok": ok, "tasks": results, "log": log[-60:]}

async def run_all_background(force_hexbrain: bool = False) -> dict[str, Any]:
    log: list[str] = []
    res = await run("all", force=force_hexbrain, log=log)
    state = load_state()
    state["next_run"] = _next_run_ts()
    _save_state(state)
    return res

async def scheduler() -> None:

    if not _auto_enabled():
        _log("KB_AUTO_UPDATE=0，日更调度未启动")
        return
    await asyncio.sleep(120)
    state = load_state()
    if not state.get("tasks"):
        _log("检测到从未更新过知识库，10 分钟后开始首次更新")
        await asyncio.sleep(480)
        try:
            await run_all_background()
        except Exception as e:
            _log(f"首次更新失败：{e}")
    while True:
        state = load_state()
        nxt = float(state.get("next_run") or 0) or _next_run_ts()
        if nxt - time.time() > 90000:
            nxt = _next_run_ts()
            state["next_run"] = nxt
            _save_state(state)
        if nxt > time.time():
            await asyncio.sleep(min(3600, max(60, nxt - time.time())))
            continue
        try:
            await run_all_background()
        except Exception as e:
            _log(f"日更失败：{e}")
        state = load_state()
        state["next_run"] = _next_run_ts()
        _save_state(state)
        await asyncio.sleep(300)

def start_background() -> None:

    global _SCHEDULER_STARTED
    if _SCHEDULER_STARTED:
        return
    _SCHEDULER_STARTED = True
    asyncio.create_task(scheduler())

if __name__ == "__main__":
    import json as _json

    _args = [a for a in sys.argv[1:] if not a.startswith("-")]
    _force = "--force" in sys.argv
    _task = _args[0] if _args else "all"
    try:
        _res = asyncio.run(run(_task, force=_force))
        print(_json.dumps(_res, ensure_ascii=False))
    except Exception as _e:
        print(f"[kb] {_task} 失败：{_e}")
        sys.exit(1)
