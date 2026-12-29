"""HexBrain 离线案例库下载 / 校验 / 原子安装（仅标准库，容器内可直接运行）。

用法（容器工作目录 /app）：
    python -m app.hexbrain_fetch                 # 已安装且校验通过则跳过
    python -m app.hexbrain_fetch --force         # 强制重新下载
    python -m app.hexbrain_fetch --verify-only    # 只校验现有库
    python -m app.hexbrain_fetch --url <镜像gz地址>

设计：先下 .gz.tmp，解压成 hexbrain.db.new，校验通过后原子 replace 为正式库；
旧库保留为 hexbrain.db.bak，任何一步失败都不会覆盖可用的旧库。
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sqlite3
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import config

CHUNK = 1024 * 1024
# v2.0.0 官方快照的报告数；仅作告警阈值，真正的硬门槛是 quick_check + 最小行数。
EXPECT_REPORTS = 15244
MIN_REPORTS = 10000


def _log(msg: str) -> None:
    print(f"[hexbrain-fetch] {msg}", flush=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def download_gz(url: str, gz_path: Path) -> tuple[str, int]:
    req = urllib.request.Request(url, headers={"User-Agent": "soojoy-pt-hexbrain-fetch/1.0"})
    h = hashlib.sha256()
    done = 0
    last = time.time()
    with urllib.request.urlopen(req, timeout=60) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        with open(gz_path, "wb") as f:
            while True:
                block = resp.read(CHUNK)
                if not block:
                    break
                f.write(block)
                h.update(block)
                done += len(block)
                now = time.time()
                if now - last >= 2:
                    if total:
                        _log(f"下载 {done / 1048576:.1f}/{total / 1048576:.1f} MB ({done * 100 // total}%)")
                    else:
                        _log(f"下载 {done / 1048576:.1f} MB")
                    last = now
    return h.hexdigest(), done


def decompress(gz_path: Path, db_new: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    with gzip.open(gz_path, "rb") as src, open(db_new, "wb") as dst:
        while True:
            block = src.read(CHUNK)
            if not block:
                break
            dst.write(block)
            h.update(block)
    return h.hexdigest(), db_new.stat().st_size


def verify_db(db_path: Path) -> dict:
    """只读校验：完整性、报告/CVE/FTS 计数。失败抛 RuntimeError。"""
    if not db_path.is_file() or db_path.stat().st_size < 100 * 1024 * 1024:
        raise RuntimeError(f"数据库文件不存在或体积异常：{db_path}")
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    try:
        quick = conn.execute("PRAGMA quick_check").fetchone()[0]
        if quick != "ok":
            raise RuntimeError(f"PRAGMA quick_check 异常：{quick}")
        reports = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        if reports < MIN_REPORTS:
            raise RuntimeError(f"reports 行数异常：{reports}（期望约 {EXPECT_REPORTS}）")
        fts_reports = conn.execute("SELECT COUNT(*) FROM reports_fts").fetchone()[0]
        cves = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        payloads = conn.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
        bypass = conn.execute("SELECT COUNT(*) FROM bypass_reports").fetchone()[0]
        subs = conn.execute("SELECT COUNT(*) FROM subdomains").fetchone()[0]
    finally:
        conn.close()

    warnings: list[str] = []
    if reports != EXPECT_REPORTS:
        warnings.append(f"reports={reports} 与 v2.0.0 预期 {EXPECT_REPORTS} 不一致（可能是更新版本）")
    if fts_reports != reports:
        warnings.append(f"reports_fts={fts_reports} 与 reports={reports} 不一致，全文检索可能缺结果")
    return {
        "reports": reports,
        "reports_fts": fts_reports,
        "cves": cves,
        "payloads": payloads,
        "bypass_reports": bypass,
        "subdomains": subs,
        "warnings": warnings,
    }


def _write_version_json(db_dir: Path, meta: dict) -> None:
    (db_dir / "version.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def install(url: str, db_final: Path, force: bool) -> int:
    db_dir = db_final.parent
    db_dir.mkdir(parents=True, exist_ok=True)
    gz_tmp = db_dir / ".hexbrain.db.gz.tmp"
    db_new = db_dir / "hexbrain.db.new"
    bak = db_dir / "hexbrain.db.bak"

    if db_final.is_file() and not force:
        try:
            info = verify_db(db_final)
            _log(f"已存在且校验通过：{db_final}（reports={info['reports']}）。如需重下请加 --force。")
            return 0
        except Exception as e:  # 旧库损坏则继续重装
            _log(f"现有库校验未通过，将重新下载：{e}")

    _log(f"开始下载：{url}")
    gz_sha, gz_bytes = download_gz(url, gz_tmp)
    _log(f"下载完成 {gz_bytes / 1048576:.1f} MB，解压中…")
    db_sha, db_bytes = decompress(gz_tmp, db_new)
    _log(f"解压完成 {db_bytes / 1048576:.1f} MB，校验中…")

    try:
        info = verify_db(db_new)
    except Exception:
        for p in (db_new, gz_tmp):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    for w in info["warnings"]:
        _log(f"警告：{w}")

    if db_final.is_file():
        try:
            if bak.exists():
                bak.unlink()
            db_final.replace(bak)
            _log(f"旧库已备份为 {bak.name}")
        except OSError as e:
            _log(f"备份旧库失败（继续安装）：{e}")

    db_new.replace(db_final)
    try:
        gz_tmp.unlink(missing_ok=True)
    except OSError:
        pass

    meta = {
        "source_url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "gz_bytes": gz_bytes,
        "gz_sha256": gz_sha,
        "db_bytes": db_bytes,
        "db_sha256": db_sha,
        **{k: v for k, v in info.items() if k != "warnings"},
        "warnings": info["warnings"],
    }
    _write_version_json(db_dir, meta)
    _log(
        f"安装完成：{db_final}（reports={info['reports']}, cves={info['cves']}, "
        f"payloads={info['payloads']}, subdomains={info['subdomains']}）"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="HexBrain 离线案例库下载器")
    ap.add_argument("--url", default=config.settings.hexbrain_url)
    ap.add_argument("--db", default=config.settings.hexbrain_db)
    ap.add_argument("--force", action="store_true", help="强制重新下载")
    ap.add_argument("--verify-only", action="store_true", help="只校验现有库")
    args = ap.parse_args(argv)

    db_final = Path(args.db)
    try:
        if args.verify_only:
            info = verify_db(db_final)
            print(json.dumps({"ok": True, "db": str(db_final), **info}, ensure_ascii=False, indent=2))
            return 0
        return install(args.url, db_final, args.force)
    except Exception as e:
        _log(f"失败：{type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
