"""蜜罐 / 诱捕环境识别、证据固定与任务急停。

两条触发路径：
1. 模型主动判定（report_honeypot 工具）：AI 依据指纹怀疑是蜜罐时调用，后端固定证据并立即停任务；
2. 后端被动嗅探（scan_output）：命令输出里出现 Cowrie/Kippo/HFish/Canary 等特征串时，
   在工具结果尾部追加提醒，促使模型先取证再判定，避免盲打蜜罐。
证据统一落到 /data/honeypots.jsonl（每行一条，只追加），不因任务停止丢失。
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from . import config, events

# 明确指纹：命中即高度可疑（真实业务几乎不会命中这些串）
_SIGNATURES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"cowrie|kippo\s*(pot|honey)?|dionaea|honeyd|glastopf|conpot|nepe?nthes|amun\b", re.I), "蜜罐软件指纹"),
    (re.compile(r"t-?pot|elastic\s*honey|honey\s*pot|honeypot|蜜罐|hfish|opencanary|thinkst|canary\s*token|canarytoken", re.I), "蜜罐/诱捕命名"),
    (re.compile(r"ssh-2\.0-[\w.\-]*(cowrie|honey|kippo)", re.I), "SSH banner 伪装"),
    (re.compile(r"you have been (detected|logged|recorded)|your (ip|address) (has been )?(logged|recorded)|access (has been )?(logged|recorded)", re.I), "反制告警文案"),
    (re.compile(r"all (commands|actions|activity) (are|is) (logged|recorded|monitored)|this (system|host|server) is (being )?monitored", re.I), "监控告警文案"),
    (re.compile(r"<title>\s*(honey|canary|cowrie)", re.I), "页面标题指纹"),
]

_STORE = Path(config.DATA_DIR if hasattr(config, "DATA_DIR") else "/data") / "honeypots.jsonl"
_TRIPPED: set[str] = set()


def _store_path() -> Path:
    p = getattr(config, "honeypots_path", None)
    if p:
        return Path(str(p))
    try:
        return Path(config.settings.data_dir) / "honeypots.jsonl"
    except Exception:  # noqa: BLE001 - 配置形态变化时退回默认
        return _STORE


def scan_output(text: str) -> list[str]:
    """返回命中的蜜罐特征标签（空列表=没命中）。"""
    if not text:
        return []
    hits: list[str] = []
    sample = text[:200000]
    for pat, label in _SIGNATURES:
        m = pat.search(sample)
        if m and label not in hits:
            hits.append(f"{label}（{m.group(0)[:40]}）")
    return hits


def record(tid: str, target: str, evidence: str, reason: str, level: str = "suspected") -> dict[str, Any]:
    """把一次蜜罐判定（含证据原文）追加落盘，返回记录信息。"""
    rec = {
        "tid": tid,
        "target": target or "",
        "level": "confirmed" if str(level).lower() == "confirmed" else "suspected",
        "reason": (reason or "")[:500],
        "evidence": (evidence or "")[:8000],
        "at": time.time(),
    }
    path = _store_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        rec["file"] = str(path)
    except OSError as e:  # 落盘失败也要让流程停在“已停”，只回报路径错误
        rec["file"] = f"(写入失败：{e})"
    _TRIPPED.add(tid)
    return rec


def tripped(tid: str) -> bool:
    return tid in _TRIPPED


def list_records(limit: int = 50) -> list[dict[str, Any]]:
    path = _store_path()
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return out


def mark_and_emit(tid: str, target: str, evidence: str, reason: str, level: str) -> dict[str, Any]:
    """固定证据 → 写任务元信息 → 发 honeypot.detected → 请求停止。"""
    rec = record(tid, target, evidence, reason, level)
    mgr = events.manager
    mgr.update_meta(
        tid,
        honeypot=True,
        honeypot_reason=(reason or "")[:300],
        stop_reason="检测到蜜罐，已立即停止全部测试（证据已固定）",
    )
    mgr.emit(tid, "honeypot.detected", {
        "target": target or "",
        "level": rec["level"],
        "reason": rec["reason"],
        "evidence": rec["evidence"][:2000],
        "file": rec.get("file", ""),
        "at": rec["at"],
    })
    try:
        mgr.request_stop(tid)
    except Exception:  # noqa: BLE001 - 停止信号失败不影响证据与告警
        pass
    return rec
