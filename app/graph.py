"""双图（d358）：资产图（跨任务共享）+ 探索图（任务内血缘）+ anchor 关联。

对齐 ARTEX 的双图设计，但落到 SOOJOY.AI 现有的轻量存储上：

- 资产图 `/data/assets.json`：domain / subdomain / ip / service / endpoint，按 kind+value 去重，
  记录父子关系、关联任务、关联漏洞；跨任务共享，是「测了什么」的唯一事实来源。
- 探索图 `/data/graphs/<task>.json`：goal / intent / fact / finding 节点，
  spawns / derived_from / yields / proves 边，记录「为什么这么测、得到什么」。
- anchor：把探索图节点挂到具体资产上，用于覆盖率台账（已测/未测）与报告引用。
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

from . import config

KINDS = ("domain", "subdomain", "ip", "service", "endpoint")
NODE_KINDS = ("goal", "intent", "fact", "finding", "hint")
EDGE_TYPES = ("spawns", "derived_from", "yields", "proves")

_lock = threading.Lock()

_NMAP_OPEN_RE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+open\s+([^\s]+)\s*(.*)$", re.M)
_URL_RE = re.compile(r"https?://([^/\s'\"<>]+)([^\s'\"<>]*)", re.I)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-\.]{0,251}[a-z0-9])?$")


def _assets_path() -> Path:
    p = Path(getattr(config.settings, "assets_path", "") or
             (Path(config.settings.data_dir) / "assets.json"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _graph_dir() -> Path:
    p = Path(getattr(config.settings, "graphs_dir", "") or
             (Path(config.settings.data_dir) / "graphs"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def _load_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return dict(default)
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return dict(default)


def _save_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _norm_kind(kind: str) -> str:
    k = (kind or "").strip().lower()
    alias = {"域名": "domain", "子域": "subdomain", "子域名": "subdomain", "主机": "ip", "端口": "ip",
             "服务": "service", "接口": "endpoint", "路径": "endpoint", "url": "endpoint",
             "网址": "endpoint", "host": "ip"}
    k = alias.get(k, k)
    return k if k in KINDS else "ip"


def _norm_value(kind: str, value: str) -> str:
    v = (value or "").strip().strip(",.;")
    if kind == "service":
        # 折叠空白（保留一个空格，如 "10.0.0.5:22/tcp ssh"），保证同服务能去重又可读
        v = " ".join(v.split())
    if kind == "endpoint" or ";URL" in v:
        pass
    return v.lower() if kind in ("domain", "subdomain") else v


# ---------------------------------------------------------------------------
# 资产图
# ---------------------------------------------------------------------------
def asset_upsert(kind: str, value: str, *, parent_id: str = "", parent: str = "",
                 note: str = "", tid: str = "", tested: bool = False) -> dict:
    kind = _norm_kind(kind)
    val = _norm_value(kind, value)
    if not val:
        raise ValueError("value 不能为空")
    now = time.time()
    with _lock:
        data = _load_json(_assets_path(), {"seq": 0, "nodes": []})
        for n in data["nodes"]:
            if n.get("kind") == kind and n.get("value") == val:
                if tid and tid not in n.setdefault("task_ids", []):
                    n["task_ids"].append(tid)
                if tested:
                    n["tested"] = True
                if note and not n.get("note"):
                    n["note"] = note[:300]
                n["last_seen"] = now
                _save_json(_assets_path(), data)
                return dict(n)
        # 父节点：优先显式 parent_id，其次按 value 推断（service→ip，endpoint→host）
        pid = parent_id
        if not pid and parent:
            pk, pv = _infer_parent(kind, parent)
            pid = _find_or_create_parent(data, pk, pv, tid, now)
        elif not pid:
            pk, pv = _infer_parent(kind, val)
            if pk and pv and pv != val:
                pid = _find_or_create_parent(data, pk, pv, tid, now)
        data["seq"] = int(data.get("seq") or 0) + 1
        node = {
            "id": f"A{data['seq']:04d}",
            "kind": kind,
            "value": val,
            "parent_id": pid or "",
            "note": (note or "")[:300],
            "task_ids": [tid] if tid else [],
            "findings": [],
            "tested": bool(tested),
            "first_seen": now,
            "last_seen": now,
        }
        data["nodes"].append(node)
        _save_json(_assets_path(), data)
        return dict(node)


def _infer_parent(kind: str, value: str) -> tuple[str, str]:
    if kind == "service":
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})[:/]", value)
        if m:
            return "ip", m.group(1)
    if kind == "endpoint":
        host = ""
        if "://" in value:
            host = value.split("://", 1)[1].split("/", 1)[0].split(":")[0]
        else:
            host = value.split("/", 1)[0].split(":")[0]
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
            return "ip", host
        if host:
            return ("subdomain", host)
    if kind == "subdomain":
        parts = value.split(".")
        if len(parts) >= 3:
            return "domain", ".".join(parts[-2:])
    return "", ""


def _find_or_create_parent(data: dict, kind: str, value: str, tid: str, now: float) -> str:
    if not kind or not value:
        return ""
    for n in data["nodes"]:
        if n.get("kind") == kind and n.get("value") == value:
            if tid and tid not in n.setdefault("task_ids", []):
                n["task_ids"].append(tid)
            return n["id"]
    data["seq"] = int(data.get("seq") or 0) + 1
    node = {
        "id": f"A{data['seq']:04d}", "kind": kind, "value": value, "parent_id": "",
        "note": "自动推断的父节点", "task_ids": [tid] if tid else [], "findings": [],
        "tested": False, "first_seen": now, "last_seen": now,
    }
    data["nodes"].append(node)
    return node["id"]


def asset_get(aid: str) -> dict | None:
    with _lock:
        for n in _load_json(_assets_path(), {"seq": 0, "nodes": []})["nodes"]:
            if n.get("id") == aid:
                return dict(n)
    return None


def asset_find(kind: str, value: str) -> dict | None:
    k = _norm_kind(kind)
    v = _norm_value(k, value)
    with _lock:
        for n in _load_json(_assets_path(), {"seq": 0, "nodes": []})["nodes"]:
            if n.get("kind") == k and n.get("value") == v:
                return dict(n)
    return None


def asset_list(tid: str | None = None) -> list[dict]:
    with _lock:
        nodes = list(_load_json(_assets_path(), {"seq": 0, "nodes": []})["nodes"])
    if tid:
        nodes = [n for n in nodes if tid in (n.get("task_ids") or [])]
    return nodes


def mark_tested(aid: str, tid: str = "") -> None:
    with _lock:
        data = _load_json(_assets_path(), {"seq": 0, "nodes": []})
        for n in data["nodes"]:
            if n.get("id") == aid:
                n["tested"] = True
                n["last_seen"] = time.time()
                if tid and tid not in n.setdefault("task_ids", []):
                    n["task_ids"].append(tid)
                _save_json(_assets_path(), data)
                return


def link_finding(aid: str, fid: str) -> None:
    if not aid or not fid:
        return
    with _lock:
        data = _load_json(_assets_path(), {"seq": 0, "nodes": []})
        for n in data["nodes"]:
            if n.get("id") == aid:
                lst = n.setdefault("findings", [])
                if fid not in lst:
                    lst.append(fid)
                n["tested"] = True
                _save_json(_assets_path(), data)
                return


# ---------------------------------------------------------------------------
# 探索图
# ---------------------------------------------------------------------------
def _graph_path(tid: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_\-]", "_", tid or "task")[:64]
    return _graph_dir() / f"{safe}.json"


def node_add(tid: str, kind: str, text: str, *, parent_id: str = "", edge: str = "spawns",
             asset_ids: list[str] | None = None) -> dict:
    kind = (kind or "").strip().lower()
    if kind not in NODE_KINDS:
        kind = "fact"
    path = _graph_path(tid)
    now = time.time()
    with _lock:
        data = _load_json(path, {"seq": 0, "nodes": [], "edges": [], "anchors": []})
        data["seq"] = int(data.get("seq") or 0) + 1
        node = {"id": f"N{data['seq']:04d}", "kind": kind, "text": (text or "")[:2000],
                "parent_id": parent_id or "", "at": now}
        data["nodes"].append(node)
        if parent_id:
            data["edges"].append({"src": parent_id, "dst": node["id"],
                                  "type": edge if edge in EDGE_TYPES else "spawns"})
        for aid in asset_ids or []:
            if aid:
                data["anchors"].append({"node_id": node["id"], "asset_id": aid, "at": now})
        _save_json(path, data)
        return dict(node)


def graph_get(tid: str) -> dict:
    return _load_json(_graph_path(tid), {"seq": 0, "nodes": [], "edges": [], "anchors": []})


def overview(tid: str = "") -> dict:
    assets = asset_list(tid or None)
    tested = [a for a in assets if a.get("tested") or a.get("findings")]
    g = graph_get(tid) if tid else {"nodes": [], "edges": [], "anchors": []}
    kinds: dict[str, int] = {}
    for n in g.get("nodes", []):
        kinds[n.get("kind") or "fact"] = kinds.get(n.get("kind") or "fact", 0) + 1
    return {
        "assets_total": len(assets),
        "assets_tested": len(tested),
        "assets_untested": len(assets) - len(tested),
        "by_kind": kinds,
        "exploration_nodes": len(g.get("nodes", [])),
        "edges": len(g.get("edges", [])),
        "anchors": len(g.get("anchors", [])),
    }


def coverage_md(tid: str = "", target: str = "") -> str:
    assets = asset_list(tid or None)
    if not assets:
        return ""
    tested = [a for a in assets if a.get("tested") or a.get("findings")]
    untested = [a for a in assets if a not in tested]
    pct = round(len(tested) * 100.0 / max(1, len(assets)))
    lines = [
        "## 资产覆盖情况",
        f"- 已登记资产 {len(assets)} 个，已测 {len(tested)} 个，未测 {len(untested)} 个（覆盖率 {pct}%）",
        "",
        "| 资产 | 类型 | 状态 | 关联漏洞 |",
        "|---|---|---|---|",
    ]
    for a in assets[:80]:
        st = "已测" if (a.get("tested") or a.get("findings")) else "未测"
        lines.append(f"| {a.get('value')} | {a.get('kind')} | {st} | {'、'.join(a.get('findings') or []) or '-'} |")
    if untested:
        lines += ["", "未测资产（下轮优先）：" + "、".join(str(a.get("value")) for a in untested[:30])]
    return "\n".join(lines)


def nodes_md(tid: str) -> str:
    g = graph_get(tid)
    nodes = g.get("nodes") or []
    if not nodes:
        return ""
    lines = ["## 探索路径（任务内）"]
    by_id = {n["id"]: n for n in nodes}
    for n in nodes[-40:]:
        parent = by_id.get(n.get("parent_id") or "")
        chain = f" ← {parent['text'][:60]}" if parent else ""
        lines.append(f"- [{n.get('kind')}] {str(n.get('text'))[:160]}{chain}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 自动抽取（nmap / URL）
# ---------------------------------------------------------------------------
def assets_from_nmap(text: str, tid: str = "") -> list[dict]:
    """从 nmap 输出里抽 ip/service 节点，滚动记录，返回新增节点。"""
    hosts = []
    for m in re.finditer(r"Nmap scan report for\s+([^\s\(\)]+)(?:\s+\(([\d\.]+)\))?", text or ""):
        name, ip = m.group(1), m.group(2)
        hosts.append(ip or name)
    added: list[dict] = []
    ip = hosts[0] if hosts else ""
    if ip:
        added.append(asset_upsert("ip", ip, note="nmap 目标主机", tid=tid))
    cur_ip = ip
    for line in (text or "").splitlines():
        m2 = re.match(r"^Nmap scan report for\s+([^\s\(\)]+)(?:\s+\(([\d\.]+)\))?", line)
        if m2:
            cur_ip = m2.group(2) or m2.group(1)
            continue
        m = _NMAP_OPEN_RE.match(line.strip())
        if m and cur_ip:
            port, proto, svc, ver = m.group(1), m.group(2), m.group(3), m.group(4)
            label = f"{cur_ip}:{port}/{proto} {svc}"
            added.append(asset_upsert("service", label, parent=cur_ip,
                                      note=(ver or "").strip()[:200], tid=tid))
    dedup: dict[str, dict] = {}
    for a in added:
        dedup[a["id"]] = a
    return list(dedup.values())


def assets_from_text(text: str, tid: str = "") -> list[dict]:
    """从任意输出里抽 URL 主机，补 endpoint/ip 节点（保守，只取前 20 个）。"""
    out: list[dict] = []
    seen: set[str] = set()
    for m in _URL_RE.finditer(text or ""):
        host, path = m.group(1), m.group(2) or "/"
        key = f"{host}{path}"
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > 20:
            break
        try:
            out.append(asset_upsert("endpoint", f"{host}{path}", tid=tid, note="输出中出现的 URL"))
        except Exception:
            continue
    return out
