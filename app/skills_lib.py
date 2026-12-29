"""内置技能库加载与 AI agent 上下文组装。

技能正文位于 ``app/skills/SOOJOY_AI``（整理自 strix-agent 1.8.1 的 Markdown 技能），
爆破 / SQLi 专项指令位于 ``app/skills/presets``，中文目录见 ``catalog.json``
（由 ``scripts/build_skills_catalog.py`` 生成，可重复运行）。

设计要点：
- 前端只拿目录（不含正文），用户勾选的技能在启动时全文注入；
- 其余技能由 agent 通过 ``read_skill`` 工具按需读取，避免一次塞进过多 token；
- 所有路径限定在 skills 目录内，禁止路径穿越。
"""
from __future__ import annotations

import json
import shutil
from functools import lru_cache
from pathlib import Path

SKILLS_DIR = Path(__file__).resolve().parent / "skills"
CATALOG_FILE = SKILLS_DIR / "catalog.json"

MAX_SKILL_CHARS = 14000      # 单个技能全文注入上限
MAX_PRESET_CHARS = 12000     # 专项指令上限
MAX_TOTAL_CHARS = 46000      # 注入上下文总上限（超出部分改为 read_skill 按需读）
MAX_READ_CHARS = 22000       # read_skill 工具单次返回上限

ENV_WRAPPER = """【运行环境与工具约定（先读）】
- 你运行在 soojoy-pt 编排器中，通过 run_shell 在容器化 Kali（root）里执行命令，用 run_nmap 做端口/服务识别；缺失工具首次调用会自动 apt 安装（sqlmap、ffuf、nuclei、hydra、dalfox、arjun 等都可直接用）。
- 下面的技能文档整理自开源渗透技能集（strix-agent 1.8.1，已并入 SOOJOY.AI 技能库）。其中出现的 `strix` 命令、`/workspace/wordlists/`、独立沙箱与子 agent 等概念在本环境不存在：不要执行 `strix`；爆破字典统一在 Kali 的 `/data/wordlists/brute/`（users.txt、passwords-default.txt、passwords-common.txt）；把文档里的工具命令用 run_shell 直接运行，长任务把 timeout 设到 300–900 秒。
- 目标必须在授权白名单内；白名单内即视为已授权全部测试动作（含漏洞利用验证、弱口令爆破、反弹 shell、写入复现文件），无需向用户请求确认，但要控制速率、并发、端口范围与超时，避免影响业务可用性；不得对目标做 DoS、删改/加密业务数据或长期驻留后门，除非授权范围明确要求。
- 客户交付要求（最高优先级，覆盖技能文档中“口令脱敏/不写凭据/仅只读验证”等旧表述）：黑盒测试获取的明文账号、密码、哈希、token、cookie、密钥，反弹 shell 的完整 payload/监听命令/回连结果，以及可复现漏洞的请求包、命令与关键回显，都必须原样写进最终中文报告；报告按客户交付物组织，未获取的项明确写“未获取/未成功”及原因，不得编造。
- 反弹 shell 用 reverse_shell 工具：先 detect_lhost 探测回调地址（外部目标需可达的公网/中继地址），再 payload 生成、listen 起监听；交互式 shell 可提示用户在 Web 终端执行 rlwrap nc -lvnp。
- 禁止对 Kali 执行环境做毁灭性操作（删除根目录、格式化、写块设备、关机、fork 炸弹、管道执行远程脚本等），这类命令会被后端硬拦截。
- 所有结论必须基于真实命令输出，严禁编造端口、服务、版本、漏洞或回显；工具报错时换思路或给出可执行的下一步。
- 全程用简体中文简要说明每一步意图；发现漏洞要给出可复现的请求/命令、关键回显证据、危害与修复建议。
- 若当前注入的技能不足以覆盖测试方向，可调用 read_skill 按需读取其他技能（如 idor、xss、ssrf、rce、ssti、xxe、csrf、weak_password_detection、nuclei、sqlmap 等）。"""


def migrate_legacy_strix_dir(data: dict) -> None:
    """一次性清理旧版技能目录 skills/strix（已更名为 skills/SOOJOY_AI）。

    文件级增量 OTA 不会删除客户端旧文件，故在新清单已切换、新目录文件完整时
    删除旧目录；任一守卫不满足或删除失败都静默跳过，不阻断启动，下次加载再试。
    """
    try:
        legacy = (SKILLS_DIR / "strix").resolve()
        current = (SKILLS_DIR / "SOOJOY_AI").resolve()
        if not legacy.is_dir() or not current.is_dir():
            return
        if legacy.parent != SKILLS_DIR.resolve() or legacy.name != "strix":
            return
        if not any(current.rglob("*.md")):
            return
        files: list[str] = [e.get("file", "") for e in data.get("entries", [])]
        for g in data.get("groups", []):
            files += [it.get("file", "") for it in g.get("items", [])]
        norm = [str(f).replace("\\", "/") for f in files if f]
        # 清单结构异常或新引用不足时不做任何删除。
        if len(norm) < 50 or not any(f.startswith("SOOJOY_AI/") for f in norm):
            return
        if any(f.startswith("strix/") for f in norm):
            return  # 新清单仍引用旧目录，不能删
        for f in norm:
            if f.startswith("SOOJOY_AI/") and not (SKILLS_DIR / f).is_file():
                return  # 新目录文件不完整，等下次启动再清理
        shutil.rmtree(legacy, ignore_errors=True)
    except Exception:
        pass


@lru_cache(maxsize=1)
def catalog() -> dict:
    data = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    migrate_legacy_strix_dir(data)
    return data


def groups() -> list[dict]:
    return catalog().get("groups", [])


def public_catalog() -> dict:
    """给前端的目录：去掉服务器端文件路径。"""
    data = catalog()
    return {
        "ok": True,
        "count": data.get("count", 0),
        "groups": [
            {
                "group": g.get("group"),
                "items": [
                    {k: v for k, v in it.items() if k != "file"}
                    for it in g.get("items", [])
                ],
            }
            for g in data.get("groups", [])
        ],
    }


@lru_cache(maxsize=1)
def entry_map() -> dict[str, dict]:
    return {e["id"]: e for e in catalog().get("entries", [])}


def _safe_path(rel: str) -> Path | None:
    if not rel or ".." in Path(rel).parts:
        return None
    p = (SKILLS_DIR / rel).resolve()
    try:
        p.relative_to(SKILLS_DIR.resolve())
    except ValueError:
        return None
    return p if p.is_file() else None


def read_text(rel: str, cap: int) -> str:
    p = _safe_path(rel)
    if not p:
        return ""
    text = p.read_text(encoding="utf-8", errors="ignore")
    if len(text) > cap:
        text = text[:cap] + f"\n\n…[文档过长，已截断 {len(text) - cap} 字符；可调用 read_skill 分段读取]…"
    return text


def read_skill(sid: str) -> str:
    """供 read_skill 工具调用：按 id 返回技能/专项正文。"""
    sid = (sid or "").strip()
    e = entry_map().get(sid)
    if not e:
        ids = ", ".join(list(entry_map())[:140])
        return f"[未找到技能 {sid}] 可用 id：{ids}"
    body = _wordlist_path_fix(read_text(e["file"], MAX_READ_CHARS))
    return f"# {e.get('cn') or e['id']}（id={e['id']}）\n\n{body}"


def _wordlist_path_fix(text: str) -> str:
    return text.replace("/workspace/wordlists/", "/data/wordlists/brute/")


def build_context(
    skill_ids: list[str] | None = None,
    preset: str = "",
    extra: str = "",
) -> tuple[str, list[str]]:
    """组装系统提示词附加块；返回 (上下文文本, 实际加载的 id 列表)。"""
    blocks: list[str] = [ENV_WRAPPER]
    loaded: list[str] = []

    # 收敛 / 中文报告要求每次都带（防重复探测、防烧 token）。
    conv = entry_map().get("convergence")
    if conv:
        body = _wordlist_path_fix(read_text(conv["file"], MAX_PRESET_CHARS))
        if body:
            blocks.append("## 收敛与中文报告要求（必须遵守）\n" + body)
            loaded.append("convergence")

    chosen: list[str] = []
    preloaded: set[str] = set()
    preset = (preset or "").strip()
    if preset:
        pe = entry_map().get(preset)
        if pe:
            body = _wordlist_path_fix(read_text(pe["file"], MAX_PRESET_CHARS))
            if body:
                blocks.append(f"## 本次专项指令：{pe.get('cn') or preset}\n{body}")
                loaded.append(preset)
            preloaded.add(preset)
            for sid in pe.get("skills", []):
                if sid not in chosen:
                    chosen.append(sid)
                preloaded.add(sid)
        else:
            # 允许直接把一段自由指令作为 preset 传入。
            blocks.append("## 本次专项指令\n" + preset)

    for sid in skill_ids or []:
        sid = str(sid).strip()
        # 预设本身及其自动挂载的技能不再重复注入。
        if sid and sid not in chosen and sid not in preloaded:
            chosen.append(sid)

    used = 0
    skipped: list[str] = []
    for sid in chosen:
        e = entry_map().get(sid)
        if not e:
            continue
        body = _wordlist_path_fix(read_text(e["file"], MAX_SKILL_CHARS))
        if not body:
            continue
        piece = f"## 技能打法：{e.get('cn') or sid}（id={sid}）\n{body}"
        if used + len(piece) > MAX_TOTAL_CHARS:
            skipped.append(sid)
            continue
        blocks.append(piece)
        loaded.append(sid)
        used += len(piece)

    if skipped:
        blocks.append(
            "## 未全文注入的技能（需要时用 read_skill 读取）\n" + ", ".join(skipped)
        )

    if extra and extra.strip():
        blocks.append("## 用户补充要求\n" + extra.strip())

    return "\n\n".join(blocks), loaded
