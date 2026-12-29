"""长命令输出流式化：把管道末端缓冲型 `tail`/`head` 替换为实时透传过滤器。

背景：`python3 brute.py 2>&1 | tail -40` 里的普通 `tail -n 40` 必须读尽 stdin
（等命令结束）才输出最后 40 行，导致爆破/扫描的数百秒里前端零输出，像卡死。
本模块只做保守、引号感知的文本改写：仅当“最后一个顶层管道段”是 tail/head
（且不是 tail -f/-c 等跟随/字节模式）时，替换为
`python3 /tmp/pt_stream_filter.py --keep N`，由过滤器逐行实时透传、超量折叠
并在结束补发尾部；其余命令原样返回。安全策略仍在改写前由 guard 校验。
"""
from __future__ import annotations

import base64
import re
import shlex

FILTER_PATH = "/tmp/pt_stream_filter.py"

FILTER_SCRIPT = r'''#!/usr/bin/env python3
# 由 soojoy-pt 自动部署：替代缓冲型 tail/head，实时透传行并在超量时折叠补发尾部。
import argparse
import collections
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", type=int, default=40)
    ap.add_argument("--max-live", type=int, default=6_000_000)
    a = ap.parse_args()
    keep = max(1, a.keep)
    tail = collections.deque(maxlen=keep)
    live = 0
    folded = False
    out = sys.stdout
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            break
        try:
            text = line.decode("utf-8", "replace")
        except Exception:
            text = repr(line) + "\n"
        tail.append(text)
        if live < a.max_live:
            out.write(text)
            out.flush()
            live += len(line)
        else:
            folded = True
    if folded:
        out.write("\n[pt] 实时输出超过 %d 字节，已折叠中间内容；以下为末尾 %d 行：\n"
                  % (a.max_live, keep))
        for t in tail:
            out.write(t)
        out.flush()


if __name__ == "__main__":
    main()
'''

async def ensure_filter(kali) -> bool:
    """幂等把过滤器写入 Kali 容器（base64 传输，避免多层引号问题）。

    每次命中都覆盖写入：文件很小，且可兼容 Kali 容器重建后 /tmp 被清空。
    """
    try:
        b64 = base64.b64encode(FILTER_SCRIPT.encode("utf-8")).decode("ascii")
        await kali.run_simple(
            "mkdir -p /tmp && echo " + b64 + " | base64 -d > " + FILTER_PATH
            + " && python3 -c 'import py_compile;py_compile.compile(\"" + FILTER_PATH
            + "\",doraise=True)' && chmod +x " + FILTER_PATH,
            timeout=20,
        )
        return True
    except Exception:
        return False


def _last_top_pipe(cmd: str) -> int:
    """返回最后一个顶层（引号外、非 || / |&）管道符 '|' 的下标；无则 -1。"""
    q = None
    i = 0
    n = len(cmd)
    last = -1
    while i < n:
        c = cmd[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < n:
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if c in ("'", '"'):
            q = c
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c == "|":
            nxt = cmd[i + 1] if i + 1 < n else ""
            if nxt in ("|", "&"):
                i += 2
                continue
            last = i
        i += 1
    return last


# 仅识别常见的尾部重定向（2>/dev/null、2>&1、&>/dev/null、>/path 等），不追求覆盖 shell 全部语法。
_REDIR_TAIL = re.compile(r"(?:\s+(?:2>&1|&>\S+|2>\S+|>\S+))+\s*$")


def _parse_tail_head(seg: str):
    """解析最后管道段是否为可流式化的 tail/head。

    返回 (kind, keep, suffix_redir) 或 None。
    """
    suffix = ""
    core = seg
    while True:
        m = _REDIR_TAIL.search(core)
        if not m:
            break
        suffix = core[m.start():] + suffix
        core = core[:m.start()]
    core = core.strip()
    if not core:
        return None
    try:
        toks = shlex.split(core, posix=True)
    except Exception:
        toks = core.split()
    if not toks:
        return None
    kind = toks[0].rsplit("/", 1)[-1]
    if kind not in ("tail", "head"):
        return None

    keep = 40 if kind == "tail" else 20
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ("-f", "-F", "--follow", "--follow=name", "--pid") or t.startswith("--follow="):
            return None  # 跟随模式：本身流式，不替换
        if t in ("-c", "--bytes") or t.startswith("--bytes="):
            return None  # 按字节输出：语义不同，不替换
        if t.startswith("-") and not t.startswith("--") and len(t) >= 2 and t[1].isdigit():
            # 传统短选项带行数，如 -40
            try:
                keep = int(t[1:])
            except ValueError:
                pass
        elif t in ("-n", "--lines"):
            if i + 1 < len(toks):
                try:
                    keep = int(toks[i + 1])
                except ValueError:
                    pass
                i += 1
        elif t.startswith("--lines="):
            try:
                keep = int(t.split("=", 1)[1])
            except ValueError:
                pass
        elif t.startswith("-n") and len(t) > 2:
            try:
                keep = int(t[2:])
            except ValueError:
                pass
        i += 1
    return kind, max(1, keep), suffix


def streamify_command(command: str):
    """把末尾缓冲型 tail/head 改为实时过滤器。

    返回 (new_command, changed, note)。任何不确定的形态都保守返回原命令。
    """
    cmd = command or ""
    if not cmd.strip() or "<<" in cmd:
        # heredoc 正文可能含管道，无法安全定位；保守不改。
        return cmd, False, ""
    p = _last_top_pipe(cmd)
    if p < 0:
        return cmd, False, ""
    left = cmd[:p]
    right = cmd[p + 1:]
    parsed = _parse_tail_head(right)
    if not parsed:
        return cmd, False, ""
    _kind, keep, suffix = parsed
    new_right = " python3 " + FILTER_PATH + " --keep " + str(keep) + suffix
    new_cmd = left.rstrip() + " |" + new_right
    note = (
        "[pt] 检测到末尾 `tail/head` 会缓冲到命令结束才输出，已自动改为实时流式显示"
        "（输出立即滚动；超长内容自动折叠，回灌模型的结果仍按长度截断）。\n"
    )
    return new_cmd, True, note
