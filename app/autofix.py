from __future__ import annotations

from typing import Any

from . import access_hosts as ah

PROBE = "uname -s 2>/dev/null || cmd /c ver"

WIN_CMDS = [
    'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters" /v SMB1 /t REG_DWORD /d 0 /f',
    'powershell -NoProfile -Command "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"',
    'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" /v UserAuthentication /t REG_DWORD /d 1 /f',
    'wmic qfe list brief',
]

LINUX_CMDS = [
    "(command -v apt-get >/dev/null 2>&1 && apt-get -y update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade) || "
    "(command -v yum >/dev/null 2>&1 && yum -y update) || "
    "(command -v dnf >/dev/null 2>&1 && dnf -y upgrade) || echo NO_PKG_MANAGER",
    "uname -r",
]


def _classify(text: str) -> str:
    t = (text or "").lower()
    if "linux" in t:
        return "linux"
    if "windows" in t or "microsoft" in t or "版本" in t:
        return "windows"
    return ""


async def _run(h: dict, cmd: str, timeout: int = 120) -> dict:
    try:
        r = await ah.exec_on_host(h, cmd, timeout=timeout)
        return {"cmd": cmd, "rc": r.get("rc"), "out": (r.get("stdout") or "")[-1500:]}
    except Exception as e:
        return {"cmd": cmd, "rc": -1, "out": f"{type(e).__name__}: {e}"[:300]}


async def auto_fix(h: dict) -> dict:
    steps: list[dict[str, Any]] = []
    if h.get("status") != "active":
        return {"ok": False, "error": "该资产当前不是已入库状态，先激活再修复"}
    probe = await _run(h, PROBE, 30)
    steps.append(probe)
    os_kind = _classify(probe.get("out", ""))
    if not os_kind:
        return {"ok": False, "error": "无法判定目标系统类型（通道不可用或回显为空），请改用手动修复", "steps": steps}
    cmds = WIN_CMDS if os_kind == "windows" else LINUX_CMDS
    for c in cmds:
        steps.append(await _run(h, c, 300 if os_kind == "linux" else 120))
    bad = [s for s in steps[1:] if s.get("rc") not in (0, None)]
    summary = f"[自动修复 {os_kind}] " + "；".join(
        f"{s['cmd'][:60]} → rc={s.get('rc')}" for s in steps)
    ah.update_host(h["id"], {"fix_mode": "auto", "fix_log": summary[:3000]}, actor="web")
    ah.add_audit("host.autofix", h["id"], summary[:500], "web")
    return {"ok": not bad, "os": os_kind, "steps": steps, "fail": len(bad)}


def manual_fix(h: dict, plan: str = "") -> dict:
    text = (plan or h.get("notes") or "").strip()
    log = f"[手动修复] {text[:1200]}"
    ah.update_host(h["id"], {"fix_mode": "manual", "fix_log": log[:3000]}, actor="web")
    ah.add_audit("host.manualfix", h["id"], log[:500], "web")
    return {"ok": True, "mode": "manual", "plan": text[:3000]}
