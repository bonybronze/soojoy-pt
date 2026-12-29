#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soojoy-pt 电话通知的 Kali 侧 SIP 外呼驱动（由 orch 的 app/notify.py 通过 SSH 调用）。

职责：
  1. 按参数生成 baresip 配置（客户自建 SIP 服务器/分机/密码）；
  2. 用 PTY 启动 baresip（stdio 模块在普通管道下无法 epoll，必须给 TTY）；
  3. 注册后拨号，接通后把 TTS 生成的 WAV 作为音频源播放，播完挂断；
  4. 最后一行输出 `RESULT {json}`，orch 据此判断成败。

只依赖 Python 标准库；baresip 由 Kali apt 包提供（baresip / baresip-ffmpeg）。
"""
from __future__ import annotations

import json
import os
import pty
import re
import select
import signal
import sys
import time
import wave

RESULT_PREFIX = "RESULT "

# 拨号后明确失败的 SIP 响应/状态（401 是注册/鉴权过程，baresip 会自动带凭据重试，不算失败）。
FAIL_PATTERNS = [
    r"403 Forbidden", r"404 Not Found", r"480 Temporarily", r"486 Busy",
    r"487 Request Terminated", r"503 Service Unavailable", r"504 Server Timeout",
    r"408 Request Timeout", r"Call failed", r"call failed", r"call timeout",
    r"No Answer", r"NO_ANSWER", r"USER_BUSY",
    r"CALL_REJECTED", r"Request Timeout", r"could not connect", r"Connection refused",
    r"ICMP", r"unreachable",
]
ANSWER_PATTERNS = [r"call established", r"Call established", r"answered", r"200 OK"]


def wav_seconds(path: str) -> float:
    try:
        with wave.open(path, "rb") as w:
            return w.getnframes() / float(w.getframerate() or 8000)
    except Exception:
        return 20.0


def emit(obj: dict) -> None:
    print(RESULT_PREFIX + json.dumps(obj, ensure_ascii=False), flush=True)


def build_config(a: dict, workdir: str, wav: str) -> tuple[str, str]:
    host = str(a.get("host", "")).strip()
    port = int(a.get("port") or 5060)
    transport = str(a.get("transport") or "udp").lower()
    if transport not in ("udp", "tcp", "tls"):
        transport = "udp"
    user = str(a.get("user", "")).strip()
    pwd = str(a.get("password", ""))
    caller = str(a.get("caller_id", "")).strip()
    number = str(a.get("number", "")).strip()
    register = bool(a.get("register", True))
    scheme = "sips" if transport == "tls" else "sip"
    transport_param = "" if transport == "udp" else f";transport={transport}"

    if register and user:
        account = (
            f"<{scheme}:{user}@{host}:{port}{transport_param}>"
            f";auth_user={user};auth_pass={pwd};regint=3600;timeout=60"
        )
    else:
        # IP 白名单/免注册中继：用外显号或分机号做 From。
        from_user = caller or user or "soojoy-pt"
        account = (
            f"<{scheme}:{from_user}@{host}:{port}{transport_param}>;regint=0;timeout=60"
        )

    # ausrc 直接指向 WAV：接通后 baresip 会把文件当麦克风源发给对端；
    # auplay 也选 aufile，避免容器无声卡时打开 portaudio/alsa 失败。
    # 注意：baresip 1.1 的账号必须写在配置目录的 accounts 文件里，config 不放账号行。
    config_text = "\n".join([
        "module_path /usr/lib/baresip/modules",
        "module aufile.so",
        "module g711.so",
        "module g722.so",
        "module account.so",
        "module menu.so",
        "sip_listen 0.0.0.0:5060",
        f"sip_transports {transport}",
        f"ausrc aufile,{wav}",
        "auplay aufile",
        "",
    ])
    return config_text, account + "\n"


def main() -> int:
    try:
        a = json.loads(sys.argv[1])
    except Exception as e:
        emit({"ok": False, "detail": f"参数解析失败: {e}"})
        return 2

    host = str(a.get("host", "")).strip()
    number = str(a.get("number", "")).strip()
    wav = str(a.get("wav", ""))
    timeout = int(a.get("timeout") or 75)
    tid = re.sub(r"[^A-Za-z0-9_\-]", "_", str(a.get("tid", "test")))[:40]
    workdir = f"/data/notify/baresip-{tid}"
    os.makedirs(workdir, exist_ok=True)

    if not host or not number:
        emit({"ok": False, "detail": "缺少 SIP 服务器地址或被叫号码"})
        return 2
    if not os.path.isfile(wav):
        emit({"ok": False, "detail": f"语音文件不存在: {wav}"})
        return 2

    cfg_path = os.path.join(workdir, "config")
    config_text, accounts_text = build_config(a, workdir, wav)
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(config_text)
    with open(os.path.join(workdir, "accounts"), "w", encoding="utf-8") as f:
        f.write(accounts_text)

    port = int(a.get("port") or 5060)
    transport = str(a.get("transport") or "udp").lower()
    scheme = "sips" if transport == "tls" else "sip"
    target_uri = f"{scheme}:{number}@{host}:{port}"

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("baresip", ["baresip", "-f", workdir, "-v"])

    buf = b""
    start = time.time()
    ready = False
    dial_sent = False
    dial_at = 0.0
    established = False
    ans_at = 0.0
    auplay_sent = False
    fail = ""
    play_seconds = wav_seconds(wav)
    # 拨通后至少给 3 秒建立媒体；播放时长 + 4 秒收尾。
    hangup_at = None

    def send(line: str) -> None:
        try:
            os.write(fd, (line + "\n").encode("utf-8", "ignore"))
        except OSError:
            pass

    try:
        while time.time() - start < timeout:
            r, _, _ = select.select([fd], [], [], 0.5)
            if fd in r:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                text = chunk.decode("utf-8", "ignore")
                low = text.lower()

                if not ready and "baresip is ready" in low:
                    ready = True
                    # 等注册（REGISTER 200 OK）落定；免注册场景也不影响。
                    time.sleep(3.0)
                    send(f"dial {target_uri}")
                    dial_sent = True
                    dial_at = time.time()

                if dial_sent and not established:
                    if any(re.search(p, text, re.I) for p in ANSWER_PATTERNS):
                        # 仅在拨号之后的 200 OK 才算接通（注册阶段的 200 OK 被时间窗排除）。
                        if time.time() - dial_at > 0.8:
                            established = True
                            ans_at = time.time()
                            time.sleep(1.2)
                            send(f"ausrc aufile,{wav}")
                            auplay_sent = True
                            hangup_at = ans_at + play_seconds + 4.0
                    elif time.time() - dial_at > 1.0 and any(
                        re.search(p, text, re.I) for p in FAIL_PATTERNS
                    ):
                        fail = text.strip()[-400:]
                        break

                if established and hangup_at and time.time() >= hangup_at:
                    send("hangup")
                    time.sleep(2.0)
                    send("quit")
                    break

            try:
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    break
            except ChildProcessError:
                break
    finally:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except Exception:
            pass

    tail = buf.decode("utf-8", "ignore")[-1200:]
    if established and not fail:
        emit({
            "ok": True,
            "established": True,
            "auplay": auplay_sent,
            "play_seconds": round(play_seconds, 1),
            "detail": "呼叫已接通并播放语音",
            "tail": tail,
        })
        return 0

    if not dial_sent:
        reason = "baresip 未在超时内就绪（检查 SIP 服务器/网络/配置）"
    elif not established:
        reason = "呼叫未接通（号码不可达/占线/鉴权失败/超时）"
    else:
        reason = fail or "播放阶段异常"
    emit({"ok": False, "established": established, "detail": reason, "tail": tail})
    return 1


if __name__ == "__main__":
    sys.exit(main())
