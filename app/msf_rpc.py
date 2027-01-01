from __future__ import annotations

import json
import struct
import urllib.error
import urllib.request
from typing import Any

__all__ = ["packb", "unpackb", "MsfRpc", "MsfError"]

class MsfError(RuntimeError):
        pass

def _pack(obj: Any, buf: bytearray) -> None:
    if obj is None:
        buf.append(0xC0)
    elif obj is True:
        buf.append(0xC3)
    elif obj is False:
        buf.append(0xC2)
    elif isinstance(obj, int):
        if 0 <= obj < 128:
            buf.append(obj)
        elif -32 <= obj < 0:
            buf.append(0xE0 | (obj + 32))
        elif -128 <= obj < 128:
            buf += b"\xd0" + struct.pack(">b", obj)
        elif -32768 <= obj < 32768:
            buf += b"\xd1" + struct.pack(">h", obj)
        elif -2147483648 <= obj < 2147483648:
            buf += b"\xd2" + struct.pack(">i", obj)
        elif 0 <= obj < 2 ** 64:
            buf += b"\xcf" + struct.pack(">Q", obj)
        else:
            buf += b"\xd3" + struct.pack(">q", obj)
    elif isinstance(obj, float):
        buf += b"\xcb" + struct.pack(">d", obj)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8")
        n = len(raw)
        if n < 32:
            buf.append(0xA0 | n)
        elif n < 256:
            buf += b"\xd9" + struct.pack(">B", n)
        elif n < 65536:
            buf += b"\xda" + struct.pack(">H", n)
        else:
            buf += b"\xdb" + struct.pack(">I", n)
        buf += raw
    elif isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        n = len(raw)
        if n < 256:
            buf += b"\xc4" + struct.pack(">B", n)
        elif n < 65536:
            buf += b"\xc5" + struct.pack(">H", n)
        else:
            buf += b"\xc6" + struct.pack(">I", n)
        buf += raw
    elif isinstance(obj, (list, tuple)):
        n = len(obj)
        if n < 16:
            buf.append(0x90 | n)
        elif n < 65536:
            buf += b"\xdc" + struct.pack(">H", n)
        else:
            buf += b"\xdd" + struct.pack(">I", n)
        for it in obj:
            _pack(it, buf)
    elif isinstance(obj, dict):
        n = len(obj)
        if n < 16:
            buf.append(0x80 | n)
        elif n < 65536:
            buf += b"\xde" + struct.pack(">H", n)
        else:
            buf += b"\xdf" + struct.pack(">I", n)
        for k, v in obj.items():
            _pack(k, buf)
            _pack(v, buf)
    else:
        raise TypeError(f"msgpack: 不支持的类型 {type(obj)!r}")

def packb(obj: Any) -> bytes:
    buf = bytearray()
    _pack(obj, buf)
    return bytes(buf)

def _need(b: bytes, i: int, n: int) -> None:
    if i + n > len(b):
        raise ValueError("msgpack: 数据被截断")

def _bin_or_str(raw: bytes) -> Any:

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw

def _unpack(b: bytes, i: int) -> tuple[Any, int]:
    _need(b, i, 1)
    c = b[i]
    i += 1
    if c <= 0x7F:
        return c, i
    if c >= 0xE0:
        return c - 0x100, i
    if 0x80 <= c <= 0x8F:
        return _unpack_map(b, i, c & 0x0F)
    if 0x90 <= c <= 0x9F:
        return _unpack_array(b, i, c & 0x0F)
    if 0xA0 <= c <= 0xBF:
        n = c & 0x1F
        _need(b, i, n)
        return b[i:i + n].decode("utf-8", "replace"), i + n
    if c == 0xC0:
        return None, i
    if c == 0xC2:
        return False, i
    if c == 0xC3:
        return True, i
    if c == 0xC4:
        _need(b, i, 1)
        n = b[i]
        _need(b, i + 1, n)
        return _bin_or_str(b[i + 1:i + 1 + n]), i + 1 + n
    if c == 0xC5:
        _need(b, i, 2)
        n = struct.unpack(">H", b[i:i + 2])[0]
        _need(b, i + 2, n)
        return _bin_or_str(b[i + 2:i + 2 + n]), i + 2 + n
    if c == 0xC6:
        _need(b, i, 4)
        n = struct.unpack(">I", b[i:i + 4])[0]
        _need(b, i + 4, n)
        return _bin_or_str(b[i + 4:i + 4 + n]), i + 4 + n
    if c == 0xCA:
        _need(b, i, 4)
        return struct.unpack(">f", b[i:i + 4])[0], i + 4
    if c == 0xCB:
        _need(b, i, 8)
        return struct.unpack(">d", b[i:i + 8])[0], i + 8
    if c == 0xCC:
        _need(b, i, 1)
        return b[i], i + 1
    if c == 0xCD:
        _need(b, i, 2)
        return struct.unpack(">H", b[i:i + 2])[0], i + 2
    if c == 0xCE:
        _need(b, i, 4)
        return struct.unpack(">I", b[i:i + 4])[0], i + 4
    if c == 0xCF:
        _need(b, i, 8)
        return struct.unpack(">Q", b[i:i + 8])[0], i + 8
    if c == 0xD0:
        _need(b, i, 1)
        return struct.unpack(">b", b[i:i + 1])[0], i + 1
    if c == 0xD1:
        _need(b, i, 2)
        return struct.unpack(">h", b[i:i + 2])[0], i + 2
    if c == 0xD2:
        _need(b, i, 4)
        return struct.unpack(">i", b[i:i + 4])[0], i + 4
    if c == 0xD3:
        _need(b, i, 8)
        return struct.unpack(">q", b[i:i + 8])[0], i + 8
    if c in (0xD9, 0xDA, 0xDB):
        n = {0xD9: 1, 0xDA: 2, 0xDB: 4}[c]
        _need(b, i, n)
        ln = struct.unpack({1: ">B", 2: ">H", 4: ">I"}[n], b[i:i + n])[0]
        _need(b, i + n, ln)
        return b[i + n:i + n + ln].decode("utf-8", "replace"), i + n + ln
    if c in (0xDC, 0xDD):
        n = 2 if c == 0xDC else 4
        _need(b, i, n)
        ln = struct.unpack(">H" if n == 2 else ">I", b[i:i + n])[0]
        return _unpack_array(b, i + n, ln)
    if c in (0xDE, 0xDF):
        n = 2 if c == 0xDE else 4
        _need(b, i, n)
        ln = struct.unpack(">H" if n == 2 else ">I", b[i:i + n])[0]
        return _unpack_map(b, i + n, ln)
    raise ValueError(f"msgpack: 未知类型字节 0x{c:02x}")

def _unpack_array(b: bytes, i: int, n: int) -> tuple[list, int]:
    out = []
    for _ in range(n):
        v, i = _unpack(b, i)
        out.append(v)
    return out, i

def _unpack_map(b: bytes, i: int, n: int) -> tuple[dict, int]:
    out = {}
    for _ in range(n):
        k, i = _unpack(b, i)
        v, i = _unpack(b, i)
        out[k] = v
    return out, i

def unpackb(data: bytes | bytearray) -> Any:
    val, _ = _unpack(bytes(data), 0)
    return val

_BAD_CHARS = ("\n", "\r", "\x00")

def _clean(name: str, value: Any) -> Any:

    if isinstance(value, str) and any(ch in value for ch in _BAD_CHARS):
        raise MsfError(f"参数 {name} 含换行/空字节，已拒绝")
    if isinstance(name, str) and any(ch in name for ch in _BAD_CHARS):
        raise MsfError("参数名含换行/空字节，已拒绝")
    return value

class MsfRpc:
    def __init__(self, host: str, port: int = 55553, password: str = "",
                 username: str = "msf", timeout: float = 30.0, ssl: bool = False):
        self.host = host
        self.port = int(port)
        self.username = username
        self.password = password
        self.timeout = float(timeout)
        self.ssl = ssl
        self.token: str | None = None
        scheme = "https" if ssl else "http"
        self.url = f"{scheme}://{host}:{port}/api/"

    def _post(self, payload: list, timeout: float) -> dict:
        body = packb(payload)
        req = urllib.request.Request(
            self.url, data=body, method="POST",
            headers={"Content-Type": "binary/message-pack", "Accept": "binary/message-pack"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                raw = e.read()
                parsed = unpackb(raw) if raw else None
                if isinstance(parsed, dict):
                    detail = str(parsed.get("error_string") or parsed.get("error_message") or "")
            except Exception:
                detail = ""
            raise MsfError(f"msfrpcd HTTP {e.code}{('：' + detail) if detail else ''}") from e
        except (urllib.error.URLError, OSError) as e:
            raise MsfError(f"连不上 msfrpcd（{self.host}:{self.port}）：{e}") from e
        if not raw:
            raise MsfError("msfrpcd 返回空响应")
        data = unpackb(raw)
        if not isinstance(data, dict):
            return {"result": "success", "data": data}
        return data

    def login(self) -> str:
        resp = self._post(
            ["auth.login", self.username, self.password],
            timeout=self.timeout,
        )
        if resp.get("result") != "success":
            raise MsfError(f"认证失败：{resp.get('error_message') or resp.get('result')}")
        token = resp.get("token") or ""
        if not token:
            raise MsfError("认证成功但没有返回 token")
        self.token = token
        return token

    def call(self, method: str, *params: Any, timeout: float | None = None,
             raw: bool = False) -> dict:

        if not self.token:
            self.login()
        if raw:

            clean_params = [
                (p.replace("\x00", "").replace("\r", "") if isinstance(p, str) else p)
                for p in params
            ]
        else:
            clean_params = [_clean(f"param{i}", p) if isinstance(p, str) else p
                            for i, p in enumerate(params)]
        payload = [method, self.token, *clean_params]
        try:
            resp = self._post(payload, timeout=timeout or self.timeout)
        except MsfError:
            raise
        if resp.get("result") == "success" or (
            "result" not in resp and "error" not in resp and "error_string" not in resp
        ):

            return resp
        msg = resp.get("error_message") or resp.get("error") or resp.get("result")
        if msg in ("Invalid token", "invalid token"):

            self.token = None
            self.login()
            payload[1] = self.token
            resp = self._post(payload, timeout=timeout or self.timeout)
            if resp.get("result") == "success" or "result" not in resp:
                return resp
            msg = resp.get("error_message") or resp.get("result")
        raise MsfError(f"{method} 失败：{msg}")

    def version(self) -> dict:
        return self.call("core.version")

    _LIST_METHOD = {
        "exploit": "module.exploits",
        "auxiliary": "module.auxiliary",
        "payload": "module.payloads",
        "post": "module.post",
        "encoder": "module.encoders",
        "nop": "module.nops",
    }

    def module_list(self, mtype: str = "exploit") -> list[str]:
        method = self._LIST_METHOD.get(mtype or "exploit", "module.exploits")
        resp = self.call(method)
        mods = resp.get("modules") or []
        return [m for m in mods if isinstance(m, str)]

    def module_info(self, mtype: str, name: str) -> dict:
        return self.call("module.info", mtype, name)

    def module_options(self, mtype: str, name: str) -> dict:
        return self.call("module.options", mtype, name)

    def module_check(self, mtype: str, name: str, options: dict, timeout: float = 90) -> dict:
        return self.call("module.check", mtype, name, options, timeout=timeout)

    def module_execute(self, mtype: str, name: str, options: dict, timeout: float = 60) -> dict:
        return self.call("module.execute", mtype, name, options, timeout=timeout)

    def sessions(self) -> dict:
        return self.call("session.list")

    def job_list(self) -> dict:
        return self.call("job.list")

    def job_stop(self, job_id: str) -> dict:
        return self.call("job.stop", str(job_id))

    def console_create(self) -> str:
        resp = self.call("console.create")
        return str(resp.get("id") or "")

    def console_write(self, cid: str, line: str) -> dict:
        return self.call("console.write", cid, line.rstrip("\n") + "\n", raw=True)

    def console_read(self, cid: str) -> dict:
        return self.call("console.read", cid)

    def console_destroy(self, cid: str) -> dict:
        return self.call("console.destroy", cid)

    def shell_write(self, sid: int | str, data: str) -> dict:
        return self.call("session.shell_write", str(sid), data, raw=True)

    def shell_read(self, sid: int | str) -> dict:
        return self.call("session.shell_read", str(sid))

    def meterpreter_write(self, sid: int | str, data: str) -> dict:
        return self.call("session.meterpreter_write", str(sid), data, raw=True)

    def meterpreter_read(self, sid: int | str) -> dict:
        return self.call("session.meterpreter_read", str(sid))

    def session_stop(self, sid: int | str) -> dict:
        return self.call("session.stop", str(sid))

def dumps_cfg(cfg: dict) -> str:
    return json.dumps(cfg, ensure_ascii=False)
