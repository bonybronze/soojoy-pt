"""运行时设置中心（发行版化核心）。

- 配置持久化到数据卷 ``/data/config.json``（权限 600），不进镜像、不进 git；
- 首次启动若没有配置文件，则用环境变量（.env）做初始引导，兼容开发环境；
- 支持多个 OpenAI 兼容 AI 厂商，用户在 Web 向导里填自己的 API Key，镜像不内置任何密钥；
- 授权白名单、扫描偏好、Kali 模式也在这里，页面修改后即时生效，无需重启。

注意：本模块只负责“存/取/脱敏/测试”，不负责具体扫描逻辑。
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import config

# 厂商预设：全部走 OpenAI 兼容的 /chat/completions 协议。
PROVIDER_PRESETS: list[dict[str, Any]] = [
    {
        "id": "deepseek",
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com",
        "models": ["deepseek-flash", "deepseek-chat", "deepseek-reasoner"],
        "hint": "默认推荐；deepseek-flash 已实测支持 function calling。",
    },
    {
        "id": "openai",
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
        "hint": "需要可访问 OpenAI 的网络。",
    },
    {
        "id": "qwen",
        "label": "通义千问（阿里云百炼）",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "models": ["qwen-plus", "qwen-turbo", "qwen-max", "qwen-flash"],
        "hint": "使用 DashScope 的 OpenAI 兼容模式，API Key 在百炼控制台获取。",
    },
    {
        "id": "zhipu",
        "label": "智谱 GLM",
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "models": ["glm-4-flash", "glm-4-plus", "glm-4-air"],
        "hint": "智谱开放平台，glm-4-flash 免费额度较大。",
    },
    {
        "id": "kimi",
        "label": "Kimi（月之暗面）",
        "base_url": "https://api.moonshot.cn/v1",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k"],
        "hint": "Moonshot 开放平台。",
    },
    {
        "id": "doubao",
        "label": "豆包（火山方舟）",
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "models": ["doubao-pro-32k", "doubao-pro-4k"],
        "hint": "模型名通常填方舟控制台的接入点 ID（ep-xxxx），可在自定义里改。",
    },
    {
        "id": "workbuddy",
        "label": "WorkBuddy",
        "base_url": "",
        "models": ["workbuddy"],
        "hint": "WorkBuddy 是腾讯云桌面 AI 客户端，本身不提供统一推理地址；请填写所用 OpenAI 兼容网关的 Base URL 与模型名（如腾讯云 Coding Plan、自建代理），再填 API Key 测试。",
    },
    {
        "id": "amd",
        "label": "AMD Radeon Token Factory（免费额度）",
        "base_url": "https://developer.amd.com.cn/radeon/api/v1",
        "models": ["DeepSeek-V4.1-Flash", "GLM-5.3-Flash", "Qwen3.8-27B", "Qwen4-35B-A3B"],
        "hint": "AMD 中国站免费大模型 API：免绑卡、每日 0 点（北京时间）重置额度，基础档 4 RPM；"
                "单模型满并发会返回 429（model_concurrency_rate_limit_exceeded），"
                "已由模型候选链自动换同类模型，无需手工切。",
    },
    {
        "id": "custom",
        "label": "自定义 OpenAI 兼容端点",
        "base_url": "",
        "models": [],
        "hint": "任何兼容 /chat/completions 的服务（自建网关、代理、本地推理等）。",
    },
]

DEFAULT_SCAN = {
    "depth": "standard",       # quick | standard | deep
    "web_checks": True,        # 响应头 / 首页指纹 / whatweb
    "vuln_scripts": False,     # nmap --script vuln（较慢、探测更主动，默认关）
    "ai_summary": True,        # 用大模型生成中文结论；关闭则用规则摘要
}

DEFAULT_KALI = {"mode": "light"}  # light=按需安装；full 由“一键全量”动作触发，不改变镜像

# d28 客户通知：报告生成后自动发邮件 / 打电话。
# 邮件走站点默认 SMTP（密钥可由环境变量 SITE_SMTP_* 覆盖）；
# 电话由客户自建 SIP 服务器承载，语音合成走站点默认豆包 TTS（SITE_TTS_*）。
DEFAULT_NOTIFY = {
    "auto_on_report": True,
    "mail": {
        "enabled": False,
        "to": "",                 # 客户收件邮箱（全局默认）
        "cc": "",
        "from_name": "SOOJOY.AI 渗透测试报告",
        "subject_prefix": "【SOOJOY.AI 渗透测试报告】",
        "smtp_host": "smtp.qq.com",
        "smtp_port": 587,
        "smtp_user": "admin@soojoy.net",
        "smtp_pass": "",          # 留空则读 SITE_SMTP_PASS
        "smtp_from": "admin@soojoy.net",
        "attach_html": True,
        "attach_md": True,
        # d329 发送记录同步到网站 /sa 后台（admin/pt-mail-log.php）
        "site_log_enabled": True,       # 总开关；令牌出厂内置，默认自动推送
        "site_log_url": "https://www.soojoy.net/admin/pt-mail-log.php",
        "site_log_token": "",           # 出厂内置（notify.SITE_LOG_TOKEN）；如需更换用环境变量 SITE_MAILLOG_TOKEN
        "site_log_content": True,       # 是否同时保存正文与报告 MD/HTML
    },
    "call": {
        "enabled": False,
        "sip_host": "",           # 客户自建 SIP 服务器地址
        "sip_port": 5060,
        "transport": "udp",        # udp / tcp / tls
        "sip_user": "",           # 分机 / 鉴权账号
        "sip_pass": "",
        "caller_id": "",          # 可选外显号（多数 PBX 由分机决定）
        "called_number": "",       # 客户被叫号码 / 分机
        "register": True,
        "tts_voice": "S_H5x8IrWj2",
        "tts_cluster": "volcano_icl",
        "speak_text": "",         # 可选自定义话术，留空自动生成结论
        "call_timeout": 75,
    },
}


def _data_dir() -> Path:
    d = Path(config.settings.data_dir or "/data")
    try:
        d.mkdir(parents=True, exist_ok=True)
        test = d / ".write-test"
        test.write_text("ok", encoding="utf-8")
        test.unlink(missing_ok=True)
    except Exception:
        # Windows 本地裸跑时 /data 不可写，回退到项目内 .data
        d = Path(__file__).resolve().parent.parent / ".data"
        d.mkdir(parents=True, exist_ok=True)
    return d


DATA_DIR = _data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
APT_JOB_PATH = DATA_DIR / "apt-job.json"
APT_LOG_PATH = DATA_DIR / "apt-install.log"
PKG_LIST_PATH = DATA_DIR / "kali-packages.list"
REPORTS_DIR = DATA_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _mask_key(key: str) -> str:
    key = key or ""
    if not key:
        return ""
    if len(key) <= 8:
        return "****"
    return key[:3] + "****" + key[-4:]


def _default_config() -> dict[str, Any]:
    # 用环境变量做首次引导（开发机 .env 已含 DeepSeek key）。
    providers: dict[str, dict[str, Any]] = {}
    for p in PROVIDER_PRESETS:
        providers[p["id"]] = {
            "label": p["label"],
            "base_url": p["base_url"],
            "api_key": "",
            "model": (p["models"][0] if p["models"] else ""),
            # 该厂商的候选模型（模型链用）：默认模型撞满并发时按此顺序换同类模型。
            "models": list(p["models"][1:]) if len(p["models"]) > 1 else [],
        }
    # AMD 免费额度：默认就把 4 个文本模型排成同类候选链（视觉/向量模型不参与文本链）。
    if "amd" in providers:
        providers["amd"]["models"] = [
            "GLM-5.3-Flash", "Qwen3.8-27B", "Qwen4-35B-A3B",
        ]
    if "deepseek" in providers:
        providers["deepseek"]["models"] = ["deepseek-chat", "deepseek-reasoner"]
    env_base = config.settings.llm_base
    env_key = config.settings.llm_key
    env_model = config.settings.llm_model
    if env_key and not env_key.startswith("sk-在此"):
        providers["deepseek"].update(
            {"base_url": env_base or providers["deepseek"]["base_url"],
             "api_key": env_key, "model": env_model or "deepseek-flash"}
        )
    return {
        "version": 1,
        "active_provider": "deepseek" if env_key else "",
        "providers": providers,
        "allowlist": list(config.settings.allowed_targets or ["127.0.0.1", "localhost", "::1"]),
        "scan": dict(DEFAULT_SCAN),
        "kali": dict(DEFAULT_KALI),
        "notify": json.loads(json.dumps(DEFAULT_NOTIFY)),
        # d359 模型候选链：主模型撞满并发/429 时自动换同类模型，末位才报错。
        "model_chain": {
            "enabled": True,
            "wait_base": 6,
            "max_switch": 3,
            "providers": [],
        },
        # d334 首次安装向导：是否已完成、默认 UI 模式（expert 高手 / novice 低手 AI 助手）、客户报告抬头。
        "onboarded": False,
        "ui_mode": "expert",
        "client_name": "",
        "created_at": time.time(),
        "updated_at": time.time(),
    }


class RuntimeSettings:
    def __init__(self):
        self._lock = threading.RLock()
        self._cfg: dict[str, Any] = {}
        self.load()

    def load(self) -> dict[str, Any]:
        with self._lock:
            if CONFIG_PATH.exists():
                try:
                    self._cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                except Exception:
                    # 配置损坏不致命：备份后重建，避免锁死启动。
                    try:
                        CONFIG_PATH.rename(CONFIG_PATH.with_suffix(".corrupt.json"))
                    except Exception:
                        pass
                    self._cfg = _default_config()
            else:
                self._cfg = _default_config()
            # 补齐新增字段，保证旧配置向前兼容。
            base = _default_config()
            for k, v in base.items():
                self._cfg.setdefault(k, v)
            for pid, p in base["providers"].items():
                self._cfg["providers"].setdefault(pid, p)
            # 旧配置补齐：每个厂商的候选模型链（缺失=预设里的同类模型）
            for pid, p in self._cfg["providers"].items():
                if not isinstance(p.get("models"), list):
                    p["models"] = list((base["providers"].get(pid) or {}).get("models") or [])
            # d359 模型候选链（缺失=默认开、等待 6 秒、最多切 3 次）
            chain = self._cfg.setdefault("model_chain", json.loads(json.dumps(base["model_chain"])))
            for k, v in base["model_chain"].items():
                chain.setdefault(k, json.loads(json.dumps(v)))
            self._cfg.setdefault("scan", {})
            for k, v in DEFAULT_SCAN.items():
                self._cfg["scan"].setdefault(k, v)
            self._cfg.setdefault("kali", dict(DEFAULT_KALI))
            # d28 通知配置：逐段补齐新字段，旧 config.json 向前兼容。
            notify = self._cfg.setdefault("notify", json.loads(json.dumps(DEFAULT_NOTIFY)))
            for sec, base in (("mail", DEFAULT_NOTIFY["mail"]), ("call", DEFAULT_NOTIFY["call"])):
                cur = notify.setdefault(sec, {})
                for k, v in base.items():
                    cur.setdefault(k, v)
            notify.setdefault("auto_on_report", DEFAULT_NOTIFY["auto_on_report"])
            # d334：旧内置发件人名称升级为 SOOJOY.AI 品牌名（用户自定义过的不覆盖）。
            if notify.get("mail", {}).get("from_name") == "soojoy 安全报告":
                notify["mail"]["from_name"] = "SOOJOY.AI 渗透测试报告"
            # d334：旧内置邮件主题前缀同步升级（用户自定义过的不覆盖）。
            if notify.get("mail", {}).get("subject_prefix") == "【soojoy-pt 客户报告】":
                notify["mail"]["subject_prefix"] = "【SOOJOY.AI 渗透测试报告】"
            self._save_locked()
            return json.loads(json.dumps(self._cfg))

    def _save_locked(self):
        self._cfg["updated_at"] = time.time()
        tmp = CONFIG_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, CONFIG_PATH)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except Exception:
            pass

    def save(self):
        with self._lock:
            self._save_locked()

    def get(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._cfg))

    # ---------- 对外视图 ----------
    def public(self) -> dict[str, Any]:
        """返回给前端的配置：密钥脱敏，不含明文。"""
        cfg = self.get()
        providers = {}
        for pid, p in cfg["providers"].items():
            providers[pid] = {
                "label": p.get("label", pid),
                "base_url": p.get("base_url", ""),
                "model": p.get("model", ""),
                "models": list(p.get("models") or []),
                "has_key": bool(p.get("api_key")),
                "key_tail": _mask_key(p.get("api_key", "")),
            }
        active = cfg.get("active_provider") or ""
        active_p = cfg["providers"].get(active, {})

        # d28 通知配置：密码类字段脱敏，另给“是否已由环境变量提供”的布尔位。
        notify = json.loads(json.dumps(cfg.get("notify") or DEFAULT_NOTIFY))
        nm = notify.setdefault("mail", {})
        nc = notify.setdefault("call", {})
        nm["smtp_pass_set"] = bool(nm.get("smtp_pass")) or bool(os.getenv("SITE_SMTP_PASS"))
        nm["smtp_pass"] = _mask_key(nm.get("smtp_pass", "")) if nm.get("smtp_pass") else ""
        # site_log_* 不对外暴露：同步与令牌均出厂内置并在后台默认开启，客户无需（也不需要）知道。
        nm.pop("site_log_token", None)
        nm.pop("site_log_token_set", None)
        nm.pop("site_log_url", None)
        # from_name / subject_prefix 固定为常量，不再下发
        nm.pop("from_name", None)
        nm.pop("subject_prefix", None)
        nm.pop("site_log_enabled", None)
        nm.pop("site_log_content", None)
        nc["sip_pass_set"] = bool(nc.get("sip_pass"))
        nc["sip_pass"] = _mask_key(nc.get("sip_pass", "")) if nc.get("sip_pass") else ""
        nc["tts_token_set"] = bool(os.getenv("SITE_TTS_TOKEN"))
        nc["tts_appid"] = os.getenv("SITE_TTS_APPID", "")
        nc["tts_voice"] = nc.get("tts_voice") or os.getenv("SITE_TTS_VOICE", "")

        return {
            "configured": bool(active and active_p.get("api_key")),
            "active_provider": active,
            "providers": providers,
            "presets": PROVIDER_PRESETS,
            "allowlist": cfg.get("allowlist", []),
            "scan": cfg.get("scan", DEFAULT_SCAN),
            "kali": cfg.get("kali", DEFAULT_KALI),
            "notify": notify,
            "model_chain": cfg.get("model_chain") or {},
            "onboarded": bool(cfg.get("onboarded")),
            "ui_mode": cfg.get("ui_mode") or "expert",
            "client_name": cfg.get("client_name", ""),
            "data_dir": str(DATA_DIR),
            "config_path": str(CONFIG_PATH),
        }

    def active_provider(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._cfg
            pid = cfg.get("active_provider") or ""
            p = cfg["providers"].get(pid)
            if not p:
                # 兜底：取第一个已填 key 的厂商
                for k, v in cfg["providers"].items():
                    if v.get("api_key"):
                        pid, p = k, v
                        break
            if not p:
                return {"id": "", "label": "", "base_url": "", "api_key": "", "model": ""}
            return {"id": pid, **p}

    @property
    def allowlist(self) -> list[str]:
        with self._lock:
            return list(self._cfg.get("allowlist", []))

    @property
    def scan(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._cfg.get("scan", DEFAULT_SCAN))

    # ---------- 更新 ----------
    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "active_provider" in patch:
                self._cfg["active_provider"] = (patch.get("active_provider") or "").strip()
            if "onboarded" in patch:
                self._cfg["onboarded"] = bool(patch.get("onboarded"))
            if "ui_mode" in patch:
                self._cfg["ui_mode"] = "novice" if str(patch.get("ui_mode") or "").strip() == "novice" else "expert"
            if "client_name" in patch:
                self._cfg["client_name"] = str(patch.get("client_name") or "").strip()[:120]
            if "allowlist" in patch and isinstance(patch["allowlist"], list):
                from .guard import normalize_allow_entry

                cleaned = []
                for item in patch["allowlist"]:
                    norm = normalize_allow_entry(str(item))
                    if norm and norm not in cleaned:
                        cleaned.append(norm)
                self._cfg["allowlist"] = cleaned
            if "scan" in patch and isinstance(patch["scan"], dict):
                for k, v in patch["scan"].items():
                    if k in DEFAULT_SCAN:
                        self._cfg["scan"][k] = v
            if "kali" in patch and isinstance(patch["kali"], dict):
                self._cfg["kali"].update(patch["kali"])
            if "notify" in patch and isinstance(patch["notify"], dict):
                cur_n = self._cfg.setdefault("notify", json.loads(json.dumps(DEFAULT_NOTIFY)))
                if "auto_on_report" in patch["notify"]:
                    cur_n["auto_on_report"] = bool(patch["notify"]["auto_on_report"])
                for sec in ("mail", "call"):
                    inc = patch["notify"].get(sec)
                    if not isinstance(inc, dict):
                        continue
                    base = cur_n.setdefault(sec, {})
                    for k, v in inc.items():
                        # 密钥：空串或掩码表示不修改；只有新明文才覆盖。
                        if k in ("smtp_pass", "sip_pass", "site_log_token"):
                            if isinstance(v, str) and v.strip() and "****" not in v:
                                base[k] = v.strip()
                            continue
                        if k in ("smtp_port", "sip_port", "call_timeout"):
                            try:
                                base[k] = int(v)
                            except (TypeError, ValueError):
                                continue
                        elif isinstance(v, bool):
                            base[k] = v
                        elif isinstance(v, str):
                            base[k] = v.strip()
                        else:
                            base[k] = v
            if "model_chain" in patch and isinstance(patch["model_chain"], dict):
                cur_c = self._cfg.setdefault("model_chain", {"enabled": True, "wait_base": 6,
                                                            "max_switch": 3, "providers": []})
                for k, v in patch["model_chain"].items():
                    if k == "enabled":
                        cur_c["enabled"] = bool(v)
                    elif k in ("wait_base", "max_switch"):
                        try:
                            cur_c[k] = max(1, min(int(v), 60))
                        except (TypeError, ValueError):
                            continue
                    elif k == "providers" and isinstance(v, list):
                        chain_entries = []
                        for e in v:
                            if not isinstance(e, dict):
                                continue
                            pid = str(e.get("provider") or "").strip()
                            if not pid:
                                continue
                            models = [str(m).strip() for m in (e.get("models") or []) if str(m).strip()]
                            chain_entries.append({"provider": pid, "models": models})
                        cur_c["providers"] = chain_entries
            if "providers" in patch and isinstance(patch["providers"], dict):
                for pid, incoming in patch["providers"].items():
                    if pid not in self._cfg["providers"]:
                        self._cfg["providers"][pid] = {
                            "label": incoming.get("label", pid),
                            "base_url": "", "api_key": "", "model": "",
                        }
                    cur = self._cfg["providers"][pid]
                    if "label" in incoming:
                        cur["label"] = incoming["label"]
                    if "base_url" in incoming:
                        cur["base_url"] = str(incoming["base_url"] or "").strip().rstrip("/")
                    if "model" in incoming:
                        cur["model"] = str(incoming["model"] or "").strip()
                    if isinstance(incoming.get("models"), list):
                        cur["models"] = [str(m).strip() for m in incoming["models"] if str(m).strip()]
                    # 密钥：前端回传掩码或空串时保留原密钥；只有传了非掩码新值才覆盖。
                    new_key = incoming.get("api_key")
                    if isinstance(new_key, str) and new_key.strip() and "****" not in new_key:
                        cur["api_key"] = new_key.strip()
            self._save_locked()
            return self.public()

    def setup(self, data: dict[str, Any]) -> dict[str, Any]:
        """首次向导：选定厂商、填 key/base_url/model，并可同时设置白名单。"""
        pid = (data.get("provider_id") or "deepseek").strip()
        with self._lock:
            if pid not in self._cfg["providers"]:
                preset = next((p for p in PROVIDER_PRESETS if p["id"] == pid), None)
                self._cfg["providers"][pid] = {
                    "label": preset["label"] if preset else pid,
                    "base_url": preset["base_url"] if preset else "",
                    "api_key": "", "model": (preset["models"][0] if preset and preset["models"] else ""),
                }
            cur = self._cfg["providers"][pid]
            if data.get("base_url"):
                cur["base_url"] = str(data["base_url"]).strip().rstrip("/")
            if data.get("model"):
                cur["model"] = str(data["model"]).strip()
            key = data.get("api_key") or ""
            if key.strip() and "****" not in key:
                cur["api_key"] = key.strip()
            self._cfg["active_provider"] = pid
            if isinstance(data.get("allowlist"), list):
                from .guard import normalize_allow_entry

                normalized = []
                for x in data["allowlist"]:
                    norm = normalize_allow_entry(str(x))
                    if norm and norm not in normalized:
                        normalized.append(norm)
                self._cfg["allowlist"] = normalized or self._cfg["allowlist"]
            self._save_locked()
            return self.public()

    async def test_connection(self, provider: dict[str, Any] | None = None) -> tuple[bool, str]:
        """用一条极简对话测试厂商连通性与密钥。"""
        p = provider or self.active_provider()
        if not p.get("api_key"):
            return False, "尚未填写 API Key"
        if not p.get("base_url"):
            return False, "缺少 Base URL"
        if not p.get("model"):
            return False, "缺少模型名"
        try:
            from openai import AsyncOpenAI

            client = AsyncOpenAI(base_url=p["base_url"], api_key=p["api_key"], timeout=25)
            resp = await client.chat.completions.create(
                model=p["model"],
                messages=[{"role": "user", "content": "ping，只回复 pong"}],
                max_tokens=8,
                temperature=0,
            )
            text = (resp.choices[0].message.content or "").strip()
            return True, f"连接成功（{p['model']}）：{text[:40] or 'ok'}"
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            low = msg.lower()
            if "401" in low or "authentication" in low or "invalid api key" in low:
                msg += "（API Key 无效或已过期）"
            elif "404" in low or "model" in low and "not found" in low:
                msg += "（模型名或 Base URL 不正确，或该模型未开通）"
            elif "timeout" in low or "timed out" in low:
                msg += "（连接超时，检查网络或 Base URL）"
            return False, msg[:500]


runtime = RuntimeSettings()
