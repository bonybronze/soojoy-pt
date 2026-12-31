"""集中读取环境变量（.env 由 scripts/init-env.sh 生成）。"""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _csv(value: str):
    return [x.strip() for x in (value or "").replace(";", ",").split(",") if x.strip()]


class Settings:
    def __init__(self):
        # DeepSeek（OpenAI 兼容）
        self.llm_base = os.getenv("LLM_API_BASE", "https://api.deepseek.com").rstrip("/")
        self.llm_key = os.getenv("LLM_API_KEY", "")
        self.llm_model = os.getenv("LLM_MODEL", "deepseek-flash")
        self.llm_timeout = int(os.getenv("LLM_TIMEOUT", "120"))
        # 流式响应：连续多少秒收不到任何 chunk（首字/中途断流）即判定卡死并报错，
        # 避免非流式/长上下文时前端长时间无反馈、SDK 静默重试把等待放大到数分钟。
        self.llm_stream_idle_timeout = int(os.getenv("LLM_STREAM_IDLE_TIMEOUT", "90"))
        # 首字节前遇到 5xx/429/连接错误时的总尝试次数（含首次）；已开始出字后中断不自动重试。
        self.llm_stream_retries = int(os.getenv("LLM_STREAM_RETRIES", "3"))

        # Kali SSH
        self.kali_host = os.getenv("KALI_HOST", "kali")
        self.kali_port = int(os.getenv("KALI_PORT", "22"))
        self.kali_user = os.getenv("KALI_USER", "root")
        self.kali_password = os.getenv("KALI_PASSWORD", "")
        self.kali_ssh_timeout = int(os.getenv("KALI_SSH_TIMEOUT", "15"))

        # Web
        self.web_host = os.getenv("WEB_HOST", "127.0.0.1")
        self.web_port = int(os.getenv("WEB_PORT", "8090"))

        # 容器化部署：kali 扫描器访问控制台后端(orchestrator)的内网地址/端口。
        # 浏览器/向导默认地址 127.0.0.1:WEB_PORT 是宿主映射口，在 kali 容器内不可达；
        # 扫描“控制台自身”时由 app.selfnet 透明适配到该容器内网地址。
        self.self_orch_host = os.getenv("ORCH_HOST", "orchestrator")
        self.self_orch_port = int(os.getenv("ORCH_PORT", "8000"))

        # 授权白名单
        self.allowed_targets = _csv(os.getenv("ALLOWED_TARGETS", "127.0.0.1,localhost,::1"))

        # 预算 / 护栏
        self.max_turns = int(os.getenv("MAX_TURNS", "200"))  # 仅在 tier 缺失/非法时兜底，正常以 agent.TIER_TURNS 为准
        self.max_tool_output_chars = int(os.getenv("MAX_TOOL_OUTPUT_CHARS", "12000"))
        # 多轮对话上下文瘦身：更早的 tool 结果超过该长度时压缩（保留头尾），
        # 最近若干条工具结果保持完整，避免长任务 prompt 累积到数十万 token 拖慢首字。
        self.tool_compact_old_chars = int(os.getenv("TOOL_COMPACT_OLD_CHARS", "6000"))
        self.tool_compact_keep_recent = int(os.getenv("TOOL_COMPACT_KEEP_RECENT", "8"))
        self.tool_compact_head = int(os.getenv("TOOL_COMPACT_HEAD", "2500"))
        self.tool_compact_tail = int(os.getenv("TOOL_COMPACT_TAIL", "1000"))
        self.tool_timeout = int(os.getenv("TOOL_TIMEOUT", "180"))
        self.agent_timeout = int(os.getenv("AGENT_TIMEOUT", "1800"))
        self.block_dangerous = os.getenv("BLOCK_DANGEROUS", "1") not in ("0", "false", "False", "")

        # 数据卷
        self.data_dir = os.getenv("DATA_DIR", "/data")

        # HexBrain 离线漏洞案例库（可选；库文件不随 OTA/镜像分发，需用 hexbrain_fetch 下载）
        # enabled: auto=库文件存在才挂载 AI 工具；1/true=强制开启；0/false=关闭
        self.hexbrain_enabled = os.getenv("HEXBRAIN_ENABLED", "auto").strip().lower()
        self.hexbrain_db = os.getenv(
            "HEXBRAIN_DB", str(Path(self.data_dir) / "hexbrain" / "hexbrain.db")
        )
        self.hexbrain_url = os.getenv(
            "HEXBRAIN_DB_URL",
            "https://github.com/swarnimbandekar/hexbrain-mcp/releases/download/v2.0.0/hexbrain.db.gz",
        )
        self.hexbrain_max_chars = int(os.getenv("HEXBRAIN_MAX_CHARS", "9000"))

        # Metasploit 集成（d357）：Kali 容器里跑 msfrpcd，编排器用零依赖 RPC 客户端直连。
        # enabled: auto=检测到 msfrpcd 才挂 AI 工具；1/true=强制挂载（缺失时首次调用自动安装）；
        # 0/false=完全关闭（不挂工具、不注入策略）。
        self.msf_enabled = os.getenv("MSF_ENABLED", "auto").strip().lower()
        self.msf_host = os.getenv("MSF_HOST", os.getenv("KALI_HOST", "kali"))
        self.msf_port = int(os.getenv("MSF_RPC_PORT", "55553"))
        self.msf_user = os.getenv("MSF_RPC_USER", "msf")
        self.msf_timeout = float(os.getenv("MSF_RPC_TIMEOUT", "30"))
        self.msf_max_chars = int(os.getenv("MSF_MAX_CHARS", "9000"))

        # d358 可信度与刹车
        # 不可信输出边界：工具结果/目标返回内容用 nonce 包裹，模型只当数据；1=开（默认），0=关。
        self.untrusted_boundary = os.getenv("UNTRUSTED_BOUNDARY", "1")
        # 反轮询/失败循环熔断：同一调用同一结果连续 N 次、或同一调用连续失败 N 次即暂停等人工。
        self.loop_guard = os.getenv("LOOP_GUARD", "1")
        self.loop_repeat = int(os.getenv("LOOP_REPEAT", "3"))
        self.loop_fail_repeat = int(os.getenv("LOOP_FAIL_REPEAT", "3"))
        # 目标噪声治理档位：off / quiet / balanced / aggressive（默认 balanced）。
        self.noise_profile = os.getenv("NOISE_PROFILE", "balanced").strip().lower()
        # 双图与漏洞台账的落盘位置（默认都在数据卷，容器重建不丢）。
        self.assets_path = os.getenv("ASSETS_PATH", str(Path(self.data_dir) / "assets.json"))
        self.graphs_dir = os.getenv("GRAPHS_DIR", str(Path(self.data_dir) / "graphs"))
        self.findings_path = os.getenv("FINDINGS_PATH", str(Path(self.data_dir) / "findings.json"))

        # 外部安全技能知识库（第三方课程技能，只读检索；数据在数据卷 /data/skills，
        # 不随 OTA/客户镜像分发，需手动 docker cp 导入；检索器只读取 .md，不执行脚本）
        # enabled: auto=目录存在才启用；1/true=强制开启；0/false=关闭
        self.skills_kb_enabled = os.getenv("SKILLS_KB_ENABLED", "auto").strip().lower()
        self.skills_kb_dir = os.getenv(
            "SKILLS_KB_DIR", str(Path(self.data_dir) / "skills")
        )
        self.skills_kb_max_chars = int(os.getenv("SKILLS_KB_MAX_CHARS", "12000"))
        # 用户在界面上传的自定义技能独立目录（与内置 /data/skills 分离，可单独删除；
        # 同样位于数据卷，不随 OTA/客户镜像分发）
        self.skills_kb_custom_dir = os.getenv(
            "SKILLS_KB_CUSTOM_DIR", str(Path(self.data_dir) / "skills-custom")
        )


settings = Settings()
