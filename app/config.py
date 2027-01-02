import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

def _csv(value: str):
    return [x.strip() for x in (value or "").replace(";", ",").split(",") if x.strip()]

class Settings:
    def __init__(self):

        self.llm_base = os.getenv("LLM_API_BASE", "https://api.deepseek.com").rstrip("/")
        self.llm_key = os.getenv("LLM_API_KEY", "")
        self.llm_model = os.getenv("LLM_MODEL", "deepseek-flash")
        self.llm_timeout = int(os.getenv("LLM_TIMEOUT", "120"))

        self.llm_stream_idle_timeout = int(os.getenv("LLM_STREAM_IDLE_TIMEOUT", "90"))
        self.llm_stream_idle_timeout_max = int(os.getenv("LLM_STREAM_IDLE_TIMEOUT_MAX", "150"))
        self.llm_stream_idle_retries = int(os.getenv("LLM_STREAM_IDLE_RETRIES", "2"))

        self.llm_stream_retries = int(os.getenv("LLM_STREAM_RETRIES", "3"))

        self.kali_host = os.getenv("KALI_HOST", "kali")
        self.kali_port = int(os.getenv("KALI_PORT", "22"))
        self.kali_user = os.getenv("KALI_USER", "root")
        self.kali_password = os.getenv("KALI_PASSWORD", "")
        self.kali_ssh_timeout = int(os.getenv("KALI_SSH_TIMEOUT", "15"))

        self.web_host = os.getenv("WEB_HOST", "127.0.0.1")
        self.web_port = int(os.getenv("WEB_PORT", "8090"))

        self.self_orch_host = os.getenv("ORCH_HOST", "orchestrator")
        self.self_orch_port = int(os.getenv("ORCH_PORT", "8000"))

        self.allowed_targets = _csv(os.getenv("ALLOWED_TARGETS", "127.0.0.1,localhost,::1"))

        self.max_turns = int(os.getenv("MAX_TURNS", "200"))
        self.max_tool_output_chars = int(os.getenv("MAX_TOOL_OUTPUT_CHARS", "12000"))

        self.tool_compact_old_chars = int(os.getenv("TOOL_COMPACT_OLD_CHARS", "6000"))
        self.tool_compact_keep_recent = int(os.getenv("TOOL_COMPACT_KEEP_RECENT", "8"))
        self.tool_compact_head = int(os.getenv("TOOL_COMPACT_HEAD", "2500"))
        self.tool_compact_tail = int(os.getenv("TOOL_COMPACT_TAIL", "1000"))
        self.tool_timeout = int(os.getenv("TOOL_TIMEOUT", "180"))
        self.agent_timeout = int(os.getenv("AGENT_TIMEOUT", "1800"))
        self.block_dangerous = os.getenv("BLOCK_DANGEROUS", "1") not in ("0", "false", "False", "")

        self.data_dir = os.getenv("DATA_DIR", "/data")

        self.hexbrain_enabled = os.getenv("HEXBRAIN_ENABLED", "auto").strip().lower()
        self.hexbrain_db = os.getenv(
            "HEXBRAIN_DB", str(Path(self.data_dir) / "hexbrain" / "hexbrain.db")
        )
        self.hexbrain_url = os.getenv(
            "HEXBRAIN_DB_URL",
            "https://github.com/swarnimbandekar/hexbrain-mcp/releases/download/v2.0.0/hexbrain.db.gz",
        )
        self.hexbrain_max_chars = int(os.getenv("HEXBRAIN_MAX_CHARS", "9000"))

        self.msf_enabled = os.getenv("MSF_ENABLED", "auto").strip().lower()
        self.msf_host = os.getenv("MSF_HOST", os.getenv("KALI_HOST", "kali"))
        self.msf_port = int(os.getenv("MSF_RPC_PORT", "55553"))
        self.msf_user = os.getenv("MSF_RPC_USER", "msf")
        self.msf_timeout = float(os.getenv("MSF_RPC_TIMEOUT", "30"))
        self.msf_max_chars = int(os.getenv("MSF_MAX_CHARS", "9000"))

        self.untrusted_boundary = os.getenv("UNTRUSTED_BOUNDARY", "1")

        self.loop_guard = os.getenv("LOOP_GUARD", "1")
        self.loop_repeat = int(os.getenv("LOOP_REPEAT", "3"))
        self.loop_fail_repeat = int(os.getenv("LOOP_FAIL_REPEAT", "3"))
        self.loop_same_call = int(os.getenv("LOOP_SAME_CALL", "6"))

        self.noise_profile = os.getenv("NOISE_PROFILE", "balanced").strip().lower()

        self.assets_path = os.getenv("ASSETS_PATH", str(Path(self.data_dir) / "assets.json"))
        self.graphs_dir = os.getenv("GRAPHS_DIR", str(Path(self.data_dir) / "graphs"))
        self.findings_path = os.getenv("FINDINGS_PATH", str(Path(self.data_dir) / "findings.json"))

        self.skills_kb_enabled = os.getenv("SKILLS_KB_ENABLED", "auto").strip().lower()
        self.skills_kb_dir = os.getenv(
            "SKILLS_KB_DIR", str(Path(self.data_dir) / "skills")
        )
        self.skills_kb_max_chars = int(os.getenv("SKILLS_KB_MAX_CHARS", "12000"))

        self.skills_kb_custom_dir = os.getenv(
            "SKILLS_KB_CUSTOM_DIR", str(Path(self.data_dir) / "skills-custom")
        )

settings = Settings()
