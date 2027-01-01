"""
Central settings for the Patch Watch platform.

Every path and secret comes from here, so the code runs the same on any
machine or in Docker. Values can be overridden with environment variables
or a local .env file (see .env.example).
"""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:  # python-dotenv is optional
    pass

BASE_DIR = Path(__file__).resolve().parent


def _path(env_name: str, default: Path) -> Path:
    value = os.getenv(env_name)
    return Path(value).expanduser().resolve() if value else default


DATA_DIR = _path("PW_DATA_DIR", BASE_DIR / "data")          # bundled data (demo snapshot, samples)
# Where the app writes: the database, business profiles, alert state and
# outputs. On a host, point PW_VAR_DIR at a persistent disk.
VAR_DIR = _path("PW_VAR_DIR", DATA_DIR)
OUTPUT_DIR = _path("PW_OUTPUT_DIR", VAR_DIR / "outputs" if os.getenv("PW_VAR_DIR") else BASE_DIR / "outputs")
TEMPLATE_DIR = BASE_DIR / "templates"
AGENTS_DIR = BASE_DIR / "agents"

DB_PATH = _path("PW_DB_PATH", VAR_DIR / "threats.db")
ORG_PROFILE_PATH = _path("PW_ORG_PROFILE", DATA_DIR / "org_profile.json")
ALERT_STATE_PATH = VAR_DIR / "alert_state.json"
DEMO_SNAPSHOT_PATH = DATA_DIR / "demo" / "threats_snapshot.json"

# Threat feeds
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
HTTP_TIMEOUT = int(os.getenv("PW_HTTP_TIMEOUT", "30"))

# AI (Analyst summaries and the daily brief)
# auto: Claude if Anthropic credentials are set, else Ollama if running, else none
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "auto")
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-opus-5-6")
ANTHROPIC_EFFORT = os.getenv("ANTHROPIC_EFFORT", "low")   # low | medium | high
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
AI_SUMMARY_LIMIT = int(os.getenv("PW_AI_SUMMARY_LIMIT", "20"))   # CVEs summarized per run

# Run log: every agent step and AI call, as JSON lines (see agents/runlog.py)
RUN_LOG = os.getenv("PW_RUN_LOG", "on")                      # off to disable
RUN_LOG_PATH = os.getenv("PW_RUN_LOG_PATH") or None         # default: <VAR_DIR>/logs/agent_runs.jsonl

# Email alerts (off unless SMTP settings are present)
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USER)

# Daily brief
BRIEF_EMAIL = os.getenv("PW_BRIEF_EMAIL", "false").lower() in ("1", "true", "yes")
PROFILES_DIR = _path("PW_PROFILES_DIR", VAR_DIR / "profiles")
SAMPLE_PROFILES_DIR = DATA_DIR / "profiles"

# Run the pipeline from inside the web server every N hours (0 = off).
# Use this on a host without cron.
SCHEDULE_HOURS = float(os.getenv("PW_SCHEDULE_HOURS", "0"))

# Data retention
RETENTION_DAYS = int(os.getenv("PW_RETENTION_DAYS", "90"))
MAX_THREATS = int(os.getenv("PW_MAX_THREATS", "5000"))


def ensure_dirs() -> None:
    """Create the data and output folders if they don't exist."""
    VAR_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
