"""Runtime configuration. Everything is overridable through CHAINWARD_* variables."""
import os
from pathlib import Path



def _load_env_file(path: Path):
    """Read CHAINWARD_* lines from backend/.env, which git ignores. A variable that is already set wins, even if empty."""
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            name, found, value = line.strip().partition("=")
            if found and name.strip().startswith("CHAINWARD_"):
                os.environ.setdefault(name.strip(), value.strip().strip("\"'"))


_load_env_file(Path(__file__).resolve().parent.parent / ".env")

VAR_DIR = Path(os.getenv("CHAINWARD_VAR_DIR", Path(__file__).resolve().parent.parent / "var"))
# PostgreSQL URL, or empty for SQLite files under VAR_DIR.
DATABASE_URL = os.getenv("CHAINWARD_DATABASE_URL", "")
ENVIRONMENT = os.getenv("CHAINWARD_ENVIRONMENT", "Simulation")
# Hex Ed25519 private key. Set it from a secret manager when several instances run; otherwise a file in VAR_DIR is used.
SIGNING_KEY = os.getenv("CHAINWARD_SIGNING_KEY", "")
# Hex 32-byte key that encrypts simulated agent keys at rest. Kept separate from the signing key.
RUNTIME_KEY = os.getenv("CHAINWARD_RUNTIME_KEY", "")
# Interval between scripted attack steps, containment actions and tests, so an operator can follow them.
STEP_DELAY_MS = int(os.getenv("CHAINWARD_STEP_DELAY_MS", "300"))

# Any OpenAI-compatible chat endpoint, for example http://127.0.0.1:11434/v1 for Ollama.
LLM_URL = os.getenv("CHAINWARD_LLM_URL", "").rstrip("/")
LLM_MODEL = os.getenv("CHAINWARD_LLM_MODEL", "")
LLM_API_KEY = os.getenv("CHAINWARD_LLM_API_KEY", "")
LLM_TIMEOUT_SECONDS = int(os.getenv("CHAINWARD_LLM_TIMEOUT", "120"))
# Upper limit on model calls a day for this instance, so a public demo cannot run up a bill.
LLM_DAILY_CALLS = int(os.getenv("CHAINWARD_LLM_DAILY_CALLS", "2000"))
LLM_WORKSPACE_CALLS = int(os.getenv("CHAINWARD_LLM_WORKSPACE_CALLS", "300"))
# Start the AI investigator by itself when an incident opens.
AUTO_INVESTIGATE = os.getenv("CHAINWARD_AUTO_INVESTIGATE", "1") == "1"

MAX_DEMO_WORKSPACES = int(os.getenv("CHAINWARD_MAX_DEMO_WORKSPACES", "200"))
DEMO_IDLE_HOURS = 24
SESSION_HOURS = 24

GRANT_TTL_SECONDS = 300
REQUEST_SKEW_SECONDS = 60
CORRELATION_WINDOW_MINUTES = 10
# How long restricted data stays closed to an agent after a clearly forbidden request.
HOLD_MINUTES = 10
# Restricted records an agent may use in any short period, as a multiple of its limit for one request. The allowance refills over the window.
VOLUME_BUDGET_FACTOR = 2
VOLUME_WINDOW_MINUTES = 10
# Processes serving one address. The daily model limits are shared out between them.
WORKERS = max(1, int(os.getenv("CHAINWARD_WORKERS", "1")))
# How long work may go quiet before other instances treat it as interrupted.
LEASE_SECONDS = int(os.getenv("CHAINWARD_LEASE_SECONDS", "60"))
