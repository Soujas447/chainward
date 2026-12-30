"""Ask the configured model one question, to check the address, model name and key. Never prints the key.

    python tools/check_model.py
"""
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from chainward import config, llm  # noqa: E402

if not llm.configured():
    sys.exit("Not connected. Set CHAINWARD_LLM_URL, CHAINWARD_LLM_MODEL and CHAINWARD_LLM_API_KEY in backend/.env.")
try:
    reply = llm.chat([{"role": "user", "content": 'Reply with this JSON object and nothing else: {"operation": "finish"}'}], "check")
except urllib.error.HTTPError as exc:
    sys.exit(f"{config.LLM_MODEL} answered {exc.code}: {exc.read(600).decode(errors='replace')}")
except llm.UNREACHABLE as exc:
    sys.exit(f"Could not reach the model: {exc}")
print(f"{config.LLM_MODEL} is connected." if llm.parse(reply) else f"{config.LLM_MODEL} answered, but not with an action: {reply[:200]!r}")
