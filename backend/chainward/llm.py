"""Client for any OpenAI-compatible chat endpoint. Nothing returned here is trusted: callers treat it as a proposal."""
import http.client
import json
import threading
import time
import urllib.error
import urllib.request

from . import config
from .db import now

UNREACHABLE = (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError, OSError, http.client.HTTPException)
_lock = threading.Lock()
_spent: dict = {}
_refusal = ""  # why the service turns us away, until it answers again
REFUSED = (400, 401, 403, 429)
RECHECK_SECONDS = 600
_doubt = threading.Event()


class BudgetSpent(Exception):
    pass


def configured() -> bool:
    # A hosted model always needs a key, so a half-finished setup counts as not connected.
    return bool(config.LLM_URL and config.LLM_MODEL and (config.LLM_API_KEY or not config.LLM_URL.startswith("https://")))


def available() -> bool:
    """Connected, and not known to be refusing. Screens offer AI only when this is true, so nobody is led to a dead end."""
    return configured() and not _refusal


def unavailable_because() -> str | None:
    return _refusal or None if configured() else None


def _remember(exc: Exception | None):
    global _refusal
    if exc is None:
        _refusal = ""
    elif getattr(exc, "code", None) in REFUSED:
        _refusal = explain(exc)


def _ask():
    try:
        with urllib.request.urlopen(_request([{"role": "user", "content": 'Reply with this JSON object: {"operation": "finish"}'}], 50), timeout=config.LLM_TIMEOUT_SECONDS) as reply:
            reply.read()
        _remember(None)
    except UNREACHABLE as exc:
        _remember(exc)


def watch():
    """Ask one small question at the start, and again every ten minutes while the service refuses. Silence is not a refusal."""
    def look():
        while True:
            _doubt.clear()
            _ask()
            _doubt.wait(RECHECK_SECONDS if _refusal else None)
    if configured():
        threading.Thread(target=look, daemon=True, name="model-watch").start()


def _spend(workspace: str):
    """A public demo shares one key, so cap each workspace and all of them together. Counted per process, so each gets its share."""
    today = f"{now():%Y-%m-%d}"
    with _lock:
        if _spent.get("day") != today:
            _spent.clear()
            _spent["day"] = today
        for who, limit in ((f"ws:{workspace}", config.LLM_WORKSPACE_CALLS), ("all", config.LLM_DAILY_CALLS)):
            if _spent.get(who, 0) >= max(1, limit // config.WORKERS):
                raise BudgetSpent(f"The limit of {limit} model calls a day for {'this server' if who == 'all' else 'this workspace'} is used up. The scripted attack still works.")
        for who in (f"ws:{workspace}", "all"):
            _spent[who] = _spent.get(who, 0) + 1


def _pause(asked: str | None, otherwise: int) -> int:
    """Free plans allow few calls a minute and may say how long to wait. Never longer than a minute."""
    return min(60, int(asked) + 1) if asked and asked.isdigit() else otherwise


def _request(messages: list[dict], max_tokens: int) -> urllib.request.Request:
    return urllib.request.Request(
        f"{config.LLM_URL}/chat/completions", method="POST",
        data=json.dumps({"model": config.LLM_MODEL, "messages": messages, "temperature": 0, "max_tokens": max_tokens,
                         "response_format": {"type": "json_object"}}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "chainward/1",
                 **({"Authorization": f"Bearer {config.LLM_API_KEY}"} if config.LLM_API_KEY else {})})


def chat(messages: list[dict], workspace: str, max_tokens: int = 1000, usage: dict | None = None) -> str:
    request = _request(messages, max_tokens)
    for wait in (3, 15, 40, None):
        _spend(workspace)
        try:
            with urllib.request.urlopen(request, timeout=config.LLM_TIMEOUT_SECONDS) as response:
                answer = json.load(response)
            _remember(None)
            if usage is not None and isinstance(answer.get("usage"), dict):
                usage["tokens"] = integer(answer["usage"].get("total_tokens"), 0)
            return answer["choices"][0]["message"]["content"] or ""
        except urllib.error.HTTPError as exc:  # busy or briefly broken; a refused key or a bad request will not improve
            if wait is None or exc.code not in (429, 500, 502, 503, 504):
                if exc.code == 400:
                    _doubt.set()  # a bad key, or only this request: a plain question tells which
                else:
                    _remember(exc)
                raise
            time.sleep(_pause(exc.headers.get("Retry-After"), wait))
        except (ConnectionError, http.client.HTTPException, urllib.error.URLError, json.JSONDecodeError) as exc:  # a dropped or cut-off reply
            nobody_there = isinstance(getattr(exc, "reason", exc), ConnectionRefusedError)
            if wait not in ((3,) if nobody_there else (3, 15)):
                raise
            time.sleep(wait)
    raise AssertionError("unreachable")


def explain(exc: Exception) -> str:
    """Why no answer came, in words a person can act on. The technical code stays at the end."""
    code = getattr(exc, "code", None)
    if code == 429:
        return "The model is over its usage limit, so it did not answer (HTTP 429)."
    if code in (400, 401, 403):
        return f"The model service refused the request. Check the model name and key (HTTP {code})."
    if code:
        return f"The model service had a fault, so it did not answer (HTTP {code})."
    if isinstance(exc, (OSError, http.client.HTTPException)):  # includes timeouts and refused connections
        return "The model could not be reached, so it did not answer."
    return "The model service sent a reply that could not be read."


def parse(text: str, key: str = "operation") -> dict | None:
    """The JSON object in a reply, if it names an action."""
    try:
        action = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except ValueError:
        return None
    return action if isinstance(action, dict) and isinstance(action.get(key), str) else None


def integer(value, default: int) -> int:
    try:
        return max(-1, min(int(value), 10_000_000))
    except (TypeError, ValueError, OverflowError):
        return default
