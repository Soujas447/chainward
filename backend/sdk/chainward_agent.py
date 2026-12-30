"""Connect your own agent to a CHAINWARD gateway. One file; needs only `cryptography`.

    agent = Agent.enrol("http://127.0.0.1:3000", workspace, token, key_file="agent.json")
    agent = Agent.load("agent.json")                       # afterwards
    reply = agent.request("web.search", "RES-WEB", records=5)
    if reply["decision"] == "ALLOWED": use(reply["data"]["rows"])

The private key is generated here and is never sent anywhere. Keep the key file secret.
"""
import hashlib
import json
import os
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class ChainwardError(Exception):
    pass


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _post(url: str, body: dict) -> dict:
    request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.load(exc).get("detail")
        except ValueError:
            detail = exc.reason
        raise ChainwardError(f"{exc.code}: {detail}") from exc


class Agent:
    def __init__(self, state: dict, key_file: str):
        self._state, self._file = state, key_file
        self._key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(state["private_key"]))
        self.id = state["agent_id"]

    @classmethod
    def enrol(cls, url: str, workspace: str, token: str, key_file: str) -> "Agent":
        if os.path.exists(key_file):
            raise ChainwardError(f"{key_file} already exists. Choose another file so that no key is overwritten.")
        key, url = Ed25519PrivateKey.generate(), url.rstrip("/")
        public = key.public_key().public_bytes_raw().hex()
        proof = {"purpose": "chainward.enrol", "workspace": workspace, "token_sha256": hashlib.sha256(token.encode()).hexdigest(), "public_key": public}
        reply = _post(f"{url}/api/enrol", {"workspace": workspace, "token": token, "public_key": public, "proof": key.sign(_canonical(proof)).hex()})
        agent = cls({"url": url, "workspace": workspace, "agent_id": reply["agent_id"], "credential": reply["credential"],
                     "private_key": key.private_bytes_raw().hex()}, key_file)
        agent._save()
        return agent

    @classmethod
    def load(cls, key_file: str) -> "Agent":
        with open(key_file, encoding="utf-8") as fh:
            return cls(json.load(fh), key_file)

    def _save(self):
        temporary = f"{self._file}.new"
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            json.dump(self._state, fh, indent=1)
        os.replace(temporary, self._file)

    def _send(self, operation: str, **fields) -> dict:
        body = {"workspace": self._state["workspace"], "agent_id": self.id, "credential_id": self._state["credential"]["id"], "operation": operation,
                "nonce": secrets.token_hex(16), "issued_at": datetime.now(timezone.utc).isoformat(), **fields}
        return _post(f"{self._state['url']}/api/gateway/execute", {"request": body, "signature": self._key.sign(_canonical(body)).hex()})

    def request(self, operation: str, resource: str, records: int = 1, text: str | None = None) -> dict:
        """Returns the decision, the reason, every control that was checked and, if allowed, the data."""
        expires = datetime.fromisoformat(self._state["credential"]["expires_at"])
        if expires - datetime.now(timezone.utc) < timedelta(hours=12):
            self.renew()
        return self._send(operation, resource_id=resource, records=records, **({"payload": {"text": text}} if text else {}))

    def delegate(self, to: str, scopes: list[str], task: str, hours: int = 4) -> dict:
        return self._send("delegation.create", resource_id=None, records=0, child_id=to, scopes=scopes, task=task, ttl_hours=hours)

    def renew(self) -> dict:
        reply = self._send("credential.renew")
        if reply["decision"] == "ALLOWED":
            self._state["credential"] = reply["credential"]
            self._save()
        return reply
