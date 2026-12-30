"""SIMULATED agent runtimes: hold each simulated agent's key and produce signed requests.

The gateway never reads these keys. It sees only the signed request, exactly as it would from an
agent running elsewhere. For external agents there is no key here, so nothing can sign as them.
"""
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import crypto
from .audit import current_run
from .db import now
from .models import Credential, RuntimeKey


def credential_of(db: Session, agent_id: str) -> Credential | None:
    return db.scalars(select(Credential).where(Credential.agent_id == agent_id, Credential.run_id == current_run(db).id)
                      .order_by(Credential.issued_at.desc())).first()


def private_key(db: Session, agent_id: str) -> str | None:
    key = db.get(RuntimeKey, agent_id)
    return crypto.unseal(key.sealed_key, f"{db.info['store']}:{agent_id}") if key else None


def signed_request(db: Session, agent_id: str, operation: str, resource_id: str | None = None, records: int = 1,
                   credential_id: str | None = None, **extra) -> tuple[dict, str]:
    cred = None if credential_id else credential_of(db, agent_id)
    body = {"workspace": db.info["store"], "agent_id": agent_id, "credential_id": credential_id or (cred.id if cred else None),
            "operation": operation, "resource_id": resource_id, "records": records,
            "nonce": secrets.token_hex(16), "issued_at": now().isoformat(), **extra}
    key = private_key(db, agent_id)
    return body, crypto.sign(key, body) if key else ""
