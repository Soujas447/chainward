"""Agent identities: keys, credentials, enrolment of external agents and credential renewal."""
import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, crypto
from .authorization import RENEW, credential_body, evaluate
from .cascade import Conflict
from .db import now, write_tx
from .models import Agent, Credential, Enrolment, Incident, Policy, RuntimeKey, UsedNonce

MAX_EXTERNAL = 25


def issue_credential(db: Session, agent: Agent) -> Credential:
    run = audit.current_run(db)
    n = db.scalar(select(func.count()).select_from(Credential).where(Credential.run_id == run.id, Credential.agent_id == agent.id))
    ttl = db.get(Policy, agent.policy_id).credential_ttl_hours
    cred = Credential(id=f"CRD-{run.id:02d}-{agent.id}" + (f"-{n + 1}" if n else ""), run_id=run.id, agent_id=agent.id,
                      fingerprint=agent.fingerprint, issued_at=now(), expires_at=now() + timedelta(hours=ttl), signature="")
    cred.signature = crypto.authority_sign(credential_body(cred))
    db.add(cred)
    db.flush()
    return cred


def bind_key(db: Session, agent: Agent, public_key: str):
    """Give an agent a new key. The epoch moves too, so nothing authorized under the old key survives."""
    agent.public_key, agent.fingerprint = public_key, crypto.fingerprint(public_key)
    agent.auth_epoch = (agent.auth_epoch or 0) + 1
    agent.held_until, agent.volume_used, agent.volume_at = None, 0, None  # earned by the old identity


def rotate_simulated(db: Session, agent: Agent):
    private, public = crypto.generate_keypair()
    bind_key(db, agent, public)
    db.add(agent)
    db.flush()
    key = db.get(RuntimeKey, agent.id) or RuntimeKey(agent_id=agent.id)
    key.sealed_key = crypto.seal(private, f"{db.info['store']}:{agent.id}")
    db.add(key)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def proof_body(workspace: str, token: str, public_key: str) -> dict:
    return {"purpose": "chainward.enrol", "workspace": workspace, "token_sha256": _token_hash(token), "public_key": public_key}


def _invitation(db: Session, agent_id: str, name: str, role: str, owner: str, policy_id: str, permissions: list[str], actor: str) -> str:
    token = secrets.token_urlsafe(24)
    for old in db.scalars(select(Enrolment).where(Enrolment.agent_id == agent_id, Enrolment.used.is_(False))):
        old.used = True
    db.add(Enrolment(token_hash=_token_hash(token), agent_id=agent_id, name=name, role=role, owner=owner, policy_id=policy_id,
                     permissions=permissions, invited_by=actor, expires_at=now() + timedelta(hours=1)))
    audit.append(db, actor=actor, target=agent_id, action="agent.invited", origin="operator", severity="notice", result="succeeded",
                 description=f"{actor} invited {name} to enrol as {agent_id}", details={"policy_id": policy_id, "permissions": permissions})
    return token


def invite(db: Session, *, name: str, role: str, owner: str, policy_id: str, permissions: list[str], actor: str) -> tuple[str, str]:
    with write_tx(db):
        policy = db.get(Policy, policy_id)
        if not policy:
            raise Conflict(f"Policy {policy_id} does not exist.")
        bad = sorted(p for p in permissions if p not in policy.allowed_permissions or p in policy.denied_permissions)
        if bad:
            raise Conflict(f"{policy_id} does not allow {', '.join(bad)}.")
        ids = set(db.scalars(select(Agent.id).where(Agent.kind == "external"))) | set(db.scalars(select(Enrolment.agent_id)))
        if len(ids) >= MAX_EXTERNAL:
            raise Conflict(f"This workspace already has {MAX_EXTERNAL} external agents.")
        agent_id = f"X{max((int(i[1:]) for i in ids), default=0) + 1}"
        return agent_id, _invitation(db, agent_id, name, role, owner, policy_id, sorted(set(permissions)), actor)


def reinvite(db: Session, agent: Agent, actor: str) -> str:
    """A revoked external agent returns only by enrolling again with a key we have never seen. Call inside write_tx."""
    return _invitation(db, agent.id, agent.name, agent.role, agent.owner, agent.policy_id, agent.permissions, actor)


def reinvite_outside_incident(db: Session, agent_id: str, actor: str) -> str:
    with write_tx(db):
        agent = db.get(Agent, agent_id)
        if not agent or agent.kind != "external":
            raise Conflict("Only external agents can be invited again.")
        if agent.identity_status == "active" and agent.status == "active":
            raise Conflict(f"{agent_id} is active and does not need a new invitation.")
        for i in db.scalars(select(Incident).where(Incident.run_id == audit.current_run(db).id, Incident.state != "recovered")):
            if i.root_agent_id == agent_id or agent_id in [e["agent_id"] for e in (i.analysis or {}).get("entities", [])]:
                raise Conflict(f"{agent_id} is part of {i.id}. Reinstate it there.")
        return reinvite(db, agent, actor)


def enrol(db: Session, token: str, public_key: str, proof: str) -> tuple[Agent, Credential]:
    with write_tx(db):
        e = db.get(Enrolment, _token_hash(token))
        if not e or e.used or e.expires_at <= now():
            raise Conflict("This invitation is unknown, already used or expired.")
        if not crypto.verify(public_key, proof, proof_body(db.info["store"], token, public_key)):
            raise Conflict("The proof does not show possession of this key.")
        if db.scalars(select(Agent).where(Agent.fingerprint == crypto.fingerprint(public_key))).first() \
                or db.scalars(select(Credential).where(Credential.fingerprint == crypto.fingerprint(public_key))).first():
            raise Conflict("This key has been used before. Generate a new one.")
        e.used = True
        agent = db.get(Agent, e.agent_id)
        returning = agent is not None
        if not returning:
            agent = Agent(id=e.agent_id, kind="external", name=e.name, role=e.role, owner=e.owner, policy_id=e.policy_id,
                          permissions=e.permissions, auth_epoch=0)
        else:
            agent.reinstated_at = now()
        bind_key(db, agent, public_key)
        agent.status, agent.identity_status, agent.trust_state = "active", "active", "healthy"
        db.add(agent)
        db.flush()
        cred = issue_credential(db, agent)
        audit.append(db, actor="identity-service", target=agent.id, action="identity.enrolled", severity="notice", result="succeeded", new_state="active",
                     description=f"{agent.name} enrolled {'again ' if returning else ''}with its own key and received {cred.id}",
                     details={"fingerprint": agent.fingerprint, "credential_id": cred.id, "invited_by": e.invited_by})
        return agent, cred


def renew(db: Session, body: dict, signature: str) -> tuple[object, Credential | None]:
    """An agent in good standing replaces its credential before it expires. Same live checks as any other request."""
    with write_tx(db):
        decision = evaluate(db, body, signature)
        cred = None
        if "REQUEST_SIGNATURE" not in decision.failed and "REQUEST_FRESH" not in decision.failed and decision.checks[0].passed:
            db.add(UsedNonce(nonce=body["nonce"], seen_at=now()))
        if decision.allowed:
            cred = issue_credential(db, db.get(Agent, body["agent_id"]))
            old = db.get(Credential, body["credential_id"])
            old.status, old.revoked_at = "revoked", now()
        audit.append(db, actor=str(body.get("agent_id"))[:80], target=cred.id if cred else "gateway", action=RENEW, origin="runtime",
                     decision=decision.verdict, result="executed" if cred else "blocked", severity="info" if cred else "warning",
                     description=f"{body.get('agent_id')} requested a new credential",
                     details={"request": body, "signature": signature, "authorization": decision.as_dict()})
        return decision, cred
