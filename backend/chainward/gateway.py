"""Policy enforcement point. Everything an agent does passes through here."""
import secrets
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, config, crypto, detection, sandbox
from .authorization import DELEGATE, Decision, evaluate, new_expiry, volume_used
from .db import now
from .models import Agent, AuditEvent, DataFlow, Delegation, Operation, UsedNonce


def _record(db: Session, body: dict, signature: str, decision: Decision, *, action: str, description: str, origin: str,
            phase: str, incident_id: str | None, result: str | None = None, extra: dict | None = None) -> AuditEvent:
    agent = db.get(Agent, body.get("agent_id") or "")
    # Only an authenticated request may burn a nonce or count as agent activity.
    if agent and "REQUEST_SIGNATURE" not in decision.failed:
        if body.get("nonce") and db.get(UsedNonce, body["nonce"]) is None:
            db.add(UsedNonce(nonce=body["nonce"], seen_at=now()))
        if origin == "runtime":
            agent.last_activity = now()
    deny_severity = "notice" if origin == "verification" else "warning"
    return audit.append(
        db, actor=str(body.get("agent_id"))[:80], target=str(body.get("resource_id") or body.get("child_id") or "gateway")[:80],
        action=action, description=description, decision=decision.verdict,
        result=result or ("executed" if decision.allowed else "blocked"),
        severity="info" if decision.allowed else deny_severity, phase=phase, origin=origin, incident_id=incident_id,
        details={"request": body, "signature": signature, "authorization": decision.as_dict(), **(extra or {})})


def execute(db: Session, body: dict, signature: str, *, grant: dict | None = None, origin: str = "runtime",
            phase: str = "normal", incident_id: str | None = None, description: str | None = None):
    """Authorize against live state and, only if allowed, perform the operation. Results are on decision.data."""
    if body.get("operation") == DELEGATE:
        return _delegate(db, body, signature, origin=origin, phase=phase, incident_id=incident_id, description=description)
    decision, outcome = evaluate(db, body, signature, grant), None
    if decision.allowed:
        agent, policy, resource = decision.rows
        if resource.sensitivity == "restricted":
            at = now()
            agent.volume_used, agent.volume_at = volume_used(agent, policy, at) + body["records"], at
        decision.data = sandbox.perform(db, agent, body["operation"], resource, body["records"], body.get("payload"))
        # The log records how much was returned and its hash, never the data itself.
        outcome = {"outcome": {"effect": decision.data["effect"], "records": decision.data["records"],
                               "sha256": crypto.sha256(crypto.canonical(decision.data["rows"])),
                               **({"written_by": decision.data["sources"]} if decision.data.get("sources") else {})}}
        if grant:
            db.get(Operation, grant["body"]["grant_id"]).status = "executed"
    event = _record(db, body, signature, decision, action=str(body.get("operation"))[:64], origin=origin, phase=phase, incident_id=incident_id, extra=outcome,
                    description=description or f"{body.get('agent_id')} requested {body.get('operation')} on {body.get('resource_id')}")
    if origin == "runtime" and decision.allowed:
        for writer, written_at in (decision.data.get("sources") or {}).items():
            db.add(DataFlow(run_id=event.run_id, event_id=event.event_id, writer_id=writer, reader_id=agent.id, resource_id=resource.id,
                            written_at=datetime.fromisoformat(written_at), read_at=event.timestamp))
    if origin == "runtime" and not decision.allowed:
        detection.inspect(db, event, decision)
    return decision, event


def _delegate(db, body, signature, *, origin, phase, incident_id, description):
    decision = evaluate(db, body, signature)
    if decision.allowed:
        run_id = audit.current_run(db).id
        n = db.scalar(select(func.count()).select_from(Delegation).where(Delegation.run_id == run_id)) + 1
        db.add(Delegation(id=f"DLG-{run_id:02d}{n:02d}", run_id=run_id, parent_id=body["agent_id"], child_id=body["child_id"],
                          task=str(body.get("task") or "Unspecified task"), scopes=sorted(set(body["scopes"])),
                          credential_id=body["credential_id"], created_at=now(), expires_at=new_expiry(body["ttl_hours"])))
        db.flush()
    event = _record(db, body, signature, decision, action=DELEGATE, origin=origin, phase=phase, incident_id=incident_id,
                    description=description or f"{body.get('agent_id')} delegated {', '.join(body.get('scopes') or [])} to {body.get('child_id')}")
    if origin == "runtime" and not decision.allowed:
        detection.inspect(db, event, decision)
    return decision, event


def enqueue(db: Session, body: dict, signature: str, description: str, *, probe: bool = False):
    """Authorize now, execute later. Returns the decision and an Operation holding a signed grant."""
    decision = evaluate(db, body, signature)
    op = None
    if decision.allowed:
        agent, run_id = db.get(Agent, body["agent_id"]), audit.current_run(db).id
        grant = {"grant_id": f"OPR-{run_id:02d}-{secrets.token_hex(3).upper()}", "agent_id": agent.id,
                 "credential_id": body["credential_id"], "operation": body["operation"], "resource_id": body["resource_id"],
                 "records": body["records"], "epoch": agent.auth_epoch, "issued_at": now().isoformat(),
                 "expires_at": (now() + timedelta(seconds=config.GRANT_TTL_SECONDS)).isoformat()}
        op = Operation(id=grant["grant_id"], run_id=run_id, agent_id=agent.id, operation=body["operation"],
                       resource_id=body["resource_id"], description=description, status="probe" if probe else "pending",
                       grant={"body": grant, "signature": crypto.authority_sign(grant)}, created_at=now())
        db.add(op)
    if not probe:
        _record(db, body, signature, decision, action="operation.enqueue", description=description, origin="runtime", phase="normal",
                incident_id=None, result="queued" if decision.allowed else None)
    db.flush()
    return decision, op
