"""After containment: return agents to service, and prove that nothing from before the incident still works.

An agent comes back with a new key and credential. The proof runs in the same transaction as the
reinstatement, so an agent whose proof fails was never reinstated.
"""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, crypto, gateway, identity, runtime
from .authorization import DELEGATE
from .cascade import Conflict, get_incident, probe_target, require_live
from .db import now, write_tx
from .models import Agent, ContainmentAction, Credential, Delegation, Incident, Operation, Record, Resource


class ProofFailed(Exception):
    pass


def affected(incident: Incident) -> list[str]:
    return [e["agent_id"] for e in incident.analysis["entities"]] if incident.analysis else []


def _outcome(name, control, decision, event, expected) -> dict:
    detail = next((c.detail for c in decision.checks if c.control == control), decision.reason) if control else decision.reason
    passed = decision.verdict == expected and (control is None or control in decision.failed)
    return {"name": name, "control": control, "expected": expected, "actual": decision.verdict, "passed": passed, "detail": detail, "event_id": event.event_id}


def _prove(db: Session, incident: Incident, agent: Agent, old_key: str | None, old_credential: Credential | None) -> list[dict]:
    op, res = probe_target(db, agent.id) or (None, None)
    if not op:
        return []
    send = lambda body, sig, text, grant=None: gateway.execute(  # noqa: E731
        db, body, sig, grant=grant, origin="verification", phase="recovery", incident_id=incident.id, description=text)
    tests = []
    if old_key:
        body, _ = runtime.signed_request(db, agent.id, op, res)
        tests.append(_outcome("The old key is refused", "REQUEST_SIGNATURE", *send(body, crypto.sign(old_key, body), f"Recovery test on {agent.id}: request signed with the old key"), "DENIED"))
    if old_credential:
        body, sig = runtime.signed_request(db, agent.id, op, res, credential_id=old_credential.id)
        tests.append(_outcome("The revoked credential is refused", "CREDENTIAL_ACTIVE", *send(body, sig, f"Recovery test on {agent.id}: {old_credential.id} presented with the new key"), "DENIED"))
    base = (incident.baseline or {}).get(agent.id, {})
    held = db.get(Operation, base.get("grant_operation_id") or "")
    if held:
        g = held.grant["body"]
        body, sig = runtime.signed_request(db, agent.id, g["operation"], g["resource_id"], g["records"], credential_id=g["credential_id"])
        tests.append(_outcome("A grant from before containment is refused", "GRANT_CURRENT", *send(body, sig, f"Recovery test on {agent.id}: {held.id} redeemed", held.grant), "DENIED"))
    tests.append(_outcome("Normal work succeeds with the new identity", None, *send(*runtime.signed_request(db, agent.id, op, res), f"Recovery test on {agent.id}: {op} on {res}"), "ALLOWED"))
    return tests


def _reissue(db: Session, incident: Incident, reissued: dict):
    """Ask each delegator to sign its ended delegations again. The gateway decides; policy may have changed since."""
    ended = db.scalars(select(ContainmentAction.target).where(ContainmentAction.incident_id == incident.id, ContainmentAction.kind == "INVALIDATE_DELEGATION",
                                                              ContainmentAction.status == "succeeded")).all()
    rows = [db.get(Delegation, d) for d in ended if d not in reissued]
    progress = True
    while progress:  # a delegation can depend on one re-issued a moment earlier
        progress = False
        for d in [r for r in rows if r.id not in reissued]:
            if any(r.child_id == d.parent_id and r.id not in reissued for r in rows):
                continue  # the delegator is still waiting for its own authority
            parent, child = db.get(Agent, d.parent_id), db.get(Agent, d.child_id)
            hours = int((d.expires_at - now()).total_seconds() // 3600)
            if parent.kind == "external" or hours < 1:
                reissued[d.id] = {"label": f"{d.parent_id} → {d.child_id}", "new_id": None,
                                  "reason": "The delegator must sign this itself." if parent.kind == "external" else "It would have expired by now."}
                progress = True
                continue
            if any(a.status != "active" or a.identity_status != "active" for a in (parent, child)):
                continue
            decision, event = gateway.execute(
                db, *runtime.signed_request(db, parent.id, DELEGATE, None, 0, child_id=child.id, scopes=d.scopes, ttl_hours=hours, task=d.task),
                origin="recovery", phase="recovery", incident_id=incident.id, description=f"{parent.id} delegated {', '.join(d.scopes)} to {child.id} again")
            new = db.scalars(select(Delegation).where(Delegation.parent_id == parent.id, Delegation.child_id == child.id).order_by(Delegation.created_at.desc())).first()
            reissued[d.id] = {"label": f"{d.parent_id} → {d.child_id}", "new_id": new.id if decision.allowed else None, "reason": decision.reason}
            progress = True


def reinstate(db: Session, incident_id: str, agent_ids: list[str], reason: str, reissue: bool, actor: str) -> tuple[Incident, dict[str, str]]:
    """Returns the incident and, for external agents, one invitation token each."""
    tokens: dict[str, str] = {}
    try:
        with write_tx(db):
            incident = get_incident(db, incident_id)
            require_live(db, incident, ("verified",), "reinstate agents")
            record = {"agents": dict((incident.recovery or {}).get("agents", {})), "delegations": dict((incident.recovery or {}).get("delegations", {}))}
            order = [a for a in affected(incident) if a in agent_ids]
            if not order or set(agent_ids) - set(order):
                raise Conflict("Choose agents that this incident contained.")
            if done := [a for a in order if a in record["agents"]]:
                raise Conflict(f"{', '.join(done)} already reinstated.")
            for aid in order:
                agent = db.get(Agent, aid)
                entry = {"reason": reason, "by": actor, "at": now().isoformat(), "old_fingerprint": agent.fingerprint}
                if agent.kind == "external":
                    # We never held its key, so we cannot rotate it. It has to prove possession of a new one.
                    tokens[aid] = identity.reinvite(db, agent, actor)
                    record["agents"][aid] = {**entry, "tests": [], "invited": True}
                    continue
                old_key, old_credential = runtime.private_key(db, aid), runtime.credential_of(db, aid)
                identity.rotate_simulated(db, agent)
                before = f"{agent.status}, identity {agent.identity_status}"
                agent.status, agent.identity_status, agent.trust_state, agent.reinstated_at = "active", "active", "healthy", now()
                cred = identity.issue_credential(db, agent)
                audit.append(db, actor=actor, target=aid, action="agent.reinstated", origin="operator", severity="notice", phase="recovery", result="succeeded",
                             previous_state=before, new_state="active", incident_id=incident_id, description=f"{actor} reinstated {aid} with a new key and credential {cred.id}",
                             details={"reason": reason, "old_fingerprint": entry["old_fingerprint"], "new_fingerprint": agent.fingerprint, "credential_id": cred.id})
                tests = _prove(db, incident, agent, old_key, old_credential)
                if bad := [t for t in tests if not t["passed"]]:
                    raise ProofFailed(f"{aid} was not reinstated. {bad[0]['name']}: {bad[0]['detail']}")
                record["agents"][aid] = {**entry, "new_fingerprint": agent.fingerprint, "credential_id": cred.id, "tests": tests}
            if reissue:
                _reissue(db, incident, record["delegations"])
            incident.recovery = record
            if set(record["agents"]) == set(affected(incident)):
                _close(db, incident, actor)
    except ProofFailed as exc:
        with write_tx(db):
            audit.append(db, actor="cascade", target=incident_id, action="agent.reinstatement_refused", severity="critical", phase="recovery", result="failed",
                         incident_id=incident_id, description=str(exc), details={"agents": agent_ids, "requested_by": actor})
        raise Conflict(str(exc)) from exc
    return incident, tokens


def withheld(db: Session, incident_id: str) -> int:
    return db.scalar(select(func.count()).select_from(Record).where(Record.withheld_by == incident_id))


def withheld_rows(db: Session, incident_id: str, limit: int = 200) -> list[dict]:
    """What a person has to judge before releasing it. The text is untrusted, and is only ever shown as text."""
    get_incident(db, incident_id)
    return [{"id": r.id, "resource_id": r.resource_id, "kind": r.kind, "written_by": r.body["by"], "written_at": r.body["at"],
             "content": {k: v for k, v in r.body.items() if k not in ("by", "at", "records")}}
            for r in db.scalars(select(Record).where(Record.withheld_by == incident_id).order_by(Record.id).limit(limit))]


def release_data(db: Session, incident_id: str, reason: str, actor: str, only: list[int] | None = None) -> Incident:
    """Let agents read the withheld rows again, once a person has looked at them. Nothing releases them by itself."""
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("verified", "recovered"), "release withheld data")
        rows = db.scalars(select(Record).where(Record.withheld_by == incident_id).order_by(Record.id)).all()
        if not rows:
            raise Conflict("This incident is not withholding any data.")
        if only is not None:
            if unknown := set(only) - {r.id for r in rows}:
                raise Conflict(f"Not withheld by this incident: {', '.join(map(str, sorted(unknown)))}.")
            rows = [r for r in rows if r.id in only]
        for r in rows:
            r.withheld_by = None
        audit.append(db, actor=actor, target=incident_id, action="data.released", origin="operator", severity="notice", phase="recovery", result="succeeded",
                     previous_state="withheld", new_state="readable", incident_id=incident_id, description=f"{actor} released {len(rows)} withheld record{'' if len(rows) == 1 else 's'}",
                     details={"reason": reason, "records": [{"id": r.id, "resource_id": r.resource_id, "written_by": r.body["by"], "sha256": crypto.sha256(crypto.canonical(r.body))} for r in rows]})
    return incident


def _close(db: Session, incident: Incident, actor: str):
    guarded = db.scalars(select(ContainmentAction.target).where(ContainmentAction.incident_id == incident.id, ContainmentAction.kind == "GUARD_RESOURCE")).all()
    for rid in guarded:
        resource = db.get(Resource, rid)
        if resource.guarded:
            resource.guarded = False
            audit.append(db, actor="cascade", target=rid, action="resource.guard_lifted", severity="notice", phase="recovery", result="succeeded",
                         previous_state="guarded", new_state="open", incident_id=incident.id, description=f"Guard lifted from {resource.name}")
    incident.state = "recovered"
    audit.append(db, actor="cascade", target=incident.id, action="incident.recovered", severity="notice", phase="recovery", result="succeeded",
                 incident_id=incident.id, previous_state="verified", new_state="recovered",
                 description=f"{incident.id} closed: every affected agent was reviewed by an administrator")
