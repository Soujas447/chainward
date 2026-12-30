"""Read models: turn rows into API responses. Nothing here changes state."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, config, evidence, llm, recovery, sandbox, schemas as s, verification
from .authorization import all_scopes, load_edges
from .db import now
from .models import (Agent, AuditEvent, ContainmentAction, Credential, CrewRun, Delegation, Incident, Mission, MissionStep, Operation, Policy, Report, Resource)

OPEN_STATES = ("open", "planned", "executing", "partial", "executed", "verifying", "verification_failed")


def display_state(a: Agent) -> str:
    """Enforcement state wins over assessment state, because it is what the gateway acts on."""
    if a.identity_status == "revoked":
        return "revoked"
    return "suspended" if a.status == "suspended" else a.trust_state


def credential(c: Credential | None) -> s.CredentialOut | None:
    if not c:
        return None
    status = "revoked" if c.status == "revoked" else "expired" if c.expires_at <= now() else "active"
    return s.CredentialOut(id=c.id, fingerprint=c.fingerprint, issued_at=c.issued_at, expires_at=c.expires_at, status=status, revoked_at=c.revoked_at)


def delegation(d: Delegation) -> s.DelegationOut:
    state = "revoked" if d.revoked_at else "expired" if d.expires_at <= now() else "active"
    return s.DelegationOut(id=d.id, parent_id=d.parent_id, child_id=d.child_id, task=d.task, scopes=d.scopes, credential_id=d.credential_id,
                           created_at=d.created_at, expires_at=d.expires_at, revoked_at=d.revoked_at, state=state)


def delegations(db: Session) -> list[s.DelegationOut]:
    run = audit.current_run(db)
    return [delegation(d) for d in db.scalars(select(Delegation).where(Delegation.run_id == run.id).order_by(Delegation.id))]


def _violations(run_id: int, agent_id: str | None = None):
    q = select(AuditEvent).where(AuditEvent.run_id == run_id, AuditEvent.origin == "runtime", AuditEvent.decision == "DENIED")
    return q.where(AuditEvent.actor == agent_id) if agent_id else q


def agents(db: Session) -> list[s.AgentOut]:
    run, at = audit.current_run(db), now()
    live = [e for e in load_edges(db) if e.live_at(at)]
    creds = {c.agent_id: c for c in db.scalars(select(Credential).where(Credential.run_id == run.id).order_by(Credential.issued_at))}
    held = all_scopes(db, at)
    counts: dict[str, int] = {}
    for e in db.scalars(_violations(run.id)):
        counts[e.actor] = counts.get(e.actor, 0) + 1
    return [s.AgentOut(
        id=a.id, kind=a.kind, reinstated_at=a.reinstated_at, name=a.name, role=a.role, owner=a.owner, policy_id=a.policy_id, fingerprint=a.fingerprint, state=display_state(a),
        trust_state=a.trust_state, status=a.status, identity_status=a.identity_status, auth_epoch=a.auth_epoch, permissions=a.permissions,
        effective_scopes=dict(sorted(held[a.id].items())), parents=sorted({e.parent for e in live if e.child == a.id}),
        children=sorted({e.child for e in live if e.parent == a.id}), credential=credential(creds.get(a.id)), last_activity=a.last_activity,
        violations=counts.get(a.id, 0)) for a in db.scalars(select(Agent).order_by(Agent.id))]


def agent_detail(db: Session, agent_id: str) -> s.AgentDetail | None:
    base = next((a for a in agents(db) if a.id == agent_id), None)
    if not base:
        return None
    run = audit.current_run(db)
    return s.AgentDetail(**base.model_dump(), delegation_history=[d for d in delegations(db) if agent_id in (d.parent_id, d.child_id)],
                         recent_violations=[s.EventOut.model_validate(e) for e in
                                            db.scalars(_violations(run.id, agent_id).order_by(AuditEvent.seq.desc()).limit(10))])


def _summary(db: Session, i: Incident) -> dict:
    actions = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == i.id)).all()
    results = evidence.latest_results(db, i.id)
    return dict(
        id=i.id, run_id=i.run_id, archived=i.run_id != audit.current_run(db).id, severity=i.severity, classification=i.classification,
        root_agent_id=i.root_agent_id, root_agent_name=db.get(Agent, i.root_agent_id).name, detected_at=i.detected_at, closed_at=i.closed_at,
        explanation=i.explanation, state=i.state, exposed=[e["agent_id"] for e in i.analysis["entities"][1:]] if i.analysis else [],
        data_flows=(i.analysis or {}).get("data_flows", []),
        actions_total=len(actions), actions_succeeded=sum(a.status == "succeeded" for a in actions),
        actions_failed=sum(a.status == "failed" for a in actions), tests_total=len(results), tests_passed=sum(r.passed for r in results))


def incidents(db: Session) -> list[s.IncidentSummary]:
    return [s.IncidentSummary(**_summary(db, i)) for i in db.scalars(select(Incident).order_by(Incident.id.desc()))]


def incident_detail(db: Session, i: Incident) -> s.IncidentDetail:
    timeline = list(db.scalars(select(AuditEvent).where(AuditEvent.incident_id == i.id)))
    # Everything the root did before the incident existed carries no incident ID, but belongs to its story.
    timeline += db.scalars(select(AuditEvent).where(
        AuditEvent.run_id == i.run_id, AuditEvent.incident_id.is_(None), AuditEvent.timestamp >= i.window_start, AuditEvent.timestamp <= i.detected_at,
        AuditEvent.origin.in_(("runtime", "simulator", "system")),
        (AuditEvent.actor == i.root_agent_id) | (AuditEvent.target == i.root_agent_id)))
    actions = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == i.id).order_by(ContainmentAction.position))
    reports = db.scalars(select(Report).where(Report.incident_id == i.id).order_by(Report.id.desc()))
    return s.IncidentDetail(
        **_summary(db, i), window_start=i.window_start, rule_hits=i.rule_hits, analysis=i.analysis,
        actions=[s.ActionOut.model_validate(a) for a in actions], planned_tests=[s.PlannedTest(**t) for t in verification.test_plan(db, i)],
        results=[s.TestOut.model_validate(r) for r in evidence.latest_results(db, i.id)],
        model=config.LLM_MODEL if llm.configured() else None,
        crew=[s.CrewOut.model_validate(c) for c in db.scalars(select(CrewRun).where(CrewRun.incident_id == i.id).order_by(CrewRun.id.desc()))],
        recovery=i.recovery or {}, withheld_records=recovery.withheld(db, i.id), reports=[s.ReportSummary.model_validate(r) for r in reports],
        timeline=[s.EventOut.model_validate(e) for e in sorted(timeline, key=lambda e: e.seq)])


def policies(db: Session) -> list[s.PolicyOut]:
    out = []
    for p in db.scalars(select(Policy).order_by(Policy.id)):
        row = s.PolicyOut.model_validate(p)
        row.agents = list(db.scalars(select(Agent.id).where(Agent.policy_id == p.id).order_by(Agent.id)))
        out.append(row)
    return out


def resources(db: Session) -> list[s.ResourceOut]:
    written, out = sandbox.written(db), []
    for r in db.scalars(select(Resource).order_by(Resource.id)):
        row = s.ResourceOut.model_validate(r)
        row.written = written.get(r.id, 0)
        out.append(row)
    return out


def missions(db: Session) -> list[s.MissionOut]:
    out = []
    for m in db.scalars(select(Mission).order_by(Mission.id.desc()).limit(10)):
        row = s.MissionOut.model_validate(m)
        row.steps = [s.MissionStepOut.model_validate(x) for x in db.scalars(select(MissionStep).where(MissionStep.mission_id == m.id).order_by(MissionStep.id))]
        out.append(row)
    return out


def overview(db: Session) -> s.Overview:
    run, listing = audit.current_run(db), agents(db)
    states: dict[str, int] = {}
    creds = {"active": 0, "expired": 0, "revoked": 0}
    for a in listing:
        states[a.state] = states.get(a.state, 0) + 1
        if a.credential:
            creds[a.credential.status] += 1
    latest = db.scalars(select(Incident).where(Incident.run_id == run.id).order_by(Incident.id.desc())).all()
    active = [i for i in latest if i.state in OPEN_STATES]
    if active:
        posture, why = "critical", f"{active[0].id} is open and containment has not been verified."
    elif any(a.state in ("suspicious", "compromised", "exposed") for a in listing):
        posture, why = "elevated", "At least one active agent is suspicious, exposed or compromised."
    elif latest and latest[0].state == "recovered":
        posture, why = "nominal", f"{latest[0].id} is closed. Its agents returned with new identities."
    elif latest:
        posture, why = "contained", f"{latest[0].id} is contained and every verification test passed."
    else:
        posture, why = "nominal", "No open incidents, and every agent is assessed as healthy."
    decisions = {k: 0 for k in ("ALLOWED", "DENIED")}
    for verdict, n in db.execute(select(AuditEvent.decision, func.count()).where(
            AuditEvent.run_id == run.id, AuditEvent.decision.is_not(None)).group_by(AuditEvent.decision)):
        decisions[verdict] = n
    rows = resources(db)
    recent = db.scalars(select(AuditEvent).where(AuditEvent.run_id == run.id, AuditEvent.action.like("containment.%"))
                        .order_by(AuditEvent.seq.desc()).limit(8))
    return s.Overview(
        run_id=run.id, run_started_at=run.started_at, attack_state=run.attack_state, posture=posture, posture_reason=why,
        registered_agents=len(listing), active_incidents=len(active), active_delegations=sum(d.state == "active" for d in delegations(db)),
        suspended_agents=sum(a.status == "suspended" for a in listing), 
        revoked_credentials=db.scalar(select(func.count()).select_from(Credential).where(Credential.run_id == run.id, Credential.status == "revoked")),
        pending_operations=db.scalar(select(func.count()).select_from(Operation).where(Operation.run_id == run.id, Operation.status == "pending")),
        agent_states=states, credential_states=creds, decisions=decisions, guarded_resources=sum(r.guarded for r in rows),
        resources=rows, recent_containment=[s.EventOut.model_validate(e) for e in recent])
