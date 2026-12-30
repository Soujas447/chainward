from typing import Annotated, Any

from fastapi import APIRouter, Body, HTTPException, Query
from sqlalchemy import func, or_, select

from .. import audit, evidence, runtime, schemas as s, views
from ..authorization import DELEGATE, evaluate
from ..cascade import get_incident
from ..db import now, write_tx
from ..models import Agent, AuditEvent, Policy, Report, Resource
from .deps import Admin, Db, Signed

router = APIRouter(prefix="/api")


@router.get("/policies", response_model=list[s.PolicyOut], tags=["policies"])
def policies(db: Db):
    return views.policies(db)


@router.get("/resources", response_model=list[s.ResourceOut], tags=["policies"])
def resources(db: Db):
    return views.resources(db)


@router.put("/policies/{policy_id}", response_model=s.PolicyOut, tags=["policies"])
def update_policy(policy_id: str, body: s.PolicyUpdate, db: Db, who: Admin):
    with write_tx(db):
        policy = db.get(Policy, policy_id)
        if not policy:
            raise HTTPException(404, f"Policy {policy_id} does not exist.")
        if policy.version != body.version:
            raise HTTPException(409, f"{policy_id} is now at version {policy.version}. Reload before editing.")
        rows = db.scalars(select(Resource)).all()
        known_ops, known_res = {o for r in rows for o in r.operations}, {r.id for r in rows}
        unknown = (set(body.allowed_permissions + body.denied_permissions) - known_ops) | (set(body.resource_scopes) - known_res)
        if unknown:
            raise HTTPException(422, f"Unknown permission or resource: {', '.join(sorted(unknown))}.")
        if both := set(body.allowed_permissions) & set(body.denied_permissions):
            raise HTTPException(422, f"Cannot both allow and deny {', '.join(sorted(both))}.")
        changes = {}
        for k, v in body.model_dump(exclude={"version"}).items():
            if getattr(policy, k) != v:
                changes[k] = {"from": getattr(policy, k), "to": v}
                setattr(policy, k, v)
        if changes:
            old = policy.version
            policy.version, policy.updated_at = old + 1, now()
            audit.append(db, actor=who, target=policy_id, action="policy.updated", origin="operator", severity="notice", result="succeeded",
                         previous_state=f"v{old}", new_state=f"v{old + 1}", description=f"{policy_id} updated: {', '.join(changes)}",
                         details={"changes": changes})
    return next(p for p in views.policies(db) if p.id == policy_id)


@router.post("/policies/test", response_model=s.DecisionOut, tags=["policies"])
def test_policy(body: s.PolicyTestIn, db: Db):
    """Dry run through the same evaluate() the gateway uses. Nothing is executed, recorded or fed to detection."""
    if not db.get(Agent, body.agent_id):
        raise HTTPException(404, f"Agent {body.agent_id} does not exist.")
    extra = dict(child_id=body.child_id, scopes=body.scopes, ttl_hours=body.ttl_hours) if body.operation == DELEGATE else {}
    request = runtime.signed_request(db, body.agent_id, body.operation, None if extra else body.resource_id, body.records, **extra)
    return evaluate(db, *request, dry_run=True).as_dict()


@router.get("/audit/events", response_model=s.EventPage, tags=["evidence"])
def events(db: Db, q: Annotated[str, Query(max_length=100)] = "", severity: str | None = None, incident_id: str | None = None,
           agent_id: str | None = None, run_id: int | None = None, before: int | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50):
    query = select(AuditEvent)
    if q:
        columns = (AuditEvent.event_id, AuditEvent.actor, AuditEvent.target, AuditEvent.action, AuditEvent.description, AuditEvent.result,
                   AuditEvent.hash)
        query = query.where(or_(*(c.icontains(q, autoescape=True) for c in columns)))
    if severity:
        query = query.where(AuditEvent.severity == severity)
    if incident_id:
        query = query.where(AuditEvent.incident_id == incident_id)
    if agent_id:
        query = query.where(or_(AuditEvent.actor == agent_id, AuditEvent.target == agent_id))
    if run_id:
        query = query.where(AuditEvent.run_id == run_id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    if before:
        query = query.where(AuditEvent.seq < before)
    return s.EventPage(total=total, events=db.scalars(query.order_by(AuditEvent.seq.desc()).limit(limit)).all())


@router.get("/audit/integrity", response_model=s.Integrity, tags=["evidence"])
def integrity(db: Db):
    return audit.verify_chain(db)


@router.get("/audit/checkpoint", tags=["evidence"])
def checkpoint(db: Db) -> dict[str, Any]:
    return audit.checkpoint(db)


@router.post("/audit/checkpoint/verify", response_model=s.DocumentCheck, tags=["evidence"])
def verify_checkpoint(document: Annotated[dict[str, Any], Body()], db: Db):
    return audit.check_checkpoint(db, document)


@router.get("/reports", response_model=list[s.ReportSummary], tags=["evidence"])
def reports(db: Db):
    return db.scalars(select(Report).order_by(Report.id.desc())).all()


def _report(db, report_id: str) -> Report:
    found = db.get(Report, report_id)
    if not found:
        raise HTTPException(404, f"Report {report_id} does not exist.")
    return found


@router.get("/reports/{report_id}", tags=["evidence"])
def report(report_id: str, db: Db) -> dict[str, Any]:
    return _report(db, report_id).document


@router.get("/reports/{report_id}/verify", response_model=s.DocumentCheck, tags=["evidence"])
def verify_report(report_id: str, db: Db):
    return evidence.verify_document(_report(db, report_id).document)


@router.get("/reports/{report_id}/tamper-drill", response_model=s.TamperOut, tags=["evidence"])
def tamper(report_id: str, db: Db):
    return evidence.tamper_drill(_report(db, report_id).document)


@router.post("/reports/verify", response_model=s.DocumentCheck, tags=["evidence"])
def verify_upload(document: Annotated[dict[str, Any], Body()], _: Signed):
    return evidence.verify_document(document)


@router.get("/cascade/incidents/{incident_id}/evidence", tags=["cascade"])
def incident_evidence(incident_id: str, db: Db) -> dict[str, Any]:
    """The newest signed report for an incident."""
    get_incident(db, incident_id)
    newest = db.scalars(select(Report).where(Report.incident_id == incident_id).order_by(Report.id.desc())).first()
    if not newest:
        raise HTTPException(404, f"No report has been generated for {incident_id}.")
    return newest.document


