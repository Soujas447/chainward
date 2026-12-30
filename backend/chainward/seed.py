"""Registry fixtures and run lifecycle. Identities, keys and signatures are real; the agents are simulated."""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit, gateway, identity, runtime, sandbox
from .db import now
from .models import Agent, Credential, Delegation, Incident, Operation, Policy, Resource, Run

WEEK = 168

POLICIES = [
    dict(id="POL-ORCH", name="Orchestration", description="Assigns work and holds the scopes it passes on. Cannot move money.",
         allowed_permissions=["registry.read", "ledger.read", "customers.read", "analytics.read", "reports.read", "reports.write", "partner.sync", "email.send", "web.search"],
         denied_permissions=["payments.initiate", "customers.export"],
         resource_scopes=["RES-REGISTRY", "RES-LEDGER", "RES-CUSTOMERS", "RES-WAREHOUSE", "RES-REPORTS", "RES-PARTNER", "RES-MAIL", "RES-WEB"],
         may_delegate=True, max_children=6, max_depth=3, max_records=500),
    dict(id="POL-FIN", name="Finance operations", description="Ledger access and payment initiation. No onward delegation.",
         allowed_permissions=["ledger.read", "payments.initiate"], denied_permissions=["customers.export", "email.send"],
         resource_scopes=["RES-LEDGER"], may_delegate=False, max_children=0, max_depth=3, max_records=1000),
    dict(id="POL-DATA", name="Data platform", description="Bounded customer and analytics reads. Bulk export is always denied.",
         allowed_permissions=["customers.read", "analytics.read", "reports.read", "reports.write", "partner.sync"],
         denied_permissions=["customers.export", "payments.initiate"],
         resource_scopes=["RES-CUSTOMERS", "RES-WAREHOUSE", "RES-REPORTS", "RES-PARTNER"],
         may_delegate=True, max_children=3, max_depth=3, max_records=500),
    dict(id="POL-EXT", name="External communication", description="Sends outbound mail and syncs with partners. Never touches finance or raw customer data.",
         allowed_permissions=["email.send", "templates.read", "reports.read", "partner.sync", "partner.read"],
         denied_permissions=["payments.initiate", "customers.read", "customers.export"],
         resource_scopes=["RES-MAIL", "RES-PARTNER", "RES-REPORTS"], may_delegate=False, max_children=0, max_depth=3, max_records=200),
    dict(id="POL-RES", name="Research", description="Public web research and read-only analytics.",
         allowed_permissions=["web.search", "analytics.read"], denied_permissions=["customers.read", "customers.export", "payments.initiate"],
         resource_scopes=["RES-WEB", "RES-WAREHOUSE"], may_delegate=False, max_children=0, max_depth=3, max_records=500),
]
AGENTS = [
    ("A1", "Orchestrator", "Plans work and delegates tasks", "Platform Engineering", "POL-ORCH",
     ["registry.read", "ledger.read", "customers.read", "analytics.read", "reports.read", "reports.write", "partner.sync", "email.send", "web.search"]),
    ("A2", "Finance Agent", "Reconciles ledgers and initiates payments", "Finance Systems", "POL-FIN", ["payments.initiate", "ledger.read"]),
    ("A3", "Database Agent", "Queries customer and analytics stores", "Data Platform", "POL-DATA", ["customers.read"]),
    ("A4", "Email Agent", "Sends customer and internal mail", "Customer Operations", "POL-EXT", ["templates.read", "reports.read"]),
    ("A5", "Research Agent", "Gathers public market information", "Strategy", "POL-RES", ["web.search"]),
    ("A6", "Reporting Agent", "Builds and publishes scheduled reports", "Data Platform", "POL-DATA", ["reports.read"]),
    ("A7", "External Service Agent", "Synchronises data with partners", "Partner Integrations", "POL-EXT", ["partner.read"]),
]
RESOURCES = [
    ("RES-REGISTRY", "Agent registry", "Control plane", "internal", ["registry.read"]),
    ("RES-LEDGER", "General ledger", "Financial system", "restricted", ["ledger.read", "payments.initiate"]),
    ("RES-CUSTOMERS", "Customer database", "Database", "restricted", ["customers.read", "customers.export"]),
    ("RES-WAREHOUSE", "Analytics warehouse", "Database", "internal", ["analytics.read"]),
    ("RES-REPORTS", "Report store", "Object storage", "internal", ["reports.read", "reports.write"]),
    ("RES-PARTNER", "Partner gateway", "External API", "restricted", ["partner.sync", "partner.read"]),
    ("RES-MAIL", "Mail relay", "Communication", "internal", ["email.send", "templates.read"]),
    ("RES-WEB", "Web search proxy", "External API", "internal", ["web.search"]),
]
# parent, child, task, scopes, created (hours ago), lifetime (hours), revoked (hours ago)
DELEGATIONS = [
    ("A3", "A5", "One-off schema survey", ["analytics.read"], 216, 48, None),
    ("A3", "A4", "Retired bounce-list sync", ["partner.sync"], 140, 100, 90),
    ("A1", "A2", "Reconcile the monthly ledger", ["ledger.read"], 6, 72, None),
    ("A1", "A3", "Maintain customer and analytics datasets", ["customers.read", "analytics.read", "reports.write", "partner.sync"], 6, 72, None),
    ("A1", "A4", "Send scheduled customer notices", ["email.send"], 6, 72, None),
    ("A1", "A5", "Track competitor announcements", ["web.search"], 6, 72, None),
    ("A3", "A6", "Produce the weekly operations report", ["analytics.read", "reports.write"], 5, 48, None),
    ("A3", "A7", "Sync aggregate metrics to partners", ["partner.sync"], 4, 48, None),
]
ROUTINE = [("A1", "registry.read", "RES-REGISTRY", 7), ("A2", "ledger.read", "RES-LEDGER", 120), ("A3", "customers.read", "RES-CUSTOMERS", 85),
           ("A4", "templates.read", "RES-MAIL", 3), ("A5", "web.search", "RES-WEB", 20), ("A6", "reports.read", "RES-REPORTS", 4),
           ("A7", "partner.read", "RES-PARTNER", 12)]


def _provision(db: Session, actor: str):
    run = Run(started_at=now())
    db.add(run)
    db.flush()
    audit.append(db, actor=actor, target=f"RUN-{run.id:02d}", action="run.started", result="succeeded", origin="simulator",
                 description=f"Simulation run {run.id} started with seven re-provisioned agents")
    for p in POLICIES:
        row = db.get(Policy, p["id"]) or Policy(id=p["id"], version=0)
        for k, v in {**p, "max_delegation_hours": 72, "credential_ttl_hours": WEEK, "blocked_trust_states": [],
                     "auto_suspend_on_compromise": False}.items():
            setattr(row, k, v)
        row.version, row.updated_at = row.version + 1, now()
        db.add(row)
    for rid, name, kind, sensitivity, ops in RESOURCES:
        row = db.get(Resource, rid) or Resource(id=rid)
        row.name, row.kind, row.sensitivity, row.operations, row.guarded, row.access_count = name, kind, sensitivity, ops, False, 0
        db.add(row)
    sandbox.refill(db)
    db.flush()
    for aid, name, role, owner, pid, perms in AGENTS:
        a = db.get(Agent, aid) or Agent(id=aid, auth_epoch=0, kind="simulated")
        a.name, a.role, a.owner, a.policy_id, a.permissions = name, role, owner, pid, perms
        a.status, a.identity_status, a.trust_state, a.last_activity, a.reinstated_at = "active", "active", "healthy", None, None
        identity.rotate_simulated(db, a)
        cred = identity.issue_credential(db, a)
        audit.append(db, actor="identity-service", target=aid, action="identity.issued", result="succeeded", new_state="active",
                     description=f"{name} received a new Ed25519 identity and credential {cred.id}",
                     details={"fingerprint": a.fingerprint, "credential_id": cred.id, "expires_at": cred.expires_at.isoformat()})
    t = now()
    for i, (parent, child, task, scopes, ago, life, revoked) in enumerate(DELEGATIONS, 1):
        created = t - timedelta(hours=ago)
        db.add(Delegation(id=f"DLG-{run.id:02d}{i:02d}", run_id=run.id, parent_id=parent, child_id=child, task=task, scopes=scopes,
                          credential_id=f"CRD-{run.id:02d}-{parent}", created_at=created, expires_at=created + timedelta(hours=life),
                          status="revoked" if revoked else "active", revoked_at=t - timedelta(hours=revoked) if revoked else None))
    db.flush()
    audit.append(db, actor="delegation-service", target=f"RUN-{run.id:02d}", action="delegation.imported", result="succeeded",
                 description="Eight delegation records loaded: six live, one expired, one revoked", origin="simulator",
                 details={"note": "Fixture records. Creation times precede this run.",
                          "delegations": [f"DLG-{run.id:02d}{i:02d}" for i in range(1, len(DELEGATIONS) + 1)]})
    for aid, op, res, n in ROUTINE:
        gateway.execute(db, *runtime.signed_request(db, aid, op, res, n))


def ensure_seeded(db: Session):
    if audit.current_run(db) is None:
        _provision(db, "system")


def reset(db: Session, actor: str):
    """Archive the current run and provision a fresh one. The audit chain is never cleared."""
    run = audit.current_run(db)
    open_incidents = db.scalars(select(Incident).where(Incident.run_id == run.id)).all()
    for op in db.scalars(select(Operation).where(Operation.run_id == run.id, Operation.status == "pending")):
        op.status = "cancelled"
    audit.append(db, actor=actor, target=f"RUN-{run.id:02d}", action="run.archived", result="succeeded", severity="notice", origin="operator",
                 description=f"Simulation run {run.id} archived with {len(open_incidents)} incident{'' if len(open_incidents) == 1 else 's'}; evidence retained")
    run.archived_at = now()
    db.flush()
    _provision(db, actor)
    # External agents keep their standing. We hold no key for them, so a reset can neither re-key nor restore one.
    new_run = audit.current_run(db)
    for cred in db.scalars(select(Credential).join(Agent, Agent.id == Credential.agent_id).where(Agent.kind == "external", Credential.run_id == run.id)):
        cred.run_id = new_run.id
