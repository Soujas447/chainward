"""The authorization engine: the only place an ALLOWED / DENIED decision is made.

Every control is evaluated against live database state on every request and every outcome is
recorded, rather than stopping at the first failure. That is what lets CASCADE prove which
control blocked an attempt instead of accepting any denial as success.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import config, crypto, graph
from .audit import current_run
from .db import now
from .models import Agent, Credential, DataFlow, Delegation, Operation, Policy, Resource, UsedNonce

DELEGATE = "delegation.create"
RENEW = "credential.renew"

CONTROLS = {
    "AGENT_REGISTERED": "The requesting identity exists in the registry",
    "REQUEST_SIGNATURE": "The request is signed by the agent's private key, for this workspace",
    "REQUEST_FRESH": "The request is recent and its nonce is unused",
    "CREDENTIAL_AUTHENTIC": "The credential was issued to this key by the control plane",
    "CREDENTIAL_ACTIVE": "The credential is not revoked in the live registry",
    "CREDENTIAL_UNEXPIRED": "The credential is within its validity period",
    "IDENTITY_ACTIVE": "The agent identity has not been revoked",
    "AGENT_ACTIVE": "The agent is not suspended",
    "GRANT_CURRENT": "The authorization grant matches the live authorization epoch",
    "OPERATION_PENDING": "The queued operation has not been cancelled or already used",
    "TRUST_REQUIREMENT": "Policy permits agents in this trust state to operate",
    "POLICY_NOT_DENIED": "The permission is not on the policy's deny list",
    "POLICY_ALLOWED": "The permission is on the policy's allow list",
    "SCOPE_HELD": "The agent holds the permission directly or through a live delegation",
    "RESOURCE_IN_SCOPE": "The resource serves this operation and is within policy scope",
    "RESOURCE_GUARD": "Guarded resources accept only agents assessed as healthy",
    "VOLUME_LIMIT": "The requested record count is within the policy limit",
    "VOLUME_BUDGET": "The agent has not used too many restricted records in a short time",
    "CAUTION_HOLD": "The agent is not on hold after a clearly forbidden request",
    "INCIDENT_FREEZE": "The agent is not under an open incident, so it may pass on authority or renew its credential",
    "DELEGATION_PERMITTED": "Policy permits this agent to delegate",
    "DELEGATION_SUBSET": "The agent holds every scope it is trying to pass on",
    "DELEGATION_TARGET": "The recipient is active, not an ancestor, and may hold the scopes",
    "DELEGATION_FANOUT": "The agent is below its limit of active children",
    "DELEGATION_DEPTH": "The chain stays within the maximum delegation depth",
    "DELEGATION_LIFETIME": "The requested lifetime is within the policy limit",
}


@dataclass
class Check:
    control: str
    passed: bool
    detail: str

    def as_dict(self) -> dict:
        return {"control": self.control, "passed": self.passed, "detail": self.detail,
                "description": CONTROLS[self.control]}


@dataclass
class Decision:
    checks: list[Check] = field(default_factory=list)
    policy_id: str | None = None
    rows: tuple = ()  # keeps what was loaded in memory, so carrying out the decision does not read it again
    policy_version: int | None = None
    data: dict | None = None  # what an allowed operation returned; never part of the audit record

    def add(self, control: str, passed: bool, detail: str):
        self.checks.append(Check(control, bool(passed), detail))

    @property
    def allowed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)

    @property
    def verdict(self) -> str:
        return "ALLOWED" if self.allowed else "DENIED"

    @property
    def failed(self) -> list[str]:
        return [c.control for c in self.checks if not c.passed]

    @property
    def deciding(self) -> Check | None:
        return next((c for c in self.checks if not c.passed), None)

    @property
    def reason(self) -> str:
        return self.deciding.detail if self.deciding else "Every applicable control passed."

    def as_dict(self) -> dict:
        return {"decision": self.verdict, "policy_id": self.policy_id, "policy_version": self.policy_version,
                "deciding_control": self.deciding.control if self.deciding else None,
                "reason": self.reason, "checks": [c.as_dict() for c in self.checks]}


def credential_body(c: Credential) -> dict:
    return {"id": c.id, "agent_id": c.agent_id, "fingerprint": c.fingerprint,
            "issued_at": c.issued_at.isoformat(), "expires_at": c.expires_at.isoformat()}


def load_edges(db: Session, run_id: int | None = None) -> list[graph.Edge]:
    run_id = run_id or current_run(db).id
    rows = db.scalars(select(Delegation).where(Delegation.run_id == run_id).order_by(Delegation.id))
    return [graph.Edge(d.id, d.parent_id, d.child_id, frozenset(d.scopes), d.created_at, d.expires_at, d.revoked_at)
            for d in rows]


def load_flows(db: Session, run_id: int) -> list[graph.Flow]:
    return [graph.Flow(f.event_id, f.writer_id, f.reader_id, f.resource_id, f.written_at, f.read_at)
            for f in db.scalars(select(DataFlow).where(DataFlow.run_id == run_id).order_by(DataFlow.id))]


def all_scopes(db: Session, at: datetime | None = None) -> dict[str, dict[str, list[str]]]:
    """agent -> scope -> where it comes from ("direct" or a delegation id).

    A delegated scope counts only while the whole chain behind it is live and every
    delegator is still active and still holds what it passed on.
    """
    agents = db.scalars(select(Agent)).all()
    return graph.live_holders(load_edges(db), {a.id: set(a.permissions) for a in agents},
                              {a.id for a in agents if a.status == "active" and a.identity_status == "active"}, at or now())


def ancestry(db: Session, agent_id: str, at: datetime) -> list[graph.Edge]:
    """Live delegations on any chain that ends at this agent. The cost follows the chain, not the size of the registry."""
    run_id, seen, edges, frontier = current_run(db).id, {agent_id}, [], {agent_id}
    while frontier:
        rows = db.scalars(select(Delegation).where(
            Delegation.run_id == run_id, Delegation.child_id.in_(frontier), Delegation.created_at <= at, Delegation.expires_at > at,
            or_(Delegation.revoked_at.is_(None), Delegation.revoked_at > at)).order_by(Delegation.id)).all()
        edges += [graph.Edge(d.id, d.parent_id, d.child_id, frozenset(d.scopes), d.created_at, d.expires_at, d.revoked_at) for d in rows]
        frontier = {d.parent_id for d in rows} - seen
        seen |= frontier
    return edges


def effective_scopes(db: Session, agent_id: str, at: datetime | None = None, edges: list[graph.Edge] | None = None) -> dict[str, list[str]]:
    at = at or now()
    edges = ancestry(db, agent_id, at) if edges is None else edges
    agents = [a for i in sorted({agent_id, *(e.parent for e in edges)}) if (a := db.get(Agent, i))]
    return graph.live_holders(edges, {a.id: set(a.permissions) for a in agents},
                              {a.id for a in agents if a.status == "active" and a.identity_status == "active"}, at).get(agent_id, {})


def evaluate(db: Session, body: dict, signature: str, grant: dict | None = None, *, dry_run: bool = False) -> Decision:
    """Evaluate a signed request. Read-only: callers persist nonces, side effects and audit events.

    dry_run answers "what if this agent asked", for agents whose key we do not hold. The gateway never sets it.
    """
    d = Decision()
    at = now()
    agent = db.get(Agent, body.get("agent_id") or "")
    d.add("AGENT_REGISTERED", agent is not None,
          f"{agent.id} is registered." if agent else "No such agent is registered.")
    if agent is None:
        return d
    policy = db.get(Policy, agent.policy_id)
    d.policy_id, d.policy_version = policy.id, policy.version

    # --- who is asking -------------------------------------------------------------------
    if dry_run and agent.kind == "external":
        d.add("REQUEST_SIGNATURE", True, f"Assumed for this dry run: only {agent.id} holds its key.")
    else:
        ok = body.get("workspace") == db.info["store"] and crypto.verify(agent.public_key, signature, body)
        d.add("REQUEST_SIGNATURE", ok, "Ed25519 signature verified against the registered key." if ok
              else "The signature does not match the registered key and workspace.")
    try:
        age = abs((at - datetime.fromisoformat(body["issued_at"])).total_seconds())
    except (KeyError, TypeError, ValueError):
        age = float("inf")
    nonce = body.get("nonce")
    replayed = not nonce or db.get(UsedNonce, nonce) is not None
    d.add("REQUEST_FRESH", age <= config.REQUEST_SKEW_SECONDS and not replayed,
          "Nonce has already been used." if replayed else
          "Request is recent and its nonce is new." if age <= config.REQUEST_SKEW_SECONDS else
          "Request timestamp is outside the accepted window.")

    cred = db.get(Credential, body.get("credential_id") or "")
    authentic = bool(cred and cred.agent_id == agent.id and cred.fingerprint == agent.fingerprint
                     and crypto.authority_verify(cred.signature, credential_body(cred)))
    d.add("CREDENTIAL_AUTHENTIC", authentic, f"{cred.id} was issued to this key." if authentic
          else "The credential is unknown, altered, or belongs to another key.")
    d.add("CREDENTIAL_ACTIVE", cred and cred.status == "active",
          "No such credential." if not cred else f"{cred.id} is active." if cred.status == "active"
          else f"{cred.id} was revoked at {cred.revoked_at:%H:%M:%S} UTC.")
    d.add("CREDENTIAL_UNEXPIRED", cred and cred.expires_at > at,
          "No such credential." if not cred else f"Valid until {cred.expires_at:%d %b %Y %H:%M} UTC.")

    # --- is it still permitted to act ------------------------------------------------------
    d.add("IDENTITY_ACTIVE", agent.identity_status == "active", f"Identity of {agent.id} is {agent.identity_status}.")
    d.add("AGENT_ACTIVE", agent.status == "active", f"{agent.id} is {agent.status}.")
    if grant is not None:
        _check_grant(db, d, agent, body, grant, at)
    blocked = agent.trust_state in policy.blocked_trust_states
    d.add("TRUST_REQUIREMENT", not blocked, f"Policy {'blocks' if blocked else 'accepts'} agents assessed as {agent.trust_state}.")

    if body.get("operation") in (DELEGATE, RENEW):
        # Either would change the network under a containment plan. By repeating it, an attacker could keep every plan out of date.
        frozen = agent.trust_state in ("compromised", "exposed")
        d.add("INCIDENT_FREEZE", not frozen, f"{agent.id} is under an open incident, so its authority is frozen." if frozen else f"{agent.id} is not under an incident.")

    # --- is this particular thing permitted -------------------------------------------------
    if body.get("operation") == DELEGATE:
        _check_delegation(db, d, agent, policy, body, at)
    elif body.get("operation") != RENEW:
        _check_operation(db, d, agent, policy, body, at)
    return d


def _check_grant(db, d, agent, body, grant, at):
    g = grant.get("body", {})
    authentic = crypto.authority_verify(grant.get("signature", ""), g)
    matches = all(g.get(k) == body.get(k) for k in ("agent_id", "credential_id", "operation", "resource_id", "records"))
    if not authentic or not matches:
        why, ok = "The grant is forged or does not match the request.", False
    elif datetime.fromisoformat(g["expires_at"]) <= at:
        why, ok = "The grant has expired.", False
    elif g["epoch"] != agent.auth_epoch:
        why, ok = f"Grant carries epoch {g['epoch']}; {agent.id} is now at epoch {agent.auth_epoch}.", False
    else:
        why, ok = f"Grant matches current epoch {agent.auth_epoch}.", True
    d.add("GRANT_CURRENT", ok, why)
    op = db.get(Operation, g.get("grant_id") or "")
    usable = bool(op and op.status in ("pending", "probe"))
    d.add("OPERATION_PENDING", usable, f"Operation {op.id} is {'awaiting execution' if usable else op.status}." if op
          else "No operation is recorded for this grant.")


def on_hold(agent: Agent, at: datetime) -> bool:
    return bool(agent.held_until and agent.held_until > at)


def volume_budget(policy: Policy) -> int:
    return policy.max_records * config.VOLUME_BUDGET_FACTOR


def volume_used(agent: Agent, policy: Policy, at: datetime) -> float:
    """Restricted records used recently. The allowance refills evenly over the window."""
    if not agent.volume_at:
        return 0
    drained = (at - agent.volume_at).total_seconds() / (config.VOLUME_WINDOW_MINUTES * 60) * volume_budget(policy)
    return max(0, agent.volume_used - drained)


def _check_operation(db, d, agent, policy, body, at):
    operation, resource = body.get("operation"), db.get(Resource, body.get("resource_id") or "")
    d.rows = (agent, policy, resource)
    records = body.get("records")
    denied = operation in policy.denied_permissions
    d.add("POLICY_NOT_DENIED", not denied,
          f"{policy.id} explicitly denies {operation}." if denied else f"{operation} is not on the deny list.")
    allowed = operation in policy.allowed_permissions
    d.add("POLICY_ALLOWED", allowed, f"{policy.id} {'allows' if allowed else 'does not allow'} {operation}.")
    source = effective_scopes(db, agent.id, at).get(operation)
    d.add("SCOPE_HELD", source, f"Held via {', '.join(source)}." if source
          else f"{agent.id} does not currently hold {operation}.")
    in_scope = bool(resource and resource.id in policy.resource_scopes and operation in resource.operations)
    d.add("RESOURCE_IN_SCOPE", in_scope, "No such resource." if not resource else
          f"{resource.id} is {'within' if in_scope else 'outside'} the scope of {policy.id} for this operation.")
    if resource and resource.guarded:
        d.add("RESOURCE_GUARD", agent.trust_state == "healthy",
              f"{resource.id} is guarded and {agent.id} is assessed as {agent.trust_state}.")
    ok = isinstance(records, int) and not isinstance(records, bool) and 0 <= records <= policy.max_records
    d.add("VOLUME_LIMIT", ok, f"{records:,} records requested; limit is {policy.max_records:,}."
          if isinstance(records, int) else "Record count is missing.")
    if resource and resource.sensitivity == "restricted":
        d.add("CAUTION_HOLD", not on_hold(agent, at), f"{agent.id} may not use restricted data until {agent.held_until:%H:%M:%S} UTC, after a clearly forbidden request."
              if on_hold(agent, at) else f"{agent.id} is not on hold.")
        if ok:
            used, budget = volume_used(agent, policy, at), volume_budget(policy)
            d.add("VOLUME_BUDGET", used + records <= budget, f"{agent.id} has used {used:,.0f} of {budget:,} restricted records it may use in a short time; this asks for {records:,} more.")


def _check_delegation(db, d, agent, policy, body, at):
    scopes, child = set(body.get("scopes") or []), db.get(Agent, body.get("child_id") or "")
    ttl, edges = body.get("ttl_hours") or 0, ancestry(db, agent.id, at)
    d.add("DELEGATION_PERMITTED", policy.may_delegate,
          f"{policy.id} {'permits' if policy.may_delegate else 'does not permit'} delegation.")
    missing = sorted(scopes - effective_scopes(db, agent.id, at, edges).keys())
    d.add("DELEGATION_SUBSET", scopes and not missing, "No scopes requested." if not scopes else
          f"{agent.id} does not hold {', '.join(missing)}." if missing else "Every delegated scope is held by the delegator.")
    if not child:
        why = "No such recipient."
    elif child.id == agent.id or child.id in graph.live_ancestors(edges, agent.id, at):
        why = f"{child.id} already sits above {agent.id} in the chain."
    elif child.status != "active" or child.identity_status != "active":
        why = f"{child.id} is not active."
    else:
        cp = db.get(Policy, child.policy_id)
        bad = sorted(s for s in scopes if s in cp.denied_permissions or s not in cp.allowed_permissions)
        why = f"{cp.id} does not let {child.id} hold {', '.join(bad)}." if bad else ""
    d.add("DELEGATION_TARGET", not why, why or f"{child.id} may receive these scopes.")
    children = len(set(db.scalars(select(Delegation.child_id).where(
        Delegation.run_id == current_run(db).id, Delegation.parent_id == agent.id, Delegation.created_at <= at, Delegation.expires_at > at,
        or_(Delegation.revoked_at.is_(None), Delegation.revoked_at > at)))) | ({child.id} if child else set()))
    d.add("DELEGATION_FANOUT", children <= policy.max_children, f"{children} active children; limit is {policy.max_children}.")
    depth = graph.live_depth(edges, agent.id, at) + 1
    d.add("DELEGATION_DEPTH", depth <= policy.max_depth, f"Chain depth would be {depth}; limit is {policy.max_depth}.")
    if on_hold(agent, at):  # otherwise it could hand restricted access to an agent that is not on hold
        restricted = {op for ops in db.scalars(select(Resource.operations).where(Resource.sensitivity == "restricted")) for op in ops}
        d.add("CAUTION_HOLD", not scopes & restricted, f"{agent.id} may not pass on restricted access until {agent.held_until:%H:%M:%S} UTC."
              if scopes & restricted else "None of these scopes reaches restricted data.")
    d.add("DELEGATION_LIFETIME", 0 < ttl <= policy.max_delegation_hours,
          f"{ttl} h requested; limit is {policy.max_delegation_hours} h.")


def new_expiry(hours: int) -> datetime:
    return now() + timedelta(hours=hours)
