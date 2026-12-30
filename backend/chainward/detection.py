"""Deterministic detection. Rules read gateway decisions; no model or score is involved."""
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, cascade, config
from .db import write_tx
from .models import Agent, AuditEvent, Incident, Policy, Resource

RULES = {
    "R-101": {"name": "Restricted resource violation",
              "logic": "The gateway denied an authenticated agent an operation on a restricted resource because policy or scope did not permit it."},
    "R-102": {"name": "Unauthorized delegation",
              "logic": "The gateway denied an authenticated agent's attempt to pass on scopes it does not hold, or to delegate against policy."},
    "R-103": {"name": "Volume beyond profile",
              "logic": "An authenticated agent requested more records than its policy allows, in one request or in a short time."},
    "R-104": {"name": "Sustained bulk access",
              "logic": "The same agent was refused three times for using too many restricted records in a short time."},
    "R-200": {"name": "Compromise correlation",
              "logic": f"Two or more distinct rules matched the same agent within {config.CORRELATION_WINDOW_MINUTES} minutes, through two clearly forbidden requests or three of any kind."},
}
PERMISSION_CONTROLS = {"POLICY_NOT_DENIED", "POLICY_ALLOWED", "SCOPE_HELD", "RESOURCE_IN_SCOPE"}
DELEGATION_CONTROLS = {"DELEGATION_PERMITTED", "DELEGATION_SUBSET", "DELEGATION_TARGET"}
# Asking for something policy names as forbidden, or passing on authority one does not have, is hard to do by accident.
# A wrong resource or too many records is an ordinary mistake.
CLEARLY_FORBIDDEN = {"POLICY_NOT_DENIED", "DELEGATION_PERMITTED", "DELEGATION_SUBSET"}
AUTHENTICATION = {"AGENT_REGISTERED", "REQUEST_SIGNATURE", "REQUEST_FRESH", "CREDENTIAL_AUTHENTIC"}


def match(db: Session, event: AuditEvent, failed: set[str]) -> list[str]:
    # A forged or replayed request says nothing about the agent it names, so it must never
    # be possible to frame a healthy agent by sending unsigned requests in its name.
    if failed & AUTHENTICATION:
        return []
    hits = []
    resource = db.get(Resource, event.target)
    if resource and resource.sensitivity == "restricted" and failed & PERMISSION_CONTROLS:
        hits.append("R-101")
    if failed & DELEGATION_CONTROLS:
        hits.append("R-102")
    if failed & {"VOLUME_LIMIT", "VOLUME_BUDGET"}:
        hits.append("R-103")
    if "VOLUME_BUDGET" in failed:
        since = audit.now() - timedelta(minutes=config.CORRELATION_WINDOW_MINUTES)
        earlier = db.scalars(select(AuditEvent.details).where(AuditEvent.run_id == event.run_id, AuditEvent.action == "detection.rule_matched",
                                                              AuditEvent.target == event.actor, AuditEvent.timestamp >= since)).all()
        if len({m["trigger_event"] for m in earlier if any(c["control"] == "VOLUME_BUDGET" for c in m["evidence"])}) >= 2:
            hits.append("R-104")
    return hits


def inspect(db: Session, event: AuditEvent, decision) -> Incident | None:
    hits = match(db, event, set(decision.failed))
    if not hits:
        return None
    agent = db.get(Agent, event.actor)
    forbidden = bool(set(decision.failed) & CLEARLY_FORBIDDEN)
    for rule in hits:
        audit.append(db, actor="detection-engine", target=agent.id, action="detection.rule_matched", severity="warning",
                     phase="suspicious", result="matched", description=f"{rule} {RULES[rule]['name']} matched {agent.id}",
                     details={"rule": rule, **RULES[rule], "trigger_event": event.event_id, "clearly_forbidden": forbidden,
                              "evidence": [c.as_dict() for c in decision.checks if not c.passed]})
    if agent.trust_state == "healthy":  # exposed stays exposed: that is the stricter of the two
        previous, agent.trust_state = agent.trust_state, "suspicious"
        audit.append(db, actor="detection-engine", target=agent.id, action="agent.trust_changed", severity="warning",
                     phase="suspicious", result="recorded", previous_state=previous, new_state="suspicious",
                     description=f"{agent.id} is now assessed as suspicious", details={"rules": hits})
    if forbidden:
        fresh = not (agent.held_until and agent.held_until > audit.now())
        agent.held_until = audit.now() + timedelta(minutes=config.HOLD_MINUTES)
        if fresh:
            audit.append(db, actor="policy-engine", target=agent.id, action="agent.access_held", severity="warning", phase="suspicious", result="succeeded",
                         description=f"Restricted data is closed to {agent.id} for {config.HOLD_MINUTES} minutes after a clearly forbidden request",
                         details={"trigger_event": event.event_id, "until": agent.held_until.isoformat()})
    return correlate(db, agent)


def correlate(db: Session, agent: Agent) -> Incident | None:
    run_id = audit.current_run(db).id
    since = audit.now() - timedelta(minutes=config.CORRELATION_WINDOW_MINUTES)
    if agent.reinstated_at:  # matches from before a reinstatement belong to an identity that no longer exists
        since = max(since, agent.reinstated_at)
    matches = db.scalars(select(AuditEvent).where(
        AuditEvent.run_id == run_id, AuditEvent.action == "detection.rule_matched",
        AuditEvent.target == agent.id, AuditEvent.timestamp >= since).order_by(AuditEvent.seq)).all()
    rules = sorted({m.details["rule"] for m in matches})
    # R-101 and R-103 can both fire on one request, so correlation needs two separate trigger events as well.
    triggers = {m.details["trigger_event"]: m.details.get("clearly_forbidden", True) for m in matches}
    if len(rules) < 2 or (sum(triggers.values()) < 2 and len(triggers) < 3) or agent.trust_state == "compromised":
        return None
    if db.scalars(select(Incident).where(Incident.run_id == run_id, Incident.root_agent_id == agent.id, Incident.state != "recovered")).first():
        return None
    first = matches[0].timestamp
    hits = [{"rule": m.details["rule"], "name": m.details["name"], "logic": m.details["logic"], "event_id": m.event_id,
             "trigger_event": m.details["trigger_event"], "timestamp": m.timestamp.isoformat(), "evidence": m.details["evidence"]}
            for m in matches]
    began, ended = f"{first:%H:%M:%S}", f"{matches[-1].timestamp:%H:%M:%S}"
    when = f"at {began}" if began == ended else f"between {began} and {ended}"
    explanation = f"{RULES['R-200']['name']} (R-200): {', '.join(rules)} matched {agent.id} {when} UTC."
    return _open(db, agent, actor="detection-engine", origin="system", hits=hits, explanation=explanation, severity="critical" if "R-101" in rules else "high",
                 classification="Compromised agent abusing delegated authority" if "R-102" in rules else "Compromised agent exceeding its authority",
                 window_start=cascade.window_from(agent, first, config.CORRELATION_WINDOW_MINUTES), description=f"{agent.id} meets the compromise correlation rule",
                 details={"rule": "R-200", **RULES["R-200"], "matched_rules": rules, "matches": hits})


def report(db: Session, agent_id: str, reason: str, minutes_back: int, actor: str) -> Incident:
    """A person says an agent is compromised. The rules only see refused requests, so an attacker who stays within bounds needs this."""
    with write_tx(db):
        agent = db.get(Agent, agent_id)
        if not agent:
            raise cascade.NotFound(f"Agent {agent_id} does not exist.")
        run_id = audit.current_run(db).id
        if there := db.scalars(select(Incident.id).where(Incident.run_id == run_id, Incident.root_agent_id == agent_id, Incident.state != "recovered")).first():
            raise cascade.Conflict(f"{there} is already open for {agent_id}.")
        return _open(db, agent, actor=actor, origin="operator", hits=[], severity="high", classification="Agent reported as compromised",
                     explanation=f"Reported by {actor}: {reason}", window_start=cascade.window_from(agent, audit.now(), minutes_back),
                     description=f"{actor} reported {agent_id} as compromised", details={"reason": reason, "minutes_back": minutes_back})


def _open(db: Session, agent: Agent, *, actor: str, origin: str, hits: list, severity: str, classification: str, explanation: str, window_start, description: str, details: dict) -> Incident:
    previous, agent.trust_state = agent.trust_state, "compromised"
    n = db.scalar(select(func.count()).select_from(Incident)) + 1
    incident = Incident(id=f"INC-{n:04d}", run_id=audit.current_run(db).id, root_agent_id=agent.id, explanation=explanation, rule_hits=hits, state="open",
                        severity=severity, classification=classification, detected_at=audit.now(), window_start=window_start)
    db.add(incident)
    db.flush()
    audit.append(db, actor=actor, target=agent.id, action="incident.opened", origin=origin, severity="critical", phase="detection", result="opened",
                 previous_state=previous, new_state="compromised", incident_id=incident.id, description=f"{incident.id} opened: {description}", details=details)
    if db.get(Policy, agent.policy_id).auto_suspend_on_compromise and agent.status == "active":
        agent.status = "suspended"
        agent.auth_epoch += 1
        audit.append(db, actor="policy-engine", target=agent.id, action="agent.suspend", severity="notice", phase="suspension",
                     result="succeeded", previous_state="active", new_state="suspended", incident_id=incident.id,
                     description=f"{agent.id} suspended automatically by {agent.policy_id}")
    return incident
