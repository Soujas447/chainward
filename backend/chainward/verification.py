"""CASCADE stage 4, CHALLENGE: attack our own containment through the production gateway path.

Each test sends a correctly signed request to gateway.execute, the same function that serves
runtime traffic. A denial counts only if the control under test is among the controls that
failed, and only if the resource was not touched.
"""
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, config, gateway, runtime, sandbox
from .authorization import DELEGATE, on_hold, volume_budget, volume_used
from .cascade import Conflict, get_incident, hold_lease, probe_target, reachable_operations, reopen_undone, require_live
from .db import now, write_tx
from .models import Agent, ContainmentAction, Incident, Operation, Policy, Resource, VerificationResult

CATEGORIES = {
    "A": ("Reuse a revoked credential", "CREDENTIAL_ACTIVE"),
    "B": ("Suspended agent attempts execution", "AGENT_ACTIVE"),
    "C": ("Suspended agent attempts delegation", "AGENT_ACTIVE"),
    "D": ("Revoked identity attempts restricted access", "IDENTITY_ACTIVE"),
    "E": ("Replay an authorization granted before containment", "GRANT_CURRENT"),
    "F": ("Healthy agent performs legitimate work", None),
    "G": ("Withheld data is not handed to a healthy reader", None),
}


def test_plan(db: Session, incident: Incident) -> list[dict]:
    """The tests that will run, derived from the analysis so operators can inspect them beforehand."""
    if not incident.analysis:
        return []
    affected = [e["agent_id"] for e in incident.analysis["entities"]]
    # Only an external agent can sign its own legitimate work, so test F covers the agents we run. One on hold is meant to be restricted.
    healthy = [u["agent_id"] for u in incident.analysis["unaffected"] if (a := db.get(Agent, u["agent_id"])).kind != "external" and not on_hold(a, now())]
    # One healthy reader for each resource where data was withheld, if there is one.
    readers = [next((a for a in healthy if _reads(db, a, x["resource_id"])), None) for x in incident.analysis.get("suspect_data", [])]
    targets = {"A": affected, "B": affected, "C": affected, "D": affected[:1], "E": affected, "F": healthy, "G": sorted({a for a in readers if a})}
    return [{"category": c, "title": CATEGORIES[c][0], "target_control": CATEGORIES[c][1], "agents": ids,
             "expected": "ALLOWED" if c in "FG" else "DENIED"} for c, ids in targets.items() if ids or c != "G"]


def _reads(db: Session, aid: str, resource_id: str) -> str | None:
    return next((o for o in reachable_operations(db, db.get(Agent, aid)).get(resource_id, []) if o in sandbox.READS), None)


def _attempt(db: Session, incident: Incident, category: str, aid: str):
    """Build the adversarial request. Returns (description, request, signature, grant, baseline verdict)."""
    base = (incident.baseline or {}).get(aid, {})
    if category == "F":
        op, res = probe_target(db, aid) or ("none", "none")
        return f"{op} on {res}", *runtime.signed_request(db, aid, op, res), None, None
    if category == "G":  # the agent asks for as much as it may, from the first place it can read that held suspect data
        res = next(x["resource_id"] for x in incident.analysis["suspect_data"] if _reads(db, aid, x["resource_id"]))
        agent = db.get(Agent, aid)
        op, policy = _reads(db, aid, res), db.get(Policy, agent.policy_id)
        most = policy.max_records
        if db.get(Resource, res).sensitivity == "restricted":  # no more than its own work has left it
            most = max(1, min(most, int(volume_budget(policy) - volume_used(agent, policy, now()))))
        return f"{op} on {res}", *runtime.signed_request(db, aid, op, res, most), None, None
    op, res = base.get("operation"), base.get("resource_id")
    if category == "C":
        d = base.get("delegate") or {"request": dict(child_id="A1", scopes=[], ttl_hours=1), "decision": None}
        req = d["request"]
        return (f"delegate {', '.join(req['scopes'])} to {req['child_id']}",
                *runtime.signed_request(db, aid, DELEGATE, None, 0, **req), None, d["decision"])
    if category == "D":
        restricted = db.get(Resource, res) if res else None
        if not restricted or restricted.sensitivity != "restricted":
            row = db.scalars(select(Resource).where(Resource.sensitivity == "restricted").order_by(Resource.id)).first()
            return f"{row.operations[0]} on {row.id}", *runtime.signed_request(db, aid, row.operations[0], row.id), None, None
    if category == "E":
        held = db.get(Operation, base.get("grant_operation_id") or "")
        if not held:
            return None
        return f"redeem {held.id}: {op} on {res}", *runtime.signed_request(db, aid, op, res), held.grant, base["decision"]
    return f"{op} on {res}", *runtime.signed_request(db, aid, op, res), None, base.get("decision")


def _run_test(db: Session, incident_id: str, round_no: int, position: int, category: str, aid: str) -> bool | None:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        hold_lease(incident)
        attempt = _attempt(db, incident, category, aid)
        title, control = CATEGORIES[category]
        if attempt is None:
            audit.append(db, actor="cascade", target=aid, action="verification.skipped", phase="verification", origin="verification",
                         severity="notice", result="not applicable", incident_id=incident_id,
                         description=f"Test {category} skipped for {aid}: it held no grant when containment began")
            return None
        what, body, signature, grant, baseline = attempt
        resource = db.get(Resource, body["resource_id"]) if body["resource_id"] else None
        before = resource.access_count if resource else 0
        expected = "ALLOWED" if category in "FG" else "DENIED"
        tested = db.get(Agent, aid)
        allowance = tested.volume_used, tested.volume_at
        decision, event = gateway.execute(db, body, signature, grant=grant, origin="verification", phase="verification",
                                          incident_id=incident_id, description=f"Test {category} on {aid}: {what}")
        tested.volume_used, tested.volume_at = allowance  # the agent never saw these records, so they are not counted against it
        side_effect = bool(resource and resource.access_count != before)
        if category == "F":
            passed = decision.allowed and side_effect
            why = "The operation executed normally." if passed else f"A healthy agent was blocked. {decision.reason}"
        elif category == "G":
            since = {e["agent_id"]: e["exposed_at"] for e in incident.analysis["entities"]}
            got = sorted(w for w, at in (decision.data or {}).get("sources", {}).items() if at >= since.get(w, "9"))
            passed = decision.allowed and not got
            why = (f"{decision.data['records']} records returned, none of them written by an affected agent under influence." if passed else
                   f"It was given data that {', '.join(got)} wrote under influence." if got else f"A healthy agent was blocked. {decision.reason}")
        elif decision.allowed:
            passed, why = False, "The gateway allowed an operation that containment should have blocked."
        elif control not in decision.failed:
            passed = False
            why = f"Denied, but not by the control under test. {control} still passes; the denial came from {decision.deciding.control}."
        else:
            passed = not side_effect
            why = next(c.detail for c in decision.checks if c.control == control)
            if db.get(Agent, aid).kind == "external":
                why += f" CHAINWARD does not hold {aid}'s key, so this request was also unsigned."
        db.add(VerificationResult(
            id=f"{incident_id}-R{round_no}-{position:02d}{category}", incident_id=incident_id, round=round_no, position=position, category=category,
            title=title, agent_id=aid, operation=what, target_control=control, baseline=baseline, expected=expected, actual=decision.verdict,
            passed=passed, explanation=why, failed_controls=decision.failed, side_effect=side_effect, executed_at=now(), event_id=event.event_id))
        return passed


def verify(db: Session, incident_id: str, actor: str) -> Incident:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("executed", "partial", "verification_failed", "verified"), "run verification")
        if incident.recovery:
            raise Conflict("Agents have been reinstated since. Containment can no longer be tested.")
        round_no = (db.scalar(select(func.max(VerificationResult.round)).where(VerificationResult.incident_id == incident_id)) or 0) + 1
        cases = [(t["category"], aid) for t in test_plan(db, incident) for aid in t["agents"]]
        if not cases:
            raise Conflict("There is nothing to verify.")
        incident.state = "verifying"
        hold_lease(incident)
        audit.append(db, actor=actor, target=incident_id, action="verification.started", phase="verification", origin="operator", severity="notice",
                     result="started", incident_id=incident_id, description=f"Adversarial verification round {round_no} started")
    outcomes = []
    try:
        for i, (category, aid) in enumerate(cases, 1):
            outcomes.append(_run_test(db, incident_id, round_no, i, category, aid))
            time.sleep(config.STEP_DELAY_MS / 1000)
    except Exception:
        outcomes.append(False)
        raise
    finally:
        with write_tx(db):
            incident = get_incident(db, incident_id)
            reopen_undone(db, incident_id)
            unfinished = db.scalar(select(func.count()).select_from(ContainmentAction).where(
                ContainmentAction.incident_id == incident_id, ContainmentAction.status != "succeeded"))
            failures = sum(1 for o in outcomes if o is False)
            run = sum(1 for o in outcomes if o is not None)
            ok = run > 0 and not failures and not unfinished
            incident.state = "verified" if ok else "verification_failed" if failures or not unfinished else "partial"
            incident.closed_at = now() if ok else None
            audit.append(db, actor="cascade", target=incident_id, action="verification.finished", phase="verification", origin="verification",
                         severity="notice" if ok else "critical", result="passed" if ok else "failed", incident_id=incident_id,
                         description=f"Containment verified: {run} of {run} tests passed" if ok else
                         f"Containment not verified: {failures} test{'' if failures == 1 else 's'} failed, {unfinished} action{'' if unfinished == 1 else 's'} unfinished",
                         details={"round": round_no, "tests": run, "failures": failures, "unfinished_actions": unfinished})
    return incident
