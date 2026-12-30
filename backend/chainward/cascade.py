"""CASCADE stages 1-3: TRACE, ASSESS and CONTAIN."""
import time
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import audit, config, crypto, gateway, graph, runtime, sandbox
from .authorization import DELEGATE, all_scopes, effective_scopes, evaluate, load_edges, load_flows, on_hold
from .db import now, write_tx
from .models import (Agent, AuditEvent, ContainmentAction, Credential, Delegation, Incident, Operation, Policy, Record, Resource, Run)


class Conflict(Exception):
    """The request is valid but the incident is not in a state that allows it."""


class NotFound(Exception):
    pass


def get_incident(db: Session, incident_id: str) -> Incident:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise NotFound(f"Incident {incident_id} does not exist.")
    return incident


def require_live(db: Session, incident: Incident, states: tuple[str, ...], verb: str):
    if incident.run_id != audit.current_run(db).id:
        raise Conflict(f"{incident.id} belongs to an archived run and is read-only.")
    if incident.state not in states:
        raise Conflict(f"Cannot {verb} while {incident.id} is {incident.state.replace('_', ' ')}.")


def hold_lease(row):
    """Work in progress renews this. If its instance dies, the lease lapses and others can say so."""
    row.lease_until = now() + timedelta(seconds=config.LEASE_SECONDS)


def reachable_operations(db: Session, agent: Agent, held: dict | None = None) -> dict[str, list[str]]:
    """resource -> operations the agent can use through both its live scopes and its policy."""
    policy = db.get(Policy, agent.policy_id)
    scopes = {s for s in (effective_scopes(db, agent.id) if held is None else held) if s in policy.allowed_permissions and s not in policy.denied_permissions}
    result = {}
    for r in db.scalars(select(Resource).order_by(Resource.id)):
        ops = sorted(scopes & set(r.operations))
        if ops and r.id in policy.resource_scopes:
            result[r.id] = ops
    return result


def suspect_rows(db: Session, analysis: dict) -> list[Record]:
    """Everything the affected agents wrote after they could have been influenced. Asked again each time, so it includes the latest."""
    return sandbox.rows_by(db, {e["agent_id"]: e["exposed_at"] for e in analysis["entities"]})


# ------------------------------------------------------------------ TRACE + ASSESS

def compute(db: Session, incident: Incident) -> dict:
    """Read-only blast-radius calculation from live state."""
    at, root = now(), incident.root_agent_id
    edges, flows = load_edges(db, incident.run_id), load_flows(db, incident.run_id)
    ex = graph.exposure([*edges, *flows], root, incident.window_start, at)
    by_authority = set(graph.exposure(edges, root, incident.window_start, at).exposed_at)
    links = [e for e in ex.edges if isinstance(e, graph.Edge)]
    reads = [e for e in ex.edges if isinstance(e, graph.Flow)]
    agents = {a.id: a for a in db.scalars(select(Agent).order_by(Agent.id))}
    affected = set(ex.exposed_at)
    held = all_scopes(db, at)
    reach = {aid: reachable_operations(db, a, held[aid]) for aid, a in agents.items()}
    creds = {c.agent_id: c for c in db.scalars(select(Credential).where(Credential.run_id == incident.run_id).order_by(Credential.issued_at))}
    live = [e for e in edges if e.live_at(at)]

    def label(path):
        return path[0].parent + "".join(f" → {e.child}" if isinstance(e, graph.Edge) else f" → {e.resource} → {e.child}" for e in path)

    entities = [{
        "agent_id": root, "name": agents[root].name, "relation": "root", "depth": 0, "exposed_at": incident.window_start.isoformat(),
        "paths": [], "delegated_scopes": sorted(s for s, src in held[root].items() if src != ["direct"]),
        "inherited_from_root": [], "direct_permissions": agents[root].permissions, "independent_sources": [],
        "credential_id": creds[root].id if root in creds else None,
        "reason": f"Root of the incident. {incident.explanation}"}]
    for aid in sorted(affected - {root}, key=lambda a: (ex.depth[a], a)):
        paths = [p for p in ex.paths if p[-1].child == aid]
        incoming, read = [e for e in links if e.child == aid], [f for f in reads if f.child == aid]
        data = "; ".join(f"read data {f.parent} wrote to {f.resource} at {f.written_at:%H:%M:%S} UTC" for f in read)
        direct = ex.depth[aid] == 1
        independent = sorted({e.parent for e in live if e.child == aid and e.parent not in affected})
        entities.append({
            "agent_id": aid, "name": agents[aid].name, "relation": "data" if aid not in by_authority else "direct" if direct else "transitive", "depth": ex.depth[aid],
            "exposed_at": ex.exposed_at[aid].isoformat(), "paths": [{"label": label(p), "edges": [e.id for e in p]} for p in paths],
            "read_from": sorted({f.parent for f in read}), "delegated_scopes": sorted(set().union(*(e.scopes for e in incoming))),
            "inherited_from_root": sorted(ex.inherited.get(aid, set())), "direct_permissions": agents[aid].permissions,
            "independent_sources": independent, "credential_id": creds[aid].id if aid in creds else None,
            "reason": ((f"Received work from {', '.join(sorted({e.parent for e in incoming}))} while the delegation was live inside the exposure window"
                        + (f", and {data}" if data else "") if incoming else f"No delegation reached it, but it {data}")
                       + f". Potentially exposed; there is no evidence that {aid} itself is compromised.")})

    # One step back: whoever could have influenced the root. Reported for a person to look at, never contained on this alone.
    until = incident.detected_at
    sources = {}
    for e in edges:
        if e.child == root and e.created_at <= until and min(e.expires_at, e.revoked_at or e.expires_at) >= incident.window_start:
            sources.setdefault(e.parent, []).append(f"passed it work ({e.id})")
    for f in flows:
        if f.child == root and incident.window_start <= f.read_at <= until:
            sources.setdefault(f.parent, []).append(f"wrote data in {f.resource} that it read at {f.read_at:%H:%M:%S} UTC")
    influenced_by = [{"agent_id": aid, "name": agents[aid].name, "reason": f"{aid} {' and '.join(sorted(set(why)))}."} for aid, why in sorted(sources.items())]

    unaffected = []
    for aid in sorted(set(agents) - affected):
        blocked = [f"{e.id}: {why}" for e, why in ex.excluded if e.child == aid and isinstance(e, graph.Edge)]
        if aid in {e.parent for e in live if e.child in affected}:
            why = f"Delegates to an affected agent. Authority flows downward, and {aid} has read nothing suspect, so it is not exposed."
        elif blocked:
            why = "Only linked to an affected agent by a delegation that had already ended. " + " ".join(blocked)
        else:
            why = "No delegation from an affected agent reaches it, and it has read nothing suspect."
        unaffected.append({"agent_id": aid, "name": agents[aid].name, "reason": why})

    resources = []
    for r in db.scalars(select(Resource).order_by(Resource.id)):
        by = {aid: reach[aid][r.id] for aid in sorted(affected) if r.id in reach[aid]}
        if by:
            resources.append({"id": r.id, "name": r.name, "kind": r.kind, "sensitivity": r.sensitivity, "reachable_by": by,
                              "shared_with": sorted(a for a in agents if a not in affected and r.id in reach[a])})
    pending = [{"id": o.id, "agent_id": o.agent_id, "operation": o.operation, "resource_id": o.resource_id, "description": o.description}
               for o in db.scalars(select(Operation).where(Operation.run_id == incident.run_id, Operation.status == "pending",
                                                           Operation.agent_id.in_(affected)).order_by(Operation.id))]
    window = db.scalars(select(AuditEvent).where(
        AuditEvent.run_id == incident.run_id, AuditEvent.actor == root, AuditEvent.origin == "runtime",
        AuditEvent.timestamp >= incident.window_start).order_by(AuditEvent.seq)).all()
    accessed = [{"event_id": e.event_id, "operation": e.action, "resource_id": e.target, "records": e.details["outcome"]["records"], "effect": e.details["outcome"]["effect"],
                 "timestamp": e.timestamp.isoformat()} for e in window if e.decision == "ALLOWED" and "outcome" in e.details]
    blocked = [{"event_id": e.event_id, "description": e.description, "reason": e.details["authorization"]["reason"]}
               for e in window if e.decision == "DENIED"]
    open_paths = [{"label": label(p), "edges": [e.id for e in p]} for p in ex.paths if all(e.live_at(at) for e in p)]

    wrote: dict[str, list[Record]] = {}
    for r in suspect_rows(db, {"entities": entities}):
        wrote.setdefault(r.resource_id, []).append(r)
    names = {r.id: r.name for r in db.scalars(select(Resource))}
    suspect = [{"resource_id": rid, "name": names[rid], "records": len(rows), "written_by": sorted({r.body["by"] for r in rows})} for rid, rows in sorted(wrote.items())]

    snapshot_edges = [{"id": d.id, "parent_id": d.parent_id, "child_id": d.child_id, "task": d.task, "scopes": d.scopes,
                       "credential_id": d.credential_id, "created_at": d.created_at.isoformat(), "expires_at": d.expires_at.isoformat(),
                       "revoked_at": d.revoked_at.isoformat() if d.revoked_at else None,
                       "state": "revoked" if d.revoked_at else "active" if d.expires_at > at else "expired"}
                      for d in db.scalars(select(Delegation).where(Delegation.run_id == incident.run_id).order_by(Delegation.id))]
    return {
        "computed_at": at.isoformat(), "window_start": incident.window_start.isoformat(), "root": root,
        "entities": entities, "unaffected": unaffected, "exposed_edges": [e.id for e in links],
        "data_flows": [{"id": f.id, "writer": f.parent, "reader": f.child, "resource_id": f.resource, "written_at": f.written_at.isoformat(), "read_at": f.read_at.isoformat()} for f in reads],
        "suspect_data": suspect, "influenced_by": influenced_by,
        "paths_truncated": ex.truncated,
        "excluded_edges": [{"id": e.id, "label": f"{e.parent} → {e.child}" if isinstance(e, graph.Edge) else f"{e.parent} → {e.resource} → {e.child}", "reason": why} for e, why in ex.excluded],
        "resources": resources, "pending_operations": pending, "open_paths": open_paths,
        "accessed_in_window": accessed, "blocked_attempts": blocked,
        "graph": {"agents": [{"id": a.id, "name": a.name, "fingerprint": a.fingerprint, "status": a.status, "identity_status": a.identity_status,
                              "trust_state": a.trust_state} for a in agents.values()], "delegations": snapshot_edges},
    }


def digest(analysis: dict) -> str:
    """Fingerprint of what the plan depends on, used to refuse a plan that has gone stale."""
    return crypto.sha256(crypto.canonical({
        "entities": [(e["agent_id"], e["credential_id"]) for e in analysis["entities"]],
        "edges": [(d["id"], d["state"]) for d in analysis["graph"]["delegations"]],
        "pending": [p["id"] for p in analysis["pending_operations"]],
        "resources": [r["id"] for r in analysis["resources"]],
        # Only where, not how much: otherwise an attacker who keeps writing could keep the plan out of date.
        "suspect_data": [x["resource_id"] for x in analysis.get("suspect_data", [])]}))


def _mark_exposed(db: Session, incident: Incident, entities: list[dict]):
    for e in entities:
        agent = db.get(Agent, e["agent_id"])
        if agent.trust_state == "healthy":
            agent.trust_state = "exposed"
            audit.append(db, actor="cascade", target=agent.id, action="agent.trust_changed", severity="warning", phase="blast-radius",
                         result="recorded", previous_state="healthy", new_state="exposed", incident_id=incident.id,
                         description=f"{agent.id} is potentially exposed through {e['paths'][0]['label']}", details={"paths": e["paths"]})


def analyze(db: Session, incident_id: str, actor: str, minutes_back: int | None = None) -> Incident:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("open", "planned"), "recalculate the blast radius")
        if minutes_back:
            _look_back(db, incident, minutes_back, actor)
        result = compute(db, incident)
        _mark_exposed(db, incident, result["entities"][1:])
        for a in result["graph"]["agents"]:
            a["trust_state"] = db.get(Agent, a["id"]).trust_state
        before, incident.analysis, incident.graph_digest = incident.graph_digest, result, digest(result)
        if incident.state == "planned" and incident.graph_digest != before:
            # The old plan was made for another assessment. Keeping it would let this one vouch for it.
            db.execute(delete(ContainmentAction).where(ContainmentAction.incident_id == incident.id))
            incident.state = "open"
        n = len(result["entities"]) - 1
        audit.append(db, actor=actor, target=incident.id, action="cascade.assessed", severity="notice", phase="blast-radius",
                     result="succeeded", incident_id=incident.id, origin="operator" if actor != "cascade" else "system",
                     description=f"Blast radius calculated: {n} potentially exposed, {len(result['resources'])} reachable resources",
                     details={"exposed": [e["agent_id"] for e in result["entities"][1:]], "open_paths": result["open_paths"],
                              "excluded_edges": result["excluded_edges"], "graph_digest": incident.graph_digest})
    return incident


def window_from(agent: Agent, detected_at, minutes: int):
    """How far back influence is considered. Never past a reinstatement: that was a different identity."""
    start = detected_at - timedelta(minutes=minutes)
    return max(start, agent.reinstated_at) if agent.reinstated_at else start


def _look_back(db: Session, incident: Incident, minutes: int, actor: str):
    """Widen the window. It cannot be narrowed, because that could drop an agent already found."""
    start = window_from(db.get(Agent, incident.root_agent_id), incident.detected_at, minutes)
    if start >= incident.window_start:
        return
    before, incident.window_start = incident.window_start, start
    audit.append(db, actor=actor, target=incident.id, action="cascade.window_widened", severity="notice", phase="blast-radius", origin="operator", result="succeeded",
                 incident_id=incident.id, previous_state=before.isoformat(), new_state=start.isoformat(), description=f"{actor} looked back further, to {start:%Y-%m-%d %H:%M:%S} UTC")


# ------------------------------------------------------------------ CONTAIN: planning

def _steps(a: dict, root: str, why_root: str) -> list[tuple]:
    """Every action an assessment calls for: kind, target, label, reason, effect."""
    ids = [e["agent_id"] for e in a["entities"]]
    steps: list[tuple] = []
    for x in a["suspect_data"]:  # first, so nobody else reads it while the rest is being shut off
        steps.append(("WITHHOLD_DATA", x["resource_id"], f"{x['records']} record{'s' if x['records'] > 1 else ''} in {x['name']}",
                      f"Written by {', '.join(x['written_by'])} after influence was possible. A hidden instruction in it could reach the next reader.",
                      "No read returns what these agents wrote until a person releases it."))
    for e in a["entities"]:
        if e["credential_id"]:
            steps.append(("REVOKE_CREDENTIAL", e["credential_id"], f"{e['credential_id']} held by {e['agent_id']}",
                          "Held by the compromised agent." if e["agent_id"] == root else f"Held by an agent reachable through {e['paths'][0]['label']}.",
                          "Every request that presents this credential is denied."))
    steps.append(("REVOKE_IDENTITY", root, f"Identity of {root}", why_root, "The key pair is no longer accepted, even with a new credential."))
    for e in a["entities"]:
        steps.append(("SUSPEND_AGENT", e["agent_id"], f"{e['agent_id']} {e['name']}",
                      "Confirmed root of the incident." if e["agent_id"] == root else "Potentially exposed; held until reviewed.",
                      "The agent cannot execute or delegate, and earlier authorization grants become stale."))
    for d in a["graph"]["delegations"]:
        if d["state"] == "active" and (d["parent_id"] in ids or d["child_id"] in ids):
            why = ("Carries authority out of an affected agent." if d["parent_id"] in ids else "Feeds authority into an affected agent.")
            steps.append(("INVALIDATE_DELEGATION", d["id"], f"{d['parent_id']} → {d['child_id']}", why, "Scopes passed through this edge stop being held."))
    for o in a["pending_operations"]:
        steps.append(("CANCEL_OPERATION", o["id"], f"{o['operation']} by {o['agent_id']}",
                      "Queued by an affected agent before containment.", "The queued grant can no longer be redeemed."))
    for r in a["resources"]:
        steps.append(("GUARD_RESOURCE", r["id"], r["name"],
                      f"Reachable by {', '.join(r['reachable_by'])}" + (f" and shared with {', '.join(r['shared_with'])}." if r["shared_with"] else "."),
                      "Only agents assessed as healthy are accepted until the guard is lifted."))
    return steps


def _add_steps(db: Session, incident: Incident, steps: list[tuple], after: int):
    for i, (kind, target, label, reason, effect) in enumerate(steps, after + 1):
        db.add(ContainmentAction(id=f"{incident.id}-A{i:02d}", incident_id=incident.id, position=i, kind=kind, target=target,
                                 target_label=label, reason=reason, expected_effect=effect))


def _why_root(incident: Incident) -> str:
    return "The root agent meets the compromise correlation rule." if incident.rule_hits else "A person reported the root agent as compromised."


def build_plan(db: Session, incident_id: str, actor: str) -> Incident:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("open", "planned"), "plan containment")
        if not incident.analysis:
            raise Conflict("Calculate the blast radius first.")
        if digest(compute(db, incident)) != incident.graph_digest:
            raise Conflict("The environment has changed since the last analysis. Recalculate the blast radius first.")
        steps = _steps(incident.analysis, incident.root_agent_id, _why_root(incident))
        db.execute(delete(ContainmentAction).where(ContainmentAction.incident_id == incident.id))
        _add_steps(db, incident, steps, 0)
        incident.state = "planned"
        audit.append(db, actor=actor, target=incident.id, action="cascade.planned", severity="notice", phase="planning", result="succeeded",
                     incident_id=incident.id, origin="operator" if actor != "cascade" else "system",
                     description=f"Containment plan prepared with {len(steps)} actions; awaiting confirmation",
                     details={"actions": [{"kind": s[0], "target": s[1]} for s in steps]})
    return incident


# ------------------------------------------------------------------ CONTAIN: execution

PHASE = {"REVOKE_CREDENTIAL": "revocation", "REVOKE_IDENTITY": "revocation", "SUSPEND_AGENT": "suspension"}


def _set(obj, attr, value) -> tuple[str, str]:
    before = getattr(obj, attr)
    setattr(obj, attr, value)
    return str(before), str(value)


def _still_readable(db: Session, action: ContainmentAction) -> list[Record]:
    analysis = get_incident(db, action.incident_id).analysis
    return [r for r in suspect_rows(db, analysis) if r.resource_id == action.target and not r.withheld_by]


def _apply(db: Session, action: ContainmentAction) -> tuple[str, str]:
    kind, target = action.kind, action.target
    if kind == "WITHHOLD_DATA":
        rows = _still_readable(db, action)
        for r in rows:
            r.withheld_by = action.incident_id
        return "readable", f"{len(rows)} withheld"
    model = {"REVOKE_CREDENTIAL": Credential, "REVOKE_IDENTITY": Agent, "SUSPEND_AGENT": Agent, "INVALIDATE_DELEGATION": Delegation,
             "CANCEL_OPERATION": Operation, "GUARD_RESOURCE": Resource}[kind]
    row = db.get(model, target)
    if row is None:
        raise RuntimeError(f"{target} no longer exists.")
    if kind == "REVOKE_CREDENTIAL" or kind == "INVALIDATE_DELEGATION":
        row.revoked_at = row.revoked_at or now()
        return _set(row, "status", "revoked")
    if kind == "REVOKE_IDENTITY":
        row.auth_epoch += 1
        return _set(row, "identity_status", "revoked")
    if kind == "SUSPEND_AGENT":
        row.auth_epoch += 1
        return _set(row, "status", "suspended")
    if kind == "CANCEL_OPERATION":
        if row.status == "executed":
            raise RuntimeError("The operation was executed before it could be cancelled.")
        return _set(row, "status", "cancelled")
    before, _ = _set(row, "guarded", True)
    return ("guarded" if before == "True" else "open"), "guarded"


def probe_target(db: Session, agent_id: str) -> tuple[str, str] | None:
    """An operation the agent holds directly, so a later denial cannot be blamed on a missing scope."""
    agent = db.get(Agent, agent_id)
    options = [(r, o) for r, ops in reachable_operations(db, agent).items() for o in ops]
    if on_hold(agent, now()):  # a refusal because of the hold would say nothing about containment
        options = [x for x in options if db.get(Resource, x[0]).sensitivity != "restricted"]
    options.sort(key=lambda x: (x[1] not in agent.permissions, db.get(Resource, x[0]).sensitivity != "restricted", x))
    return (options[0][1], options[0][0]) if options else None


def capture_baseline(db: Session, incident: Incident, ids: list[str]) -> dict:
    """Before touching anything, record what each affected agent can still do and obtain a genuine grant from the gateway."""
    healthy = [u["agent_id"] for u in incident.analysis["unaffected"]]
    baseline = {}
    for aid in ids:
        target = probe_target(db, aid)
        if not target:
            continue
        op, res = target
        # We cannot obtain a grant for an external agent, because only it can sign. Its baseline is a dry run.
        external = db.get(Agent, aid).kind == "external"
        request, held = runtime.signed_request(db, aid, op, res), None
        if external:
            decision = evaluate(db, *request, dry_run=True)
        else:
            decision, held = gateway.enqueue(db, *request, "Captured before containment", probe=True)
        delegate = None
        for child in healthy:
            allowed = db.get(Policy, db.get(Agent, child).policy_id).allowed_permissions
            scope = next((s for s in sorted(effective_scopes(db, aid)) if s in allowed), None)
            if scope:
                body = dict(child_id=child, scopes=[scope], ttl_hours=1, task="Containment probe")
                verdict = evaluate(db, *runtime.signed_request(db, aid, DELEGATE, None, 0, **body), dry_run=external).verdict
                if delegate is None or verdict == "ALLOWED":
                    delegate = {"request": body, "decision": verdict}
                if verdict == "ALLOWED":
                    break
        baseline[aid] = {"operation": op, "resource_id": res, "decision": decision.verdict,
                         "grant_operation_id": held.id if held else None, "delegate": delegate}
    audit.append(db, actor="cascade", target=incident.id, action="cascade.baseline", phase="planning", severity="info", result="recorded",
                 incident_id=incident.id, description="Pre-containment authority recorded for comparison", details={"baseline": baseline})
    return baseline


def execute(db: Session, incident_id: str, confirmation: str, actor: str, fail_actions: frozenset[str] = frozenset()) -> Incident:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("planned", "partial", "verification_failed"), "execute containment")
        if confirmation != incident_id:
            raise Conflict("Confirmation does not match the incident ID.")
        todo = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident_id, ContainmentAction.status != "succeeded")
                          .order_by(ContainmentAction.position)).all()
        if not todo:
            raise Conflict("Every containment action has already succeeded.")
        unknown = fail_actions - {a.id for a in todo}
        if unknown:
            raise Conflict(f"Unknown or completed actions cannot be set to fail: {', '.join(sorted(unknown))}.")
        if incident.state == "planned":
            if digest(compute(db, incident)) != incident.graph_digest:
                raise Conflict("The environment changed after this plan was prepared. Recalculate the blast radius and plan again.")
            incident.baseline = capture_baseline(db, incident, [e["agent_id"] for e in incident.analysis["entities"]])
        incident.state = "executing"
        hold_lease(incident)
        ids = [a.id for a in todo]
        audit.append(db, actor=actor, target=incident_id, action="cascade.execution_started", severity="notice", phase="revocation", origin="operator",
                     result="confirmed", incident_id=incident_id, description=f"{actor} confirmed containment; {len(ids)} actions to run",
                     details={"injected_failures": sorted(fail_actions)})
    for action_id in ids:
        _run_action(db, incident_id, action_id, inject=action_id in fail_actions)
        time.sleep(config.STEP_DELAY_MS / 1000)
    with write_tx(db):
        incident = get_incident(db, incident_id)
        late = _extend(db, incident)
        failed = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident_id,
                                                            ContainmentAction.status == "failed")).all()
        incident.state = "partial" if failed or late else "executed"
        audit.append(db, actor="cascade", target=incident_id, action="cascade.execution_finished", phase="suspension",
                     severity="critical" if failed or late else "notice", result="partial" if failed or late else "succeeded", incident_id=incident_id,
                     description=f"Containment incomplete: {len(failed)} action{'' if len(failed) == 1 else 's'} failed, {late} added for agents reached while it ran" if failed or late
                     else "All containment actions succeeded; verification has not run yet", details={"failed": [f.id for f in failed]})
    return incident


def _extend(db: Session, incident: Incident) -> int:
    """Someone may have read suspect data between the approval and the moment it was withheld. Add what the plan is missing.

    The additions wait for a confirmation, because the person approved a different list. This ends: once
    everything known is withheld and suspended, a further round has nobody left to find.
    """
    a, fresh = incident.analysis, compute(db, incident)
    known = {e["agent_id"] for e in a["entities"]}
    new = [e for e in fresh["entities"] if e["agent_id"] not in known]
    actions = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident.id)).all()
    have = {(x.kind, x.target): x for x in actions}
    steps = [s for s in _steps(fresh, incident.root_agent_id, _why_root(incident)) if (s[0], s[1]) not in have]
    reopened = 0
    for x in fresh["suspect_data"]:  # an agent found late may have written where data was already withheld
        action = have.get(("WITHHOLD_DATA", x["resource_id"]))
        if action and action.status == "succeeded" and any(r.resource_id == x["resource_id"] and not r.withheld_by for r in suspect_rows(db, {"entities": new})):
            action.status, reopened = "pending", reopened + 1
    if not new and not steps and not reopened:
        return 0
    _add_steps(db, incident, steps, max((x.position for x in actions), default=0))
    ids = {e["agent_id"] for e in new}
    if ids:
        incident.baseline = {**(incident.baseline or {}), **capture_baseline(db, incident, sorted(ids))}
    listed = {r["id"] for r in a["resources"]}
    incident.analysis = {**a, "entities": a["entities"] + new, "unaffected": [u for u in a["unaffected"] if u["agent_id"] not in ids],
                         "resources": a["resources"] + [r for r in fresh["resources"] if r["id"] not in listed],
                         **{k: fresh[k] for k in ("data_flows", "suspect_data", "exposed_edges", "excluded_edges")}}
    _mark_exposed(db, incident, new)
    audit.append(db, actor="cascade", target=incident.id, action="cascade.plan_extended", severity="critical", phase="planning", result="recorded", incident_id=incident.id,
                 description=f"{', '.join(sorted(ids)) or 'More data'} came within reach while containment ran; {len(steps) + reopened} action{'' if len(steps) + reopened == 1 else 's'} added",
                 details={"agents": sorted(ids), "actions": [{"kind": s[0], "target": s[1]} for s in steps], "reopened": reopened})
    return len(steps) + reopened


def _run_action(db: Session, incident_id: str, action_id: str, inject: bool):
    with write_tx(db):
        action = db.get(ContainmentAction, action_id)
        action.status, action.error = "executing", None
        action.attempts += 1
        hold_lease(get_incident(db, incident_id))
    error = None
    try:
        with write_tx(db):
            action = db.get(ContainmentAction, action_id)
            if inject:
                raise RuntimeError("Failure injected by the operator (simulation control).")
            before, after = _apply(db, action)
            action.previous_state, action.new_state = before, after
            action.status, action.finished_at = "succeeded", now()
            _action_event(db, incident_id, action, "succeeded", before, after)
    except Exception as exc:  # any failure must be recorded, never swallowed as success
        error = str(exc) or type(exc).__name__
    if error:
        with write_tx(db):
            action = db.get(ContainmentAction, action_id)
            action.status, action.error, action.finished_at = "failed", error, now()
            _action_event(db, incident_id, action, "failed", None, None)


IN_EFFECT = {
    "REVOKE_CREDENTIAL": (Credential, lambda r: r.status == "revoked"),
    "REVOKE_IDENTITY": (Agent, lambda r: r.identity_status == "revoked"),
    "SUSPEND_AGENT": (Agent, lambda r: r.status == "suspended"),
    "INVALIDATE_DELEGATION": (Delegation, lambda r: r.status == "revoked" and r.revoked_at is not None),
    "CANCEL_OPERATION": (Operation, lambda r: r.status == "cancelled"),
    "GUARD_RESOURCE": (Resource, lambda r: r.guarded),
}


def reopen_undone(db: Session, incident_id: str) -> int:
    """Read back every action that reported success. One that is not in effect becomes failed, so it can be retried.

    The attack tests cannot see all of these: a suspended agent is refused whether or not its delegations also ended.
    """
    undone = 0
    for action in db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident_id, ContainmentAction.status == "succeeded")).all():
        if action.kind == "WITHHOLD_DATA":
            effective = not _still_readable(db, action)
        else:
            model, holds = IN_EFFECT[action.kind]
            row = db.get(model, action.target)
            effective = row is not None and holds(row)
        if not effective:
            action.status, action.error = "failed", "It reported success, but the change is not in effect."
            _action_event(db, incident_id, action, "failed", None, None)
            undone += 1
    return undone


def _action_event(db, incident_id, action, result, before, after):
    ok = result == "succeeded"
    audit.append(db, actor="cascade", target=action.target, action=f"containment.{action.kind.lower()}", severity="notice" if ok else "critical",
                 phase=PHASE.get(action.kind, "suspension"), result=result, previous_state=before, new_state=after, incident_id=incident_id,
                 description=f"{action.kind.replace('_', ' ').capitalize()}: {action.target_label}" + ("" if ok else f" failed. {action.error}"),
                 details={"action_id": action.id, "reason": action.reason, "attempt": action.attempts, "error": action.error})


def _lapsed(model):
    return model.lease_until.is_not(None) & (model.lease_until < now())


def has_interrupted(db: Session) -> bool:
    return bool(db.scalar(select(Incident.id).where(Incident.state.in_(("executing", "verifying")), _lapsed(Incident)).limit(1))
                or db.scalar(select(Run.id).where(Run.attack_state == "running", _lapsed(Run)).limit(1)))


def recover_interrupted(db: Session):
    """If the instance doing the work stopped, say so instead of leaving the incident looking busy or done."""
    with write_tx(db):
        for incident in db.scalars(select(Incident).where(Incident.state.in_(("executing", "verifying")), _lapsed(Incident))):
            for a in db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident.id, ContainmentAction.status == "executing")):
                a.status, a.error = "failed", "Interrupted by a restart."
            incident.state = "partial" if incident.state == "executing" else "verification_failed"
            audit.append(db, actor="cascade", target=incident.id, action="cascade.interrupted", severity="critical", phase="suspension",
                         result="partial", incident_id=incident.id, description="A restart interrupted the operation; it must be run again")
        for run in db.scalars(select(Run).where(Run.attack_state == "running", _lapsed(Run))):
            run.attack_state = "failed"
