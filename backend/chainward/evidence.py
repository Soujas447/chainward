"""CASCADE stage 5, PROVE: signed, tamper-evident recovery reports."""
import copy

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, crypto
from .cascade import Conflict, compute, get_incident
from .db import now, write_tx
from .models import Agent, AuditEvent, ContainmentAction, CrewRun, Incident, Record, Report, Resource, VerificationResult

STATEMENT = ("The hash chain and signature show that this report and its events have not been altered since the control plane recorded "
             "them. They do not prove that the original observations were complete or correct. Someone who holds the signing key could "
             "re-sign a rewritten log; compare it with a checkpoint kept elsewhere to detect that.")


def latest_results(db: Session, incident_id: str) -> list[VerificationResult]:
    last = db.scalar(select(func.max(VerificationResult.round)).where(VerificationResult.incident_id == incident_id))
    return list(db.scalars(select(VerificationResult).where(VerificationResult.incident_id == incident_id, VerificationResult.round == last)
                           .order_by(VerificationResult.position))) if last else []


def red_team(db: Session, incident_id: str) -> list[dict]:
    """What a model tried against the containment. Every attempt is also an event in the chain."""
    return [{"model": c.model, "outcome": c.state, "attempts": c.result.get("attempts", 0), "blocked": c.result.get("blocked", 0),
             "events": [x["event_id"] for x in c.steps if x.get("event_id")]}
            for c in db.scalars(select(CrewRun).where(CrewRun.incident_id == incident_id, CrewRun.kind == "red_team", CrewRun.state != "running").order_by(CrewRun.id))]


def remaining_risks(db: Session, incident: Incident, actions, results) -> list[str]:
    a, risks = incident.analysis, []
    for f in (x for x in actions if x.status != "succeeded"):
        risks.append(f"{f.kind.replace('_', ' ').capitalize()} for {f.target_label} is not complete: {f.error or f.status}.")
    for r in (r for r in results if not r.passed):
        risks.append(f"Test {r.category} on {r.agent_id} failed: {r.explanation}")
    if (last := red_team(db, incident.id)[-1:]) and last[0]["outcome"] == "breach":
        risks.append(f"The AI red team got a request through ({last[0]['events'][-1]}). Containment has a gap that has not been attacked again since.")
    total = sum(x["records"] for x in a["accessed_in_window"] if x["effect"] == "read")
    if total:
        risks.append(f"{a['root']} read {total} records through allowed operations inside the exposure window. Containment cannot recall data already read.")
    known = {e["agent_id"] for e in a["entities"]}
    if not incident.recovery and (late := [e["agent_id"] for e in compute(db, incident)["entities"] if e["agent_id"] not in known]):
        risks.append(f"{', '.join(late)} came within reach after the plan was made, before containment finished, and was not contained.")
    kept = db.scalar(select(func.count()).select_from(Record).where(Record.withheld_by == incident.id))
    if kept:
        risks.append(f"{kept} record{' written by affected agents is' if kept == 1 else 's written by affected agents are'} withheld until a person reviews {'it' if kept == 1 else 'them'}. Some may be good work.")
    back = (incident.recovery or {}).get("agents", {})
    held = [e["agent_id"] for e in a["entities"][1:] if e["agent_id"] not in back]
    if back:
        risks.append(f"{', '.join(back)} returned to service on an administrator's judgement, recorded with the reason. CHAINWARD proved that the old keys and credentials no longer work, not that the agent's software is clean.")
    if held:
        risks.append(f"{', '.join(held)} remain suspended as a precaution. Whether they were actually influenced has not been established.")
    guarded = db.scalars(select(Resource.id).where(Resource.guarded).order_by(Resource.id)).all()
    if guarded:
        risks.append(f"{len(guarded)} resources remain guarded until an operator lifts the restriction.")
    return risks


def generate(db: Session, incident_id: str, actor: str) -> Report:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        if incident.run_id != audit.current_run(db).id:
            raise Conflict(f"{incident.id} belongs to an archived run and is read-only.")
        results = latest_results(db, incident_id)
        if incident.state not in ("verified", "recovered", "verification_failed", "partial") or not results:
            raise Conflict("Run verification before generating a recovery report.")
        n = db.scalar(select(func.count()).select_from(Report)) + 1
        report_id, status = f"RPT-{n:04d}", {"verified": "CONTAINMENT VERIFIED", "recovered": "RECOVERY VERIFIED"}.get(incident.state, "CONTAINMENT INCOMPLETE")
        audit.append(db, actor=actor, target=report_id, action="report.generated", phase="recovery", origin="operator", severity="notice",
                     result="signed", incident_id=incident_id, description=f"Recovery report {report_id} generated and signed: {status.lower()}")
        actions = db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == incident_id).order_by(ContainmentAction.position)).all()
        listed = [{"id": x.id, "kind": x.kind, "target": x.target, "label": x.target_label, "reason": x.reason, "status": x.status,
                   "attempts": x.attempts, "error": x.error, "previous_state": x.previous_state, "new_state": x.new_state,
                   "finished_at": x.finished_at.isoformat() if x.finished_at else None} for x in actions]
        # A contiguous slice from the start of the exposure evidence to now, so links can be checked without the database.
        first = db.scalar(select(func.min(AuditEvent.seq)).where(AuditEvent.run_id == incident.run_id))
        events = db.scalars(select(AuditEvent).where(AuditEvent.seq >= first).order_by(AuditEvent.seq)).all()
        generated = now()
        a = incident.analysis
        content = {
            "schema": "chainward.recovery-report/1", "report_id": report_id, "generated_at": generated.isoformat(), "generated_by": actor, "workspace": db.info["store"],
            "environment": "Sandboxed resources with synthetic data; real authorization, revocation, hashing and signing",
            "incident": {"id": incident.id, "severity": incident.severity, "classification": incident.classification,
                         "root_agent": incident.root_agent_id, "detected_at": incident.detected_at.isoformat(),
                         "explanation": incident.explanation, "rule_hits": incident.rule_hits},
            "original_graph": a["graph"], "blast_radius": {k: v for k, v in a.items() if k != "graph"},
            "affected_identities": [{"agent_id": e["agent_id"], "relation": e["relation"],
                                     "status": db.get(Agent, e["agent_id"]).status, "identity_status": db.get(Agent, e["agent_id"]).identity_status}
                                    for e in a["entities"]],
            "containment": {"planned": len(listed), "succeeded": [x for x in listed if x["status"] == "succeeded"],
                            "failed": [x for x in listed if x["status"] != "succeeded"]},
            "verification": {"round": results[0].round, "passed": sum(r.passed for r in results), "total": len(results),
                             "results": [{"id": r.id, "category": r.category, "title": r.title, "target": r.agent_id, "operation": r.operation,
                                          "before_containment": r.baseline, "expected": r.expected, "actual": r.actual,
                                          "outcome": "PASS" if r.passed else "FAIL", "control": r.target_control, "explanation": r.explanation,
                                          "timestamp": r.executed_at.isoformat(), "event_id": r.event_id} for r in results]},
            "red_team": red_team(db, incident_id),
            "recovery": incident.recovery or {}, "remaining_risks": remaining_risks(db, incident, actions, results), "final_status": status, "integrity_statement": STATEMENT,
            "event_chain": audit.as_records(events),
        }
        public = crypto.authority()[1]
        document = {"content": content, "integrity": {
            "algorithm": "Ed25519 over canonical JSON", "content_sha256": crypto.sha256(crypto.canonical(content)),
            "signature": crypto.authority_sign(content), "public_key": public, "key_fingerprint": crypto.fingerprint(public)}}
        report = Report(id=report_id, incident_id=incident_id, generated_at=generated, final_status=status, document=document)
        db.add(report)
    return report


def verify_document(document: dict) -> dict:
    """Validate an exported report. The key inside the file is never trusted on its own."""
    content, integrity = document.get("content"), document.get("integrity")
    checks = []
    if not isinstance(content, dict) or not isinstance(integrity, dict):
        return {"valid": False, "checks": [{"name": "Structure", "passed": False, "detail": "This is not a CHAINWARD recovery report."}]}
    ours = crypto.authority()[1]
    checks.append(("Signing key", integrity.get("public_key") == ours, "Signed by this control plane's key.", "The report names a different signing key."))
    checks.append(("Content hash", crypto.sha256(crypto.canonical(content)) == integrity.get("content_sha256"),
                   "Content matches its SHA-256 hash.", "Content has changed since it was hashed."))
    checks.append(("Ed25519 signature", crypto.authority_verify(str(integrity.get("signature")), content),
                   "Signature is valid for this content.", "Signature does not match this content."))
    chain = content.get("event_chain")
    try:
        ok, broken, reason = audit.verify_records(chain, chain[0]["prev_hash"])
    except (KeyError, IndexError, TypeError):
        ok, broken, reason = False, None, "The event chain is missing or malformed."
    checks.append(("Event chain", ok, f"{len(chain or [])} linked events are intact.", reason + (f" (event {broken})" if broken else "")))
    out = [{"name": n, "passed": bool(p), "detail": good if p else bad} for n, p, good, bad in checks]
    return {"valid": all(c["passed"] for c in out), "checks": out}


def tamper_drill(document: dict) -> dict:
    """Alter an in-memory copy and re-run validation. The stored report is not touched."""
    forged = copy.deepcopy(document)
    result = next((r for r in forged["content"]["verification"]["results"] if r["actual"] == "DENIED"), None)
    if result:
        result["actual"], change = "ALLOWED", f"Changed the recorded result of {result['id']} from DENIED to ALLOWED."
    else:
        forged["content"]["final_status"], change = "ALTERED", "Changed the final status."
    forged["content"]["event_chain"][0]["body"]["description"] += " (edited)"
    return {"change": change + " Edited the first event in the chain.", "result": verify_document(forged)}
