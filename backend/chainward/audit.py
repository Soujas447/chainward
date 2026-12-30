"""Append-only, hash-chained audit log with a signed head."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import crypto
from .db import now
from .models import AuditEvent, ChainHead, Run

GENESIS = "0" * 64


def current_run(db: Session) -> Run:
    return db.scalars(select(Run).where(Run.archived_at.is_(None)).order_by(Run.id.desc())).first()


def event_body(e: AuditEvent) -> dict:
    """Every field that the hash covers."""
    return {
        "seq": e.seq, "event_id": e.event_id, "run_id": e.run_id, "timestamp": e.timestamp.isoformat(),
        "actor": e.actor, "target": e.target, "action": e.action, "description": e.description,
        "severity": e.severity, "phase": e.phase, "origin": e.origin,
        "previous_state": e.previous_state, "new_state": e.new_state, "decision": e.decision,
        "result": e.result, "incident_id": e.incident_id, "details": e.details,
    }


def chain_hash(prev_hash: str, body: dict) -> str:
    return crypto.sha256(prev_hash.encode() + crypto.canonical(body))


def head_body(db: Session, seq: int, digest: str) -> dict:
    """Names the workspace, so a head cannot be moved to another log."""
    return {"workspace": db.info["store"], "seq": seq, "hash": digest}


def append(db: Session, *, actor: str, target: str, action: str, description: str, result: str,
           severity: str = "info", phase: str = "normal", origin: str = "system",
           previous_state: str | None = None, new_state: str | None = None, decision: str | None = None,
           incident_id: str | None = None, details: dict | None = None) -> AuditEvent:
    """Must be called inside write_tx, which serialises sequence allocation."""
    head = db.get(ChainHead, 1)
    seq = head.seq + 1 if head else 1
    event = AuditEvent(
        seq=seq, event_id=f"EVT-{seq:06d}", run_id=current_run(db).id, timestamp=now(), actor=actor, target=target,
        action=action, description=description, severity=severity, phase=phase, origin=origin,
        previous_state=previous_state, new_state=new_state, decision=decision, result=result,
        incident_id=incident_id, details=details or {}, prev_hash=head.hash if head else GENESIS, hash="")
    event.hash = chain_hash(event.prev_hash, event_body(event))
    db.add(event)
    signature = crypto.authority_sign(head_body(db, seq, event.hash))
    if head:
        head.seq, head.hash, head.signature = seq, event.hash, signature
    else:
        db.add(ChainHead(id=1, seq=seq, hash=event.hash, signature=signature))
    db.flush()
    return event


def verify_records(records: list[dict], expected_prev: str = GENESIS) -> tuple[bool, int | None, str]:
    """Check a contiguous list of {body, prev_hash, hash}. Returns (valid, first broken seq, reason)."""
    prev, prev_seq = expected_prev, None
    for r in records:
        seq = r["body"]["seq"]
        if prev_seq is not None and seq != prev_seq + 1:
            return False, seq, f"Sequence gap: expected {prev_seq + 1}, found {seq}."
        if r["prev_hash"] != prev:
            return False, seq, "Link to the previous event does not match."
        if chain_hash(prev, r["body"]) != r["hash"]:
            return False, seq, "Event content does not match its recorded hash."
        prev, prev_seq = r["hash"], seq
    return True, None, "Every event matches its hash and links to its predecessor."


def as_records(events) -> list[dict]:
    return [{"body": event_body(e), "prev_hash": e.prev_hash, "hash": e.hash} for e in events]


def verify_chain(db: Session) -> dict:
    events = db.scalars(select(AuditEvent).order_by(AuditEvent.seq)).all()
    head = db.get(ChainHead, 1)
    valid, broken, reason = verify_records(as_records(events))
    head_signed = bool(head and crypto.authority_verify(head.signature, head_body(db, head.seq, head.hash)))
    head_matches = bool(head and events and events[-1].seq == head.seq and events[-1].hash == head.hash)
    if valid and events and events[0].seq != 1:
        valid, broken, reason = False, events[0].seq, "The beginning of the log is missing."
    if valid and not head_signed:
        valid, reason = False, "The chain head signature is not valid."
    elif valid and not head_matches:
        valid, reason = False, "The newest event does not match the signed head; events may have been removed."
    return {"valid": valid, "events_checked": len(events), "broken_at": broken, "reason": reason,
            "head_seq": head.seq if head else 0, "head_hash": head.hash if head else GENESIS,
            "head_signature_valid": head_signed, "checked_at": now()}


def checkpoint(db: Session) -> dict:
    """A signed statement of where the log stands now, for someone else to keep.

    The hash chain exposes edits by anyone without the signing key. A checkpoint held elsewhere also exposes a
    log that was rewritten and re-signed WITH the key, because the rewritten event can no longer have this hash.
    """
    head = db.get(ChainHead, 1)
    body = {"schema": "chainward.checkpoint/1", "workspace": db.info["store"], "seq": head.seq, "hash": head.hash, "issued_at": now().isoformat()}
    return {"checkpoint": body, "signature": crypto.authority_sign(body), "public_key": crypto.authority()[1]}


def check_checkpoint(db: Session, document: dict) -> dict:
    body = document.get("checkpoint")
    if not isinstance(body, dict) or body.get("schema") != "chainward.checkpoint/1" or not isinstance(body.get("seq"), int):
        return {"valid": False, "checks": [{"name": "Structure", "passed": False, "detail": "This is not a CHAINWARD checkpoint."}]}
    signed = crypto.authority_verify(str(document.get("signature")), body)
    ours = body.get("workspace") == db.info["store"]
    event = db.get(AuditEvent, body["seq"]) if signed and ours and 0 < body["seq"] < 2 ** 31 else None
    same, chain = bool(event and event.hash == body.get("hash")), verify_chain(db)
    checks = [("Checkpoint signature", signed, "Issued by this control plane.", "Not signed by this control plane, or altered since."),
              ("Workspace", ours, "Taken from this workspace.", "Taken from another workspace."),
              ("History", same, f"Event {body['seq']} still has the hash recorded in the checkpoint.",
               f"Event {body['seq']} is missing or different. The log was rewritten after this checkpoint was taken." if signed and ours
               else "Not compared, because the checkpoint itself cannot be trusted."),
              ("Current chain", chain["valid"], chain["reason"], chain["reason"])]
    out = [{"name": n, "passed": bool(p), "detail": good if p else bad} for n, p, good, bad in checks]
    return {"valid": all(c["passed"] for c in out), "checks": out}


def count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(AuditEvent)) or 0
