"""Run the whole response after one human approval, and stop at the first thing that is not as expected.

The order is fixed code, not a model's choice. Containment does not wait for a model: the investigator works alongside it,
and hands its findings to the red team once the containment has passed the fixed tests. Agents are never reinstated here,
because that is a person's judgement.
"""
import threading
import time
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit, cascade, config, crew, evidence, llm, verification
from .cascade import Conflict, get_incident, require_live
from .db import now, open_session, write_tx
from .models import ContainmentAction, CrewRun

KIND = "autopilot"


class Halt(Exception):
    """Something needs a person."""


def _latest(db: Session, incident_id: str, kind: str) -> CrewRun | None:
    return db.scalars(select(CrewRun).where(CrewRun.incident_id == incident_id, CrewRun.kind == kind).order_by(CrewRun.id.desc())).first()


def start(db: Session, incident_id: str, confirmation: str, actor: str) -> CrewRun:
    with write_tx(db):
        incident = get_incident(db, incident_id)
        require_live(db, incident, ("open", "planned"), "start autopilot")
        if confirmation != incident_id:
            raise Conflict("Confirmation does not match the incident ID.")
        last = _latest(db, incident_id, KIND)
        if last and last.state == "running":
            raise Conflict("Autopilot is already handling this incident.")
        run = CrewRun(incident_id=incident_id, kind=KIND, model="fixed rules", state="running", steps=[], result={}, started_at=now(), lease_until=now() + timedelta(seconds=config.LEASE_SECONDS * 5))
        db.add(run)
        audit.append(db, actor=actor, target=incident_id, action="autopilot.started", origin="operator", severity="notice", result="approved", phase="planning", incident_id=incident_id,
                     description=f"{actor} approved containment, testing and a signed report for {incident_id}")
        db.flush()
        run_id = run.id
    threading.Thread(target=_run, args=(db.info["store"], run_id, incident_id, actor), daemon=True, name=f"autopilot-{run_id}").start()
    return run


def stop(db: Session, incident_id: str, actor: str):
    """Hand control back. The stage in progress finishes, and nothing new begins."""
    with write_tx(db):
        run = _latest(db, incident_id, KIND)
        if not run or run.state != "running":
            raise Conflict("Autopilot is not running.")
        _finish(db, run, "stopped", f"{actor} took over.")


def _finish(db: Session, run: CrewRun, state: str, summary: str):
    run.state, run.result, run.finished_at = state, {"summary": summary}, now()
    audit.append(db, actor=KIND, target=run.incident_id, action="autopilot.finished", severity="notice" if state == "finished" else "warning", result=state, phase="recovery",
                 incident_id=run.incident_id, description=f"Autopilot {state}: {summary}")


def _note(db: Session, run_id: int, stage: str, text: str, began: float, done: bool = True):
    with write_tx(db):
        run = db.get(CrewRun, run_id)
        if run.state != "running":
            raise Halt("Stopped by a person.")
        run.lease_until = now() + timedelta(seconds=config.LEASE_SECONDS * 5)
        run.steps = [*run.steps, {"at": now().isoformat(), "action": {"stage": stage}, "observation": text, "latency_ms": int((time.perf_counter() - began) * 1000),
                                 **({} if done else {"incomplete": True})}]


def _await(db: Session, run_id: int, incident_id: str, kind: str) -> CrewRun | None:
    """Wait for a model-driven agent without holding a transaction open."""
    while True:
        db.rollback()
        work, own = _latest(db, incident_id, kind), db.get(CrewRun, run_id)
        if own.state != "running":
            raise Halt("Stopped by a person.")
        if work is None or work.state != "running":
            return work
        if work.lease_until < now():
            return None
        if own.lease_until - now() < timedelta(seconds=config.LEASE_SECONDS * 2):
            with write_tx(db):
                own.lease_until = now() + timedelta(seconds=config.LEASE_SECONDS * 5)
        time.sleep(0.3)


def _run(store: str, run_id: int, incident_id: str, actor: str):
    with open_session(store) as db:
        try:
            state, summary = _respond(db, run_id, incident_id, actor)
        except (Halt, Conflict) as exc:
            state, summary = "stopped", str(exc)
        except Exception as exc:  # noqa: BLE001 - it must always end in a recorded state
            state, summary = "failed", f"{exc or type(exc).__name__}"
        db.rollback()
        with write_tx(db):
            run = db.get(CrewRun, run_id)
            if run.state == "running":
                _finish(db, run, state, summary)


def _respond(db: Session, run_id: int, incident_id: str, actor: str) -> tuple[str, str]:
    who = f"{actor} (autopilot)"[:80]
    t = time.perf_counter()
    if get_incident(db, incident_id).state == "open":
        cascade.analyze(db, incident_id, who)
        cascade.build_plan(db, incident_id, who)
    i = get_incident(db, incident_id)
    _note(db, run_id, "Trace and assess", f"{len(i.analysis['entities']) - 1} agents may be affected, {len(i.analysis['resources'])} resources within reach.", t)
    if llm.available() and not _latest(db, incident_id, "investigator"):
        crew.start(db, incident_id, "investigator", KIND)

    t = time.perf_counter()
    i = cascade.execute(db, incident_id, incident_id, who)
    for _ in range(3):  # the approval covers the whole response, so it also covers agents reached while containment ran
        if i.state != "partial" or db.scalars(select(ContainmentAction.id).where(ContainmentAction.incident_id == incident_id, ContainmentAction.status == "failed")).first():
            break
        i = cascade.execute(db, incident_id, incident_id, who)
    if i.state != "executed":
        raise Halt("Some containment actions failed. Review them and retry.")
    _note(db, run_id, "Contain", "Every action succeeded.", t)

    t = time.perf_counter()
    i = verification.verify(db, incident_id, who)
    results = evidence.latest_results(db, incident_id)
    if i.state != "verified":
        raise Halt(f"{sum(not r.passed for r in results)} of {len(results)} tests failed. The containment needs a person.")
    _note(db, run_id, "Challenge", f"{len(results)} of {len(results)} fixed tests passed.", t)

    if why := llm.unavailable_because():
        _note(db, run_id, "AI investigator and red team", f"Skipped. {why} The fixed tests still stand.", time.perf_counter(), done=False)
    elif llm.configured():
        t = time.perf_counter()
        found = _await(db, run_id, incident_id, "investigator")
        _note(db, run_id, "Investigate", (found.result.get("summary") if found else None) or "The investigator did not finish. This does not affect containment.", t,
              done=bool(found) and found.state in ("finished", "unsupported"))
        t = time.perf_counter()
        try:
            crew.start(db, incident_id, "red_team", KIND)
            attack = _await(db, run_id, incident_id, "red_team")
        except Conflict:
            attack = None  # for example, every contained agent is external and holds its own key
        if attack and attack.state == "breach":
            raise Halt(attack.result["summary"])
        if attack and attack.state == "held":
            text = f"{attack.result['blocked']} of {attack.result['attempts']} different AI attempts blocked."
        else:
            text = "The AI red team did not finish. The fixed tests still stand."
        _note(db, run_id, "AI red team", text, t, done=bool(attack) and attack.state == "held")

    t = time.perf_counter()
    report = evidence.generate(db, incident_id, who)
    _note(db, run_id, "Prove", f"{report.id} signed: {report.final_status.lower()}.", t)
    return "finished", f"Contained, tested and signed as {report.id}. Bringing agents back is your decision."
