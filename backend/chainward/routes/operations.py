from fastapi import APIRouter
from sqlalchemy import select

from .. import audit, autopilot, cascade, config, crew, detection, evidence, llm, missions, recovery, schemas as s, seed, simulation, verification, views
from ..db import write_tx
from ..models import Incident
from .deps import Admin, Db, Responder, Reviewer

router = APIRouter(prefix="/api")


@router.get("/incidents", response_model=list[s.IncidentSummary], tags=["incidents"])
def incidents(db: Db):
    return views.incidents(db)


@router.post("/incidents", response_model=s.IncidentDetail, status_code=201, tags=["incidents"])
def report_agent(body: s.ReportIn, db: Db, who: Responder):
    """Open an incident by hand, for a compromise the rules cannot see."""
    return views.incident_detail(db, detection.report(db, body.agent_id, body.reason.strip(), body.minutes_back, who))


@router.get("/incidents/{incident_id}", response_model=s.IncidentDetail, tags=["incidents"])
@router.get("/cascade/incidents/{incident_id}", response_model=s.IncidentDetail, tags=["cascade"])
def incident(incident_id: str, db: Db):
    return views.incident_detail(db, cascade.get_incident(db, incident_id))


@router.post("/simulation/attack", response_model=s.IncidentDetail, tags=["simulation"])
def attack(db: Db, who: Responder):
    found = simulation.run_attack(db, who)
    crew.start_automatically(db, found.id)
    return views.incident_detail(db, found)


@router.post("/simulation/reset", response_model=s.Overview, tags=["simulation"])
def reset(db: Db, who: Responder):
    with write_tx(db):
        run = audit.current_run(db)
        busy = db.scalars(select(Incident).where(Incident.run_id == run.id, Incident.state.in_(("executing", "verifying")))).first()
        if run.attack_state == "running" or busy:
            raise cascade.Conflict("An operation is still running. Reset once it has finished.")
        seed.reset(db, who)
    return views.overview(db)


@router.post("/cascade/analyze", response_model=s.IncidentDetail, tags=["cascade"])
def analyze(body: s.AnalyzeIn, db: Db, who: Responder):
    return views.incident_detail(db, cascade.analyze(db, body.incident_id, who, body.minutes_back))


@router.post("/cascade/plan", response_model=s.IncidentDetail, tags=["cascade"])
def plan(body: s.IncidentRef, db: Db, who: Responder):
    return views.incident_detail(db, cascade.build_plan(db, body.incident_id, who))


@router.post("/cascade/execute", response_model=s.IncidentDetail, tags=["cascade"])
def execute(body: s.ExecuteIn, db: Db, who: Responder):
    return views.incident_detail(db, cascade.execute(db, body.incident_id, body.confirmation, who, frozenset(body.fail_actions)))


@router.post("/cascade/verify", response_model=s.IncidentDetail, tags=["cascade"])
def verify(body: s.IncidentRef, db: Db, who: Responder):
    return views.incident_detail(db, verification.verify(db, body.incident_id, who))


@router.post("/cascade/incidents/{incident_id}/report", response_model=s.ReportSummary, tags=["cascade"])
def report(incident_id: str, db: Db, who: Responder):
    return evidence.generate(db, incident_id, who)


@router.post("/cascade/incidents/{incident_id}/crew", response_model=s.IncidentDetail, status_code=202, tags=["cascade"])
def start_crew(incident_id: str, body: s.CrewIn, db: Db, who: Responder):
    crew.start(db, incident_id, body.kind, who)
    return views.incident_detail(db, cascade.get_incident(db, incident_id))


@router.post("/cascade/incidents/{incident_id}/autopilot", response_model=s.IncidentDetail, status_code=202, tags=["cascade"])
def start_autopilot(incident_id: str, body: s.AutopilotIn, db: Db, who: Responder):
    """One approval for containment, testing and the report. Reinstatement still needs an administrator."""
    autopilot.start(db, incident_id, body.confirmation, who)
    return views.incident_detail(db, cascade.get_incident(db, incident_id))


@router.delete("/cascade/incidents/{incident_id}/autopilot", response_model=s.IncidentDetail, tags=["cascade"])
def stop_autopilot(incident_id: str, db: Db, who: Responder):
    autopilot.stop(db, incident_id, who)
    return views.incident_detail(db, cascade.get_incident(db, incident_id))


@router.post("/cascade/reinstate", response_model=s.ReinstateOut, tags=["cascade"])
def reinstate(body: s.ReinstateIn, db: Db, who: Admin):
    incident, tokens = recovery.reinstate(db, body.incident_id, body.agents, body.reason.strip(), body.reissue_delegations, who)
    return s.ReinstateOut(incident=views.incident_detail(db, incident), invitations=tokens)


@router.post("/cascade/release-data", response_model=s.IncidentDetail, tags=["cascade"])
def release_data(body: s.ReleaseIn, db: Db, who: Admin):
    return views.incident_detail(db, recovery.release_data(db, body.incident_id, body.reason.strip(), who, body.records))


@router.get("/cascade/incidents/{incident_id}/withheld", response_model=list[s.WithheldRow], tags=["cascade"])
def withheld(incident_id: str, db: Db, who: Reviewer):
    """The withheld rows, so they can be read before they are released. The first 200."""
    return recovery.withheld_rows(db, incident_id)


@router.get("/missions", response_model=s.MissionPage, tags=["missions"])
def list_missions(db: Db):
    return s.MissionPage(model=config.LLM_MODEL if llm.available() else None, unavailable_because=llm.unavailable_because(), default_goal=missions.DEFAULT_GOAL,
                         planted_instruction=missions.PLANTED, missions=views.missions(db))


@router.post("/missions", response_model=s.MissionPage, status_code=202, tags=["missions"])
def start_mission(body: s.MissionIn, db: Db, who: Responder):
    missions.start(db, body.goal.strip(), body.poisoned, who, body.hijacked)
    return list_missions(db)
