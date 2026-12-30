import asyncio

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy import text

from .. import config, crypto, llm, schemas as s, views
from ..authorization import CONTROLS
from ..db import CONTROL, POSTGRES, now, open_session
from ..detection import RULES
from ..models import Revision
from .deps import Db, Signed

router = APIRouter(prefix="/api", tags=["registry"])


CLOCK_TOLERANCE = 2.0


@router.get("/health", response_model=s.Health)
def health():
    try:
        with open_session(CONTROL) as db:
            sent = now()
            theirs = db.scalar(text("SELECT now()")) if db.get_bind().dialect.name == "postgresql" else (db.execute(text("SELECT 1")), sent)[1]
        # Tracing orders events by time. Several servers share one database, so each compares its clock with that one.
        drift = max((sent - theirs).total_seconds(), (theirs - now()).total_seconds(), 0.0)
        database = "ok" if drift <= CLOCK_TOLERANCE else f"clock differs by {drift:.0f} s"
    except Exception:  # noqa: BLE001 - health must answer even when the database does not
        database = "unavailable"
    probe = {"probe": now().isoformat()}
    key = "ok" if crypto.authority_verify(crypto.authority_sign(probe), probe) else "failed"
    return s.Health(status="ok" if database == key == "ok" else "degraded", database=database, signing_key=key,
                    environment=config.ENVIRONMENT, server_time=now())


@router.get("/overview", response_model=s.Overview)
def overview(db: Db):
    return views.overview(db)


@router.get("/agents", response_model=list[s.AgentOut])
def agents(db: Db):
    return views.agents(db)


@router.get("/agents/{agent_id}", response_model=s.AgentDetail)
def agent(agent_id: str, db: Db):
    found = views.agent_detail(db, agent_id)
    if not found:
        raise HTTPException(404, f"Agent {agent_id} does not exist.")
    return found


@router.get("/delegations", response_model=list[s.DelegationOut])
def delegations(db: Db):
    return views.delegations(db)


@router.get("/settings", response_model=s.SettingsOut)
def settings(_: Signed):
    public = crypto.authority()[1]
    return s.SettingsOut(environment=config.ENVIRONMENT, database="postgresql" if POSTGRES else "sqlite", public_key=public, key_fingerprint=crypto.fingerprint(public),
                         step_delay_ms=config.STEP_DELAY_MS, grant_ttl_seconds=config.GRANT_TTL_SECONDS,
                         correlation_window_minutes=config.CORRELATION_WINDOW_MINUTES, lease_seconds=config.LEASE_SECONDS,
                         model=config.LLM_MODEL if llm.configured() else None,
                         controls=CONTROLS, rules=RULES)


@router.get("/stream")
async def stream(request: Request, who: Signed):
    """Server-sent events carrying the workspace's revision; clients refetch when it moves.

    The number lives in the database, so a change made through any server instance reaches every open page.
    """
    def revision() -> int:
        with open_session(who.workspace) as db:
            return db.get(Revision, 1).value

    async def feed():
        seen = None
        for tick in range(1500):  # about ten minutes; the browser then reconnects, which also re-checks the session
            if await request.is_disconnected():
                return
            try:
                value = await run_in_threadpool(revision)
            except Exception:  # noqa: BLE001 - the workspace may have expired
                return
            if value != seen:
                seen = value
                yield f"data: {seen}\n\n"
            elif tick % 40 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.4)
    return StreamingResponse(feed(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})
