"""Sign-in, workspaces, members and the endpoints external agents use."""
from pathlib import Path
from typing import Literal
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy import select

from .. import accounts, audit, config, gateway, identity, schemas as s, views, workspaces
from ..authorization import RENEW
from ..db import WORKSPACE_ID, now, write_tx
from ..models import Agent, Enrolment
from .deps import COOKIE, Admin, Db, Signed, same_site

router = APIRouter(prefix="/api")
SameSite = Annotated[None, Depends(same_site)]


def _session(request: Request, response: Response, token: str):
    https = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip() == "https"
    response.set_cookie(COOKIE, token, max_age=config.SESSION_HOURS * 3600, httponly=True, samesite="strict", secure=https, path="/")


def _me(name: str, role: str, workspace: str, kind: str) -> s.Me:
    return s.Me(username=name, role=role, workspace=workspace, workspace_kind=kind, demo_idle_hours=config.DEMO_IDLE_HOURS, roles=accounts.ROLES)


@router.post("/auth/demo", response_model=s.Me, tags=["access"])
def demo(request: Request, response: Response, _: SameSite):
    account, token = workspaces.create("Demo operator", None)
    _session(request, response, token)
    return _me(account.username, account.role, account.workspace_id, "demo")


@router.post("/auth/workspaces", response_model=s.Me, tags=["access"])
def create_workspace(body: s.NewWorkspace, request: Request, response: Response, _: SameSite):
    account, token = workspaces.create(body.username, body.password)
    _session(request, response, token)
    return _me(account.username, account.role, account.workspace_id, "team")


@router.post("/auth/login", response_model=s.Me, tags=["access"])
def login(body: s.LoginIn, request: Request, response: Response, _: SameSite):
    account, token = accounts.login(body.workspace, body.username, body.password)
    db = workspaces.open_workspace(account.workspace_id)
    try:
        with write_tx(db):
            audit.append(db, actor=account.username, target=f"WS-{account.workspace_id}", action="session.opened", origin="operator", result="succeeded",
                         description=f"{account.username} signed in as {account.role}")
    finally:
        db.close()
    _session(request, response, token)
    _, ws = accounts.resolve(token)
    return _me(account.username, account.role, ws.id, ws.kind)


@router.post("/auth/logout", status_code=204, tags=["access"])
def logout(request: Request, response: Response, _: SameSite):
    accounts.logout(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")


@router.get("/auth/me", response_model=s.Me | None, tags=["access"])
def me(request: Request):
    """Null when nobody is signed in, which is a normal state for this page rather than an error."""
    found = accounts.resolve(request.cookies.get(COOKIE))
    return _me(found[0].username, found[0].role, found[1].id, found[1].kind) if found else None


@router.post("/workspace/delete", status_code=204, tags=["access"])
def delete_workspace(body: s.DeleteWorkspace, who: Signed, _: Admin, response: Response):
    if body.confirmation != who.workspace:
        raise HTTPException(409, "Confirmation does not match the workspace ID.")
    workspaces.delete(who.workspace)
    response.delete_cookie(COOKIE, path="/")


@router.get("/members", response_model=list[s.MemberOut], tags=["access"])
def members(who: Signed):
    return accounts.members(who.workspace)


@router.post("/members", response_model=s.MemberOut, tags=["access"])
def add_member(body: s.MemberIn, db: Db, who: Signed, admin: Admin):
    account = accounts.add_member(who.workspace, body.username, body.role, body.password)
    with write_tx(db):
        audit.append(db, actor=admin, target=account.username, action="member.added", origin="operator", severity="notice", result="succeeded", new_state=account.role,
                     description=f"{admin} added {account.username} as {account.role}")
    return account


@router.patch("/members/{member_id}", response_model=s.MemberOut, tags=["access"])
def change_member(member_id: int, body: s.MemberUpdate, db: Db, who: Signed, admin: Admin):
    account = accounts.change_member(who.workspace, member_id, body.role, body.active)
    with write_tx(db):
        audit.append(db, actor=admin, target=account.username, action="member.changed", origin="operator", severity="notice", result="succeeded",
                     new_state=account.role if account.active else "removed",
                     description=f"{admin} {'set the role of' if account.active else 'removed'} {account.username}{f' to {account.role}' if account.active else ''}")
    return account


# ------------------------------------------------------------------ external agents

@router.get("/enrolments", response_model=list[s.EnrolmentOut], tags=["agents"])
def enrolments(db: Db):
    return db.scalars(select(Enrolment).where(Enrolment.used.is_(False), Enrolment.expires_at > now()).order_by(Enrolment.expires_at)).all()


@router.post("/enrolments", response_model=s.InvitationOut, tags=["agents"])
def invite(body: s.InviteIn, db: Db, who: Signed, admin: Admin):
    agent_id, token = identity.invite(db, **body.model_dump(), actor=admin)
    return s.InvitationOut(workspace=who.workspace, agent_id=agent_id, token=token)


@router.post("/agents/{agent_id}/reinvite", response_model=s.InvitationOut, tags=["agents"])
def reinvite(agent_id: str, db: Db, who: Signed, admin: Admin):
    return s.InvitationOut(workspace=who.workspace, agent_id=agent_id, token=identity.reinvite_outside_incident(db, agent_id, admin))


def _open_for_agent(workspace) -> object:
    if not isinstance(workspace, str) or not WORKSPACE_ID.fullmatch(workspace) or not accounts.exists(workspace):
        raise HTTPException(404, "No such workspace.")
    return workspaces.open_workspace(workspace)


@router.get("/sdk/{name}", tags=["gateway"])
def sdk(name: Literal["chainward_agent.py", "chainward_mcp.py"]):
    """The agent-side client and the MCP adapter. They hold no secrets, so they are public."""
    return FileResponse(Path(__file__).resolve().parents[2] / "sdk" / name, media_type="text/x-python", filename=name)


@router.post("/enrol", response_model=s.EnrolOut, tags=["gateway"])
def enrol(body: s.EnrolIn):
    """An invited agent registers its own public key. The private key never leaves it."""
    db = _open_for_agent(body.workspace)
    try:
        agent, cred = identity.enrol(db, body.token, body.public_key, body.proof)
        return s.EnrolOut(workspace=body.workspace, agent_id=agent.id, credential=views.credential(cred))
    finally:
        db.close()


def _validate(r: dict):
    strings = ("agent_id", "credential_id", "operation", "resource_id", "nonce", "issued_at", "child_id", "task")
    if any(not isinstance(r.get(k), (str, type(None))) or len(r.get(k) or "") > 200 for k in strings):
        raise HTTPException(422, "Request fields must be strings of at most 200 characters.")
    if len(r.get("nonce") or "") > 64:
        raise HTTPException(422, "nonce must be at most 64 characters.")
    scopes = r.get("scopes") or []
    if not isinstance(scopes, list) or len(scopes) > 50 or any(not isinstance(x, str) or len(x) > 64 for x in scopes):
        raise HTTPException(422, "scopes must be a list of up to 50 short strings.")
    if any(not isinstance(r.get(k, 0), int) or isinstance(r.get(k, 0), bool) or abs(r.get(k, 0)) > 10_000_000 for k in ("records", "ttl_hours")):
        raise HTTPException(422, "records and ttl_hours must be integers within range.")
    payload = r.get("payload")
    if payload is not None and (not isinstance(payload, dict) or set(payload) - {"text"} or not isinstance(payload.get("text"), str) or len(payload["text"]) > 4000):
        raise HTTPException(422, 'payload must be {"text": up to 4000 characters}.')
    if set(r) - {*strings, "workspace", "scopes", "records", "ttl_hours", "payload"}:
        raise HTTPException(422, "The request has unknown fields.")


@router.post("/gateway/execute", response_model=s.GatewayOut, tags=["gateway"])
def gateway_execute(payload: s.GatewayIn):
    """Agent-facing enforcement point. Authenticated by the request signature, not by a session."""
    _validate(payload.request)
    db = _open_for_agent(payload.request.get("workspace"))
    try:
        if payload.request.get("operation") == RENEW:
            decision, cred = identity.renew(db, payload.request, payload.signature)
            return s.GatewayOut(**decision.as_dict(), credential=views.credential(cred))
        # Lets a caller distinguish "unknown agent" without writing an event per guess.
        if db.get(Agent, payload.request.get("agent_id") or "") is None:
            raise HTTPException(404, "No such agent is registered.")
        with write_tx(db):
            decision, event = gateway.execute(db, payload.request, payload.signature)
            event_id = event.event_id
        return s.GatewayOut(**decision.as_dict(), event_id=event_id, data=decision.data)
    finally:
        db.close()
