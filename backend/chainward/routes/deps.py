from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import accounts, workspaces

COOKIE = "chainward_session"


@dataclass(frozen=True)
class Caller:
    id: int
    name: str
    role: str
    workspace: str
    kind: str


def caller(request: Request) -> Caller:
    found = accounts.resolve(request.cookies.get(COOKIE))
    if not found:
        raise HTTPException(401, "Sign in to a workspace first.")
    account, ws = found
    return Caller(account.id, account.username, account.role, ws.id, ws.kind)


Signed = Annotated[Caller, Depends(caller)]


def same_site(request: Request):
    """The session cookie is SameSite=Strict. This header also forces a CORS preflight, so no other origin can submit a form here."""
    if request.headers.get("x-chainward") != "1":
        raise HTTPException(403, "The X-Chainward header is required.")


def workspace_db(who: Signed):
    db = workspaces.open_workspace(who.workspace)
    try:
        yield db
    finally:
        db.close()


Db = Annotated[Session, Depends(workspace_db)]


def _need(role: str):
    def check(who: Signed, _: Annotated[None, Depends(same_site)]) -> str:
        if accounts.RANK[who.role] < accounts.RANK[role]:
            raise HTTPException(403, f"This needs the {role} role. You are signed in as {who.role}.")
        return who.name
    return check


def reviewer(who: Signed) -> str:
    """For reading what only responders should see. Reads change nothing, so they need no header."""
    if accounts.RANK[who.role] < accounts.RANK["responder"]:
        raise HTTPException(403, f"This needs the responder role. You are signed in as {who.role}.")
    return who.name


Member = Annotated[str, Depends(_need("viewer"))]
Responder = Annotated[str, Depends(_need("responder"))]
Reviewer = Annotated[str, Depends(reviewer)]
Admin = Annotated[str, Depends(_need("admin"))]
