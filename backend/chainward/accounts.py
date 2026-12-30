"""Workspaces, accounts, roles and sessions."""
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta

from sqlalchemy import ForeignKey, Integer, String, UniqueConstraint, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from . import config
from .db import CONTROL, ControlBase, UTCDateTime, drop_store, now, open_session, write_tx

ROLES = {
    "viewer": "Reads everything. Changes nothing.",
    "responder": "Runs simulations, containment, verification and reports.",
    "admin": "Everything a responder can do, plus policies, reinstatement, agent enrolment and members.",
}
RANK = {r: i for i, r in enumerate(ROLES)}
USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{1,38}[A-Za-z0-9]")
RESERVED = {"cascade", "detection-engine", "policy-engine", "identity-service", "delegation-service", "attack-simulator", "system", "autopilot", "investigator", "red_team"}
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Workspace(ControlBase):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(10), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))  # demo | team
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class Account(ControlBase):
    __tablename__ = "accounts"
    __table_args__ = (UniqueConstraint("workspace_id", "username_key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(40))
    username_key: Mapped[str] = mapped_column(String(40))
    role: Mapped[str] = mapped_column(String(12))
    password: Mapped[str | None] = mapped_column(String(200), nullable=True)
    active: Mapped[bool] = mapped_column(default=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class LoginSession(ControlBase):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def check_password(password: str, stored: str | None) -> bool:
    # Hash even when there is nothing to compare, so timing does not reveal which accounts exist.
    salt, digest = (stored or "00" * 16 + ":" + "00" * 64).split(":")
    given = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()
    return hmac.compare_digest(given, digest) and stored is not None


def _username(value: str) -> str:
    value = value.strip()
    if not USERNAME.fullmatch(value) or value.lower() in RESERVED or re.fullmatch(r"[ax]\d+", value.lower()):
        raise Refused(422, "Use a name of 3 to 40 letters, digits, spaces, dots, dashes or underscores.")
    return value


def _password(value: str) -> str:
    if not 10 <= len(value) <= 200:
        raise Refused(422, "Use a password of at least 10 characters.")
    return hash_password(value)


def _start(db: Session, account: Account) -> str:
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=hashlib.sha256(token.encode()).hexdigest(), account_id=account.id,
                        expires_at=now() + timedelta(hours=config.SESSION_HOURS)))
    return token


def create_workspace(username: str, password: str | None) -> tuple[Account, str]:
    """A password makes a team workspace that is kept. Without one it is a demo, deleted once idle."""
    username, hashed = _username(username), _password(password) if password else None
    expire_demos()
    with open_session(CONTROL) as db:
        db.expire_on_commit = False
        with write_tx(db):
            total = db.scalar(select(func.count()).select_from(Workspace).where(Workspace.kind == ("team" if password else "demo")))
            if total >= config.MAX_DEMO_WORKSPACES:
                raise Refused(503, "This installation has no free workspace at the moment. Try again later.")
            ws = Workspace(id="".join(secrets.choice(ALPHABET) for _ in range(10)), kind="team" if password else "demo",
                           created_at=now(), last_used_at=now())
            db.add(ws)
            db.flush()
            account = Account(workspace_id=ws.id, username=username, username_key=username.lower(), role="admin", password=hashed)
            db.add(account)
            db.flush()
            token = _start(db, account)
        return account, token


def login(workspace_id: str, username: str, password: str) -> tuple[Account, str]:
    wrong = Refused(401, "Workspace, name or password is not correct.")
    with open_session(CONTROL) as db:
        db.expire_on_commit = False
        ok = False
        with write_tx(db):
            account = db.scalars(select(Account).where(Account.workspace_id == workspace_id.strip().lower(),
                                                       Account.username_key == username.strip().lower())).first()
            if account and account.locked_until and account.locked_until > now():
                raise Refused(429, "Too many attempts. Wait a minute and try again.")
            ok = check_password(password, account.password if account else None) and account.active
            if ok:
                account.failures, account.locked_until = 0, None
                token = _start(db, account)
            elif account:
                account.failures += 1
                if account.failures >= 5:
                    account.failures, account.locked_until = 0, now() + timedelta(minutes=1)
        if not ok:
            raise wrong
        return account, token


def resolve(token: str | None) -> tuple[Account, Workspace] | None:
    if not token:
        return None
    with open_session(CONTROL) as db:
        db.expire_on_commit = False
        row = db.execute(select(LoginSession, Account, Workspace).join(Account, Account.id == LoginSession.account_id)
                         .join(Workspace, Workspace.id == Account.workspace_id)
                         .where(LoginSession.token_hash == hashlib.sha256(token.encode()).hexdigest())).first()
        if not row or row[0].expires_at <= now() or not row[1].active:
            return None
        _, account, ws = row
        db.expunge_all()  # the write below starts a new transaction, which would expire these rows
        if ws.last_used_at < now() - timedelta(minutes=5):
            with write_tx(db):
                db.get(Workspace, ws.id).last_used_at = now()
        return account, ws


def logout(token: str | None):
    with open_session(CONTROL) as db, write_tx(db):
        row = db.get(LoginSession, hashlib.sha256((token or "").encode()).hexdigest())
        if row:
            db.delete(row)


def members(workspace_id: str) -> list[Account]:
    with open_session(CONTROL) as db:
        return list(db.scalars(select(Account).where(Account.workspace_id == workspace_id).order_by(Account.id)))


def add_member(workspace_id: str, username: str, role: str, password: str) -> Account:
    username, hashed = _username(username), _password(password)
    with open_session(CONTROL) as db:
        db.expire_on_commit = False
        with write_tx(db):
            if db.scalars(select(Account).where(Account.workspace_id == workspace_id, Account.username_key == username.lower())).first():
                raise Refused(409, f"{username} is already a member.")
            account = Account(workspace_id=workspace_id, username=username, username_key=username.lower(), role=role, password=hashed)
            db.add(account)
        return account


def change_member(workspace_id: str, member_id: int, role: str | None, active: bool | None) -> Account:
    with open_session(CONTROL) as db:
        db.expire_on_commit = False
        with write_tx(db):
            account = db.get(Account, member_id)
            if not account or account.workspace_id != workspace_id:
                raise Refused(404, "No such member.")
            account.role = role or account.role
            account.active = account.active if active is None else active
            db.flush()
            admins = db.scalar(select(func.count()).select_from(Account).where(
                Account.workspace_id == workspace_id, Account.role == "admin", Account.active))
            if not admins:
                raise Refused(409, "A workspace needs at least one active admin.")
            if not account.active:
                for s in db.scalars(select(LoginSession).where(LoginSession.account_id == account.id)):
                    db.delete(s)
        return account


def exists(workspace_id: str) -> bool:
    with open_session(CONTROL) as db:
        return db.get(Workspace, workspace_id) is not None


def forget_workspace(workspace_id: str):
    with open_session(CONTROL) as db, write_tx(db):
        db.delete(db.get(Workspace, workspace_id))


def expire_demos():
    with open_session(CONTROL) as db:
        demos = db.scalar(select(func.count()).select_from(Workspace).where(Workspace.kind == "demo"))
        # When the installation is full, demos nobody has touched for an hour make room.
        cutoff = now() - timedelta(hours=1 if demos >= config.MAX_DEMO_WORKSPACES else config.DEMO_IDLE_HOURS)
        stale = list(db.scalars(select(Workspace.id).where(Workspace.kind == "demo", Workspace.last_used_at < cutoff)))
        if stale:
            with write_tx(db):
                for ws in stale:
                    row = db.get(Workspace, ws)
                    if row and row.kind == "demo" and row.last_used_at < cutoff:
                        db.delete(row)
    for ws in stale:
        drop_store(ws)
