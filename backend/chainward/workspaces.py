"""Open a workspace: migrate it on first use in this process, seed it, and notice interrupted work."""
import threading

from . import accounts, cascade, crew, migrate, missions, seed
from .db import CONTROL, drop_store, open_session, write_tx
from .models import Revision

_ready: set[str] = set()
_lock = threading.Lock()


def prepare(store: str):
    if store in _ready:
        return
    with _lock:
        if store in _ready:
            return
        migrate.upgrade(store)
        if store != CONTROL:
            with open_session(store) as db:
                with write_tx(db):
                    if db.get(Revision, 1) is None:
                        db.add(Revision(id=1, value=0))
                        db.flush()
                        seed.ensure_seeded(db)
        _ready.add(store)


def open_workspace(store: str):
    prepare(store)
    db = open_session(store)
    try:
        if cascade.has_interrupted(db) or missions.has_interrupted(db) or crew.has_interrupted(db):
            cascade.recover_interrupted(db)
            missions.recover_interrupted(db)
            crew.recover_interrupted(db)
        return db
    except BaseException:
        db.close()
        raise


def delete(store: str):
    """Remove the accounts first, so nobody can open the workspace while its data goes."""
    accounts.forget_workspace(store)
    drop_store(store)
    _ready.discard(store)


def create(username: str, password: str | None):
    account, token = accounts.create_workspace(username, password)
    try:
        prepare(account.workspace_id)
    except BaseException:
        accounts.forget_workspace(account.workspace_id)
        drop_store(account.workspace_id)
        raise
    return account, token
