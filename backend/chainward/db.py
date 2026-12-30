"""Storage: one isolated store per workspace, plus a small control store for accounts.

A workspace is a PostgreSQL schema or a SQLite file. Isolation is structural: a session can only see
its own workspace, so no query can forget a tenant filter.
"""
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import DateTime, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session
from sqlalchemy.types import TypeDecorator

from . import config

CONTROL = "control"
WORKSPACE_ID = re.compile(r"[a-z0-9]{10}")


class Base(DeclarativeBase):
    """Tables that exist once per workspace."""


class ControlBase(DeclarativeBase):
    """Tables that exist once per installation."""


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC on every backend (SQLite drops tzinfo on its own)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


def now() -> datetime:
    return datetime.now(timezone.utc)


POSTGRES = bool(config.DATABASE_URL)
_guard = threading.Lock()
_engines: OrderedDict[str, object] = OrderedDict()
_locks: dict[str, threading.RLock] = {}


def _check(store: str) -> str:
    if store != CONTROL and not WORKSPACE_ID.fullmatch(store):
        raise ValueError("Invalid workspace ID.")
    return store


def schema_name(store: str) -> str:
    return CONTROL if _check(store) == CONTROL else f"ws_{store}"


def sqlite_path(store: str):
    return config.VAR_DIR / ("control.db" if _check(store) == CONTROL else f"workspaces/{store}.db")


def _use_wal(conn):
    """SQLite does not wait for a lock when it changes the journal mode, so two processes opening a new file can collide."""
    for wait in [0.05] * 200:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) and "busy" not in str(exc):
                raise
            time.sleep(wait)
    conn.execute("PRAGMA journal_mode=WAL")


def engine_for(store: str):
    key = "postgres" if POSTGRES else _check(store)
    with _guard:
        if key in _engines:
            _engines.move_to_end(key)
            return _engines[key]
        if POSTGRES:
            engine = create_engine(config.DATABASE_URL, pool_pre_ping=True, pool_size=10, max_overflow=20)
        else:
            path = sqlite_path(store)
            path.parent.mkdir(parents=True, exist_ok=True)
            engine = create_engine(f"sqlite:///{path.as_posix()}", connect_args={"check_same_thread": False, "timeout": 20})

            @event.listens_for(engine, "connect")
            def _pragmas(conn, _):
                conn.isolation_level = None  # transactions are opened explicitly in _begin
                _use_wal(conn)
                conn.execute("PRAGMA foreign_keys=ON")
        _engines[key] = engine
        while len(_engines) > 64:
            _engines.popitem(last=False)[1].dispose()
        return engine


@event.listens_for(Session, "after_begin")
def _begin(session, _transaction, connection):
    store = session.info.get("store")
    if store is None:
        return
    if POSTGRES:
        if store != CONTROL and not session.info.get("writing"):
            # One answer describes one moment, as it already does on SQLite. Writers are serialised by a lock and need the latest rows.
            connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        # SET LOCAL ends with the transaction, so a pooled connection can never carry it to another workspace.
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema_name(store)}"')
    else:
        connection.exec_driver_sql("BEGIN IMMEDIATE" if session.info.get("writing") else "BEGIN")


def open_session(store: str) -> Session:
    return Session(engine_for(store), info={"store": _check(store)})


@contextmanager
def write_tx(db: Session):
    """Serialise writers of one workspace across threads and across server instances.

    Drops any stale read snapshot first, then commits or rolls back as one unit.
    """
    store = db.info["store"]
    with _guard:
        lock = _locks.setdefault(store, threading.RLock())
    with lock:
        db.rollback()
        db.info["writing"] = True
        try:
            if POSTGRES:
                db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"chainward:{store}"})
            yield db
            if store != CONTROL:
                # Read by the event stream of every instance to know that something changed.
                db.execute(text("UPDATE revision SET value = value + 1 WHERE id = 1"))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.info["writing"] = False


def drop_store(store: str):
    if _check(store) == CONTROL:
        raise ValueError("The control store cannot be dropped.")
    if POSTGRES:
        with engine_for(store).begin() as conn:
            conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name(store)}" CASCADE')
        return
    with _guard:
        engine = _engines.pop(store, None)
        _locks.pop(store, None)
    if engine:
        engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        try:
            sqlite_path(store).with_name(sqlite_path(store).name + suffix).unlink(missing_ok=True)
        except PermissionError:
            pass  # still open elsewhere on Windows; the next clean-up gets it
