"""Schema migrations. Each store carries its own version, so workspaces upgrade independently.

    python -m chainward.migrate revision control|workspace "message"   # after changing models
"""
import sys
import tempfile
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from .db import CONTROL, POSTGRES, engine_for, schema_name

ROOT = Path(__file__).parent / "migrations"


def _config(history: str, connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(ROOT / history).replace("%", "%%"))
    cfg.attributes.update(connection=connection, history=history)
    return cfg


def upgrade(store: str):
    """Create or upgrade one store. Safe to call from several instances at once."""
    history = "control" if store == CONTROL else "workspace"
    with engine_for(store).connect() as conn:
        if POSTGRES:
            schema = schema_name(store)
            with conn.begin():
                conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"chainward:migrate:{store}"})
                conn.exec_driver_sql(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
                conn.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
                command.upgrade(_config(history, conn), "head")
        else:
            # SQLite changes a table by building a new one and dropping the old, which foreign keys forbid while rows point to it.
            # So pause them, which only works outside a transaction, and check every link before saving.
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
            try:
                conn.exec_driver_sql("BEGIN IMMEDIATE")
                command.upgrade(_config(history, conn), "head")
                if broken := conn.exec_driver_sql("PRAGMA foreign_key_check").all():
                    raise RuntimeError(f"The upgrade of {store} would break {len(broken)} links between rows, so nothing was changed.")
                conn.commit()
            finally:
                conn.rollback()
                conn.exec_driver_sql("PRAGMA foreign_keys=ON")


def make_revision(history: str, message: str):
    engine = create_engine(f"sqlite:///{Path(tempfile.mkdtemp()).as_posix()}/draft.db")
    with engine.connect() as conn:
        command.upgrade(_config(history, conn), "head")
        command.revision(_config(history, conn), message, autogenerate=True)
    engine.dispose()


if __name__ == "__main__":
    make_revision(sys.argv[2], sys.argv[3])
