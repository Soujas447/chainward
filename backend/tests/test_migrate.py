"""An upgrade must keep a workspace that is already in use."""
import pytest
from alembic import command
from sqlalchemy import text

from chainward import migrate, workspaces
from chainward.db import POSTGRES, drop_store, engine_for, open_session

STORE = "migrate001"


@pytest.mark.skipif(POSTGRES, reason="PostgreSQL adds columns in place; only SQLite rebuilds a table")
def test_an_older_workspace_with_data_is_upgraded():
    workspaces.prepare(STORE)
    try:
        def count(table):
            with open_session(STORE) as db:
                return db.execute(text(f"SELECT count(*) FROM {table}")).scalar()
        before = {t: count(t) for t in ("agents", "credentials", "delegations")}
        assert all(before.values())

        with engine_for(STORE).connect() as conn:  # take it back to the first published schema
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            command.downgrade(migrate._config("workspace", conn), "1c4c86655c21")
            conn.commit()
            conn.exec_driver_sql("PRAGMA foreign_keys=ON")

        migrate.upgrade(STORE)
        assert {t: count(t) for t in before} == before
        with engine_for(STORE).connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1  # protection is back on
            assert not conn.exec_driver_sql("PRAGMA foreign_key_check").all()
    finally:
        workspaces._ready.discard(STORE)
        drop_store(STORE)
