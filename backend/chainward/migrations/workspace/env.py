"""Shared by both histories. The caller supplies an open connection that already points at one store."""
from alembic import context

from chainward import accounts, models  # noqa: F401 - registers the tables
from chainward.db import Base, ControlBase

config = context.config
metadata = ControlBase.metadata if config.attributes["history"] == "control" else Base.metadata
context.configure(connection=config.attributes["connection"], target_metadata=metadata, render_as_batch=True, compare_type=True)
with context.begin_transaction():
    context.run_migrations()
