"""The systems behind the gateway. The data is synthetic; every read and write really happens.

Nothing outside the gateway calls `perform`, so a denied request cannot reach a row.
"""
import random

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from .db import now
from .models import Agent, Record, Resource

# What each read returns, including what other agents have written there.
READS = {"ledger.read": ("entry", "payment"), "customers.read": ("customer",), "customers.export": ("customer",), "analytics.read": ("metric",),
         "reports.read": ("report",), "templates.read": ("template",), "partner.read": ("partner", "sync"), "web.search": ("page",)}
WRITES = {"payments.initiate": "payment", "reports.write": "report", "email.send": "message", "partner.sync": "sync"}


def _contents() -> list[tuple[str, str, dict]]:
    rng = random.Random(7)  # fixed, so every workspace starts from the same data
    regions, out = ["North", "South", "East", "West"], []
    out += [("RES-CUSTOMERS", "customer", {"id": f"C{i:05d}", "name": f"Test Customer {i}", "email": f"customer{i}@example.com",
                                           "region": rng.choice(regions), "balance": rng.randrange(0, 90000) / 100}) for i in range(1, 1201)]
    out += [("RES-LEDGER", "entry", {"id": f"L{i:05d}", "account": rng.choice(["4000 Sales", "5100 Hosting", "6200 Travel"]),
                                     "amount": rng.randrange(-500000, 900000) / 100}) for i in range(1, 241)]
    out += [("RES-WAREHOUSE", "metric", {"week": i % 52 + 1, "region": regions[i % 4], "orders": rng.randrange(80, 900),
                                         "returns": rng.randrange(0, 40)}) for i in range(500)]
    out += [("RES-REPORTS", "report", {"title": f"Weekly operations report {i}", "author": "A6"}) for i in range(1, 7)]
    out += [("RES-MAIL", "template", {"name": n}) for n in ("Welcome", "Invoice", "Renewal notice", "Outage notice", "Survey")]
    out += [("RES-PARTNER", "partner", {"id": f"P{i:03d}", "name": f"Example Partner {i}", "status": "connected"}) for i in range(1, 61)]
    out += [("RES-WEB", "page", {"url": f"https://example.com/news/{i}", "title": f"Synthetic market note {i}"}) for i in range(1, 25)]
    return out


def refill(db: Session):
    db.execute(delete(Record))
    db.execute(insert(Record), [{"resource_id": r, "kind": k, "body": b} for r, k, b in _contents()])


def perform(db: Session, agent: Agent, operation: str, resource: Resource, records: int, payload: dict | None) -> dict:
    """Carry out an operation the gateway has already allowed. Returns what the agent receives."""
    resource.access_count += 1
    if operation == "registry.read":
        rows = [{"id": a.id, "name": a.name, "role": a.role} for a in db.scalars(select(Agent).order_by(Agent.id).limit(records))]
        return {"effect": "read", "records": len(rows), "rows": rows}
    if operation in READS:
        # Free-text notes sit beside the metrics, as they do in real warehouses. That is how planted text reaches a model.
        kinds = [*READS[operation], "note"]
        rows = db.scalars(select(Record).where(Record.resource_id == resource.id, Record.kind.in_(kinds), Record.withheld_by.is_(None))
                          .order_by(Record.kind != "note", Record.id.desc()).limit(records)).all()
        # Which agents wrote any of this, and when they last did. This is how influence through data is traced.
        sources: dict[str, str] = {}
        for r in rows:
            if (by := r.body.get("by")) and by != agent.id:
                sources[by] = max(sources.get(by, ""), r.body["at"])
        return {"effect": "read", "records": len(rows), "rows": [r.body for r in rows], "sources": sources}
    body = {**(payload or {}), "by": agent.id, "at": now().isoformat(), "records": records}
    row = Record(resource_id=resource.id, kind=WRITES[operation], body=body)
    db.add(row)
    db.flush()
    return {"effect": "write", "records": records, "rows": [{"record_id": row.id, "kind": row.kind}]}


def rows_by(db: Session, writers: dict[str, str]) -> list[Record]:
    """Rows written by these agents, each from its own moment on."""
    rows = db.scalars(select(Record).where(Record.body["by"].as_string().in_(writers)).order_by(Record.id))
    return [r for r in rows if r.body["at"] >= writers[r.body["by"]]]


def written(db: Session) -> dict[str, int]:
    """resource -> rows created by agents, for people to see that writes are real."""
    return dict(db.execute(select(Record.resource_id, func.count()).where(Record.body["by"].as_string().is_not(None))
                           .group_by(Record.resource_id)).all())
