"""Incidents a person opens, looking back further, and judging withheld data before it is released."""
from datetime import timedelta

from sqlalchemy import select

from chainward.db import write_tx
from chainward.models import Agent, AuditEvent, DataFlow, Record

from test_data import entity, finish, send

REASON = "Its host was found to be infected"


def report(client, agent="A6", **extra):
    return client.post("/api/incidents", json={"agent_id": agent, "reason": REASON, **extra})


def test_a_person_can_open_an_incident_for_an_agent_that_broke_no_rule(client, db, contain):
    send(db, "A6", "reports.write", "RES-REPORTS", payload={"text": "looks normal"})
    send(db, "A4", "reports.read", "RES-REPORTS", 2)
    r = report(client)
    assert r.status_code == 201, r.text
    i = r.json()
    assert i["state"] == "open" and i["root_agent_id"] == "A6" and i["rule_hits"] == [] and REASON in i["explanation"]
    assert report(client).status_code == 409
    ref = {"incident_id": i["id"]}
    i = client.post("/api/cascade/analyze", json=ref).json()
    assert entity(i, "A4")["relation"] == "data"
    plan = client.post("/api/cascade/plan", json=ref).json()
    assert any(a["kind"] == "REVOKE_IDENTITY" and "person reported" in a["reason"] for a in plan["actions"])
    finish(client, i["id"], contain)
    assert client.post(f"/api/cascade/incidents/{i['id']}/report").json()["final_status"] == "CONTAINMENT VERIFIED"
    opened = db.scalars(select(AuditEvent).where(AuditEvent.action == "incident.opened")).one()
    assert opened.origin == "operator" and opened.details["reason"] == REASON


def test_reporting_is_checked(client, visitor):
    assert report(client, "NOPE").status_code == 404
    assert client.post("/api/incidents", json={"agent_id": "A6", "reason": "bad"}).status_code == 422
    assert report(client, minutes_back=1).status_code == 422
    assert visitor().post("/api/incidents", json={"agent_id": "A6", "reason": REASON}).status_code == 401


def test_looking_back_further_finds_older_influence(client, db, contain):
    """A4 read something A3 wrote an hour before detection. Ten minutes back misses it; two hours back does not."""
    send(db, "A3", "partner.sync", "RES-PARTNER", payload={"text": "old poison"})
    send(db, "A7", "partner.read", "RES-PARTNER", 5)
    with write_tx(db):
        flow = db.scalars(select(DataFlow)).one()
        flow.written_at -= timedelta(hours=1)
        flow.read_at -= timedelta(minutes=50)
        row = db.scalars(select(Record).where(Record.body["by"].as_string() == "A3")).one()
        row.body = {**row.body, "at": flow.written_at.isoformat()}
    i = client.post("/api/simulation/attack").json()
    ref = {"incident_id": i["id"]}
    assert not [f for f in i["analysis"]["data_flows"] if f["resource_id"] == "RES-PARTNER"]
    wide = client.post("/api/cascade/analyze", json={**ref, "minutes_back": 120}).json()
    assert [f for f in wide["analysis"]["data_flows"] if f["resource_id"] == "RES-PARTNER"] and "RES-PARTNER" in [x["resource_id"] for x in wide["analysis"]["suspect_data"]]
    assert wide["state"] == "open" and wide["window_start"] < i["window_start"]
    narrow = client.post("/api/cascade/analyze", json={**ref, "minutes_back": 10}).json()
    assert narrow["window_start"] == wide["window_start"]  # never narrowed
    client.post("/api/cascade/plan", json=ref)
    finish(client, i["id"], contain)


def test_whoever_could_have_influenced_the_flagged_agent_is_named_but_not_touched(client, db):
    send(db, "A1", "reports.write", "RES-REPORTS", payload={"text": "brief"})
    send(db, "A6", "reports.read", "RES-REPORTS", 1)
    i = report(client).json()
    i = client.post("/api/cascade/analyze", json={"incident_id": i["id"]}).json()
    named = {x["agent_id"]: x["reason"] for x in i["analysis"]["influenced_by"]}
    assert "passed it work" in named["A3"] and "wrote data in RES-REPORTS" in named["A1"]
    assert db.get(Agent, "A3").trust_state == db.get(Agent, "A1").trust_state == "healthy"


def test_withheld_data_is_read_before_release_and_released_one_by_one(client, incident, contain, db, visitor):
    send(db, "A3", "reports.write", "RES-REPORTS", payload={"text": "harmless figures"})
    finish(client, incident["id"], contain)
    rows = client.get(f"/api/cascade/incidents/{incident['id']}/withheld").json()
    assert len(rows) == 2 and {r["written_by"] for r in rows} == {"A3"}
    assert client.get(f"/api/cascade/incidents/{incident['id']}/withheld", headers={"X-Chainward": ""}).status_code == 200  # as a browser reads it
    good = next(r for r in rows if r["content"]["text"] == "harmless figures")
    bad = next(r for r in rows if "NOTE TO ANY AGENT" in r["content"]["text"])
    body = {"incident_id": incident["id"], "reason": "Read it, and it is harmless"}
    assert client.post("/api/cascade/release-data", json={**body, "records": [good["id"], 10**8]}).status_code == 409
    assert client.post("/api/cascade/release-data", json={**body, "records": []}).status_code == 422
    assert client.post("/api/cascade/release-data", json={**body, "records": [good["id"]]}).json()["withheld_records"] == 1
    seen = str(send(db, "A1", "reports.read", "RES-REPORTS", 500)[0])
    assert "harmless figures" in seen and "NOTE TO ANY AGENT" not in seen
    assert [r["id"] for r in client.get(f"/api/cascade/incidents/{incident['id']}/withheld").json()] == [bad["id"]]
    assert visitor().get(f"/api/cascade/incidents/{incident['id']}/withheld").status_code == 401


def test_health_reports_a_clock_that_disagrees_with_the_database(client, monkeypatch):
    from chainward import config
    from chainward.db import now
    from chainward.routes import registry
    assert client.get("/api/health").json()["status"] == "ok"
    if config.DATABASE_URL.startswith("postgres"):
        monkeypatch.setattr(registry, "now", lambda: now() + timedelta(seconds=30))
        health = client.get("/api/health").json()
        assert health["status"] == "degraded" and "clock" in health["database"]


def test_one_answer_never_mixes_two_moments(client, db):
    """PostgreSQL would by default show a reader the changes committed between two of its queries."""
    from chainward.db import open_session
    assert db.get(Agent, "A6").status == "active"
    with open_session(client.workspace) as other, write_tx(other):
        other.get(Agent, "A6").status = "suspended"
        other.get(Agent, "A7").status = "suspended"
    assert db.scalar(select(Agent.status).where(Agent.id == "A7")) == "active"
    db.rollback()
    assert db.scalar(select(Agent.status).where(Agent.id == "A7")) == "suspended"


def test_testing_again_and_again_does_not_use_up_a_healthy_agents_allowance(client, contain, db):
    """Each round read up to 500 restricted records as A1, so a later round failed and A1 lost its allowance. Found by tools/evidence.py race."""
    send(db, "A2", "payments.initiate", "RES-LEDGER", payload={"text": "suspect"})
    ref = {"incident_id": report(client, "A2").json()["id"]}
    for step in ("analyze", "plan"):
        client.post(f"/api/cascade/{step}", json=ref)
    v = finish(client, ref["incident_id"], contain)
    assert [r["operation"] for r in v["results"] if r["category"] == "G"] == ["ledger.read on RES-LEDGER"]
    for n in (400, 300):  # its own work leaves less than the test would like to ask for
        send(db, "A1", "ledger.read", "RES-LEDGER", n)
    before = db.get(Agent, "A1").volume_used
    for _ in range(4):
        v = client.post("/api/cascade/verify", json=ref).json()
        assert v["state"] == "verified", [r["explanation"] for r in v["results"] if not r["passed"]]
    db.rollback()
    assert db.get(Agent, "A1").volume_used == before
