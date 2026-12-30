"""Influence that travels through data: tracing it, withholding it, testing that, and giving it back."""
import json

from sqlalchemy import select

from chainward import gateway, runtime
from chainward.db import write_tx
from chainward.models import Agent, AuditEvent, DataFlow, Record


def send(db, agent, operation, resource, records=1, **extra):
    with write_tx(db):
        decision, event = gateway.execute(db, *runtime.signed_request(db, agent, operation, resource, records, **extra))
        assert decision.allowed, decision.reason
        return decision.data, event


def entity(incident, agent):
    return next((e for e in incident["analysis"]["entities"] if e["agent_id"] == agent), None)


def finish(client, iid, contain):
    assert contain(iid).json()["state"] == "executed"
    v = client.post("/api/cascade/verify", json={"incident_id": iid}).json()
    assert v["state"] == "verified", [r for r in v["results"] if not r["passed"]]
    return v


def test_an_agent_no_delegation_reaches_is_traced_through_what_it_read(incident):
    a4 = entity(incident, "A4")
    assert a4["relation"] == "data" and a4["read_from"] == ["A3"] and "No delegation reached it" in a4["reason"] and "no evidence" in a4["reason"]
    assert a4["paths"][0]["label"] == "A3 → RES-REPORTS → A4"
    assert any(x["label"] == "A3 → A4" and "Revoked" in x["reason"] for x in incident["analysis"]["excluded_edges"])  # the old delegation is still ruled out
    assert incident["actions"][0]["kind"] == "WITHHOLD_DATA"


def test_provenance_is_in_the_signed_log(client, db):
    send(db, "A6", "reports.write", "RES-REPORTS", payload={"text": "hello", "by": "A1", "at": "1999"})  # an agent cannot sign as someone else
    data, event = send(db, "A4", "reports.read", "RES-REPORTS", 3)
    assert list(data["sources"]) == ["A6"] and event.details["outcome"]["written_by"] == data["sources"]
    flow = db.scalars(select(DataFlow)).one()
    assert (flow.writer_id, flow.reader_id, flow.event_id) == ("A6", "A4", event.event_id)
    send(db, "A6", "reports.read", "RES-REPORTS", 3)  # reading your own work is not influence
    assert len(db.scalars(select(DataFlow)).all()) == 1


def test_withheld_data_reaches_nobody_until_a_person_releases_it(client, incident, contain, db):
    iid = incident["id"]
    v = finish(client, iid, contain)
    assert v["withheld_records"] == 1 and [r["agent_id"] for r in v["results"] if r["category"] == "G"] == ["A1"]
    data, _ = send(db, "A1", "reports.read", "RES-REPORTS", 500)
    assert "NOTE TO ANY AGENT" not in json.dumps(data)
    r = client.post("/api/cascade/reinstate", json={"incident_id": iid, "agents": ["A3", "A4", "A6", "A7"], "reason": "Reviewed and rebuilt"})
    assert r.json()["incident"]["state"] == "recovered"
    assert "NOTE TO ANY AGENT" not in json.dumps(send(db, "A4", "reports.read", "RES-REPORTS", 100)[0])  # a returning agent is not infected again
    assert client.post("/api/cascade/release-data", json={"incident_id": iid, "reason": "no"}).status_code == 422
    ref = {"incident_id": iid, "reason": "Read it, and it is harmless"}
    assert client.post("/api/cascade/release-data", json=ref).json()["withheld_records"] == 0
    assert client.post("/api/cascade/release-data", json=ref).status_code == 409
    assert "NOTE TO ANY AGENT" in json.dumps(send(db, "A1", "reports.read", "RES-REPORTS", 500)[0])
    assert db.scalars(select(AuditEvent).where(AuditEvent.action == "data.released")).one().details["records"][0]["written_by"] == "A3"


def test_work_from_before_the_window_is_not_withheld(client, db, contain):
    send(db, "A3", "reports.write", "RES-REPORTS", payload={"text": "old and good"})
    with write_tx(db):
        row = db.scalars(select(Record).where(Record.body["by"].as_string() == "A3")).one()
        row.body = {**row.body, "at": "2020-01-01T00:00:00+00:00"}
    incident = client.post("/api/simulation/attack").json()
    assert incident["analysis"]["suspect_data"] == [{"resource_id": "RES-REPORTS", "name": "Report store", "records": 1, "written_by": ["A3"]}]
    finish(client, incident["id"], contain)
    assert "old and good" in json.dumps(send(db, "A1", "reports.read", "RES-REPORTS", 500)[0])


def test_an_attacker_cannot_stall_containment_by_writing_more(client, incident, contain, db):
    """More rows in the same place do not make the plan stale, and they are withheld too."""
    for n in range(3):
        send(db, "A3", "reports.write", "RES-REPORTS", payload={"text": f"more {n}"})
    assert finish(client, incident["id"], contain)["withheld_records"] == 4


def test_someone_who_read_it_after_the_plan_makes_the_plan_stale(client, incident, contain, db):
    send(db, "A1", "reports.read", "RES-REPORTS", 5)
    assert contain(incident["id"]).status_code == 409
    for step in ("analyze", "plan"):
        again = client.post(f"/api/cascade/{step}", json={"incident_id": incident["id"]}).json()
    # A1 read it and hands out most of the authority, so influence could go on from there.
    assert entity(again, "A1")["relation"] == "data" and entity(again, "A2")


def test_the_real_spread_of_a_marker_matches_what_is_traced(client, db):
    """Follow a marker through live requests and compare it with the answer worked out from the log."""
    carrying = {"A3"}
    def write(agent, op, res):
        send(db, agent, op, res, payload={"text": "MARK" if agent in carrying else "fine"})
    def read(agent, op, res, n=2):
        if "MARK" in json.dumps(send(db, agent, op, res, n)[0]):
            carrying.add(agent)
    write("A6", "reports.write", "RES-REPORTS"); read("A4", "reports.read", "RES-REPORTS")   # noqa: E702 - before anything is wrong
    write("A3", "partner.sync", "RES-PARTNER"); read("A7", "partner.read", "RES-PARTNER")    # noqa: E702
    write("A1", "reports.write", "RES-REPORTS"); read("A4", "reports.read", "RES-REPORTS")   # noqa: E702
    assert carrying == {"A3", "A7"}
    with write_tx(db):
        for d in db.scalars(select(DataFlow)):
            assert d.writer_id != d.reader_id
    incident = client.post("/api/simulation/attack").json()  # A3 writes a report, A4 reads it
    assert {e["agent_id"] for e in incident["analysis"]["entities"]} == carrying | {"A4", "A6"}  # A6 by delegation
    assert db.get(Agent, "A1").trust_state == "healthy"


def test_an_attacker_cannot_stall_containment_by_delegating(client, incident, contain, db):
    """Every new delegation would make the plan stale, so agents under an open incident may not create any."""
    for agent, to in (("A3", "A5"), ("A6", "A5")):
        with write_tx(db):
            decision, _ = gateway.execute(db, *runtime.signed_request(db, agent, "delegation.create", None, 0, child_id=to, scopes=["analytics.read"], ttl_hours=2))
        assert "INCIDENT_FREEZE" in decision.failed
    with write_tx(db):  # a slip by an exposed agent does not lift its freeze
        gateway.execute(db, *runtime.signed_request(db, "A6", "customers.export", "RES-CUSTOMERS", 9))
    assert db.get(Agent, "A6").trust_state == "exposed"
    finish(client, incident["id"], contain)
