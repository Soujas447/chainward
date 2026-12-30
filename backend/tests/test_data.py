"""Influence that travels through data: tracing it, withholding it, testing that, and giving it back."""
import json
import time

from sqlalchemy import select

from chainward import cascade, gateway, runtime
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


# ---- a plan that no longer matches the assessment, and a reader who slips in while containment runs

def test_recalculating_never_leaves_an_outdated_plan_ready_to_run(client, incident, contain, db):
    """The new assessment used to vouch for the old plan, so the newly exposed agent was left working."""
    send(db, "A1", "reports.read", "RES-REPORTS", 500)
    ref = {"incident_id": incident["id"]}
    again = client.post("/api/cascade/analyze", json=ref).json()
    assert entity(again, "A1") and again["state"] == "open" and again["actions"] == []
    assert contain(incident["id"]).status_code == 409
    client.post("/api/cascade/plan", json=ref)
    finish(client, incident["id"], contain)
    assert db.get(Agent, "A1").status == "suspended"


def test_recalculating_an_unchanged_network_keeps_the_plan(client, incident):
    again = client.post("/api/cascade/analyze", json={"incident_id": incident["id"]}).json()
    assert again["state"] == "planned" and len(again["actions"]) == len(incident["actions"])


def slip_in(monkeypatch):
    """A1 reads the poisoned report after the plan was checked and before the first action, then writes one of its own."""
    original, once = cascade._run_action, []

    def run(db, incident_id, action_id, inject):
        if not once:
            once.append(1)
            send(db, "A1", "reports.read", "RES-REPORTS", 500)
        original(db, incident_id, action_id, inject)
    monkeypatch.setattr(cascade, "_run_action", run)


def test_an_agent_reached_while_containment_runs_is_contained_too(client, incident, contain, db, monkeypatch):
    slip_in(monkeypatch)
    first = contain(incident["id"]).json()
    waiting = [a for a in first["actions"] if a["status"] == "pending"]
    assert first["state"] == "partial" and entity(first, "A1") and {"REVOKE_CREDENTIAL", "SUSPEND_AGENT"} <= {a["kind"] for a in waiting}
    assert first["actions_failed"] == 0 and len({a["id"] for a in first["actions"]}) == len(first["actions"])
    v = finish(client, incident["id"], contain)  # a person confirms the additions
    assert db.get(Agent, "A1").status == "suspended" and any(r["agent_id"] == "A1" and r["category"] == "B" for r in v["results"])


def test_what_a_late_agent_wrote_is_withheld_as_well(client, incident, contain, db, monkeypatch):
    original, turn = cascade._run_action, []

    def run(db, incident_id, action_id, inject):
        if not turn:
            send(db, "A1", "reports.read", "RES-REPORTS", 500)
        original(db, incident_id, action_id, inject)
        if not turn:  # the report store has just been withheld
            send(db, "A1", "reports.write", "RES-REPORTS", payload={"text": "passed on"})
        turn.append(1)
    monkeypatch.setattr(cascade, "_run_action", run)
    assert contain(incident["id"]).json()["state"] == "partial"
    assert finish(client, incident["id"], contain)["withheld_records"] == 2


def test_autopilot_contains_a_late_agent_without_asking_again(client, incident, db, monkeypatch):
    slip_in(monkeypatch)
    client.post(f"/api/cascade/incidents/{incident['id']}/autopilot", json={"confirmation": incident["id"]})
    for _ in range(300):
        run = client.get(f"/api/incidents/{incident['id']}").json()["crew"][0]
        if run["state"] != "running":
            break
        time.sleep(0.1)
    assert run["state"] == "finished", run
    assert db.get(Agent, "A1").status == "suspended"
