"""The full workflow through the HTTP API."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import select

from datetime import timedelta

from chainward import cascade, gateway, runtime
from chainward.authorization import DELEGATE
from chainward.db import now, write_tx
from chainward.models import AuditEvent, Operation, Policy, Resource


def states(client):
    return {a["id"]: a["state"] for a in client.get("/api/agents").json()}


def verify(client, iid):
    return client.post("/api/cascade/verify", json={"incident_id": iid}).json()


def action(incident, kind, target):
    return next(a for a in incident["actions"] if a["kind"] == kind and a["target"].endswith(target))


def test_initial_state(client):
    o = client.get("/api/overview").json()
    assert (o["registered_agents"], o["active_incidents"], o["active_delegations"], o["suspended_agents"], o["revoked_credentials"]) == (7, 0, 6, 0, 0)
    assert o["posture"] == "nominal" and set(states(client).values()) == {"healthy"}
    assert o["decisions"] == {"ALLOWED": 7, "DENIED": 0}


def test_attack_is_detected_by_rules_not_by_the_injected_event(client, incident, db):
    assert [h["rule"] for h in incident["rule_hits"]] == ["R-101", "R-103", "R-102"]
    injected = db.scalars(select(AuditEvent).where(AuditEvent.action == "simulation.compromise_injected")).one()
    assert injected.event_id not in {h["trigger_event"] for h in incident["rule_hits"]}
    assert states(client) == {"A1": "healthy", "A2": "healthy", "A3": "compromised", "A4": "exposed", "A5": "healthy", "A6": "exposed", "A7": "exposed"}


def test_one_bad_request_is_suspicious_but_not_an_incident(client, db):
    with write_tx(db):
        gateway.execute(db, *runtime.signed_request(db, "A3", "customers.export", "RES-CUSTOMERS", 48200))
    assert states(client)["A3"] == "suspicious" and client.get("/api/incidents").json() == []
    assert client.get("/api/overview").json()["posture"] == "elevated"


def test_blast_radius_contents(incident):
    a = incident["analysis"]
    assert [(e["agent_id"], e["relation"]) for e in a["entities"]] == [("A3", "root"), ("A4", "data"), ("A6", "direct"), ("A7", "direct")]
    assert a["entities"][2]["inherited_from_root"] == ["analytics.read", "reports.write"]
    assert {x["label"] for x in a["excluded_edges"]} == {"A3 → A5", "A3 → A4"}
    assert {p["agent_id"] for p in a["pending_operations"]} == {"A6", "A7"}
    assert [x["records"] for x in a["accessed_in_window"] if x["effect"] == "read"] == [85, 480]
    shared = {r["id"]: r["shared_with"] for r in a["resources"]}
    assert shared["RES-WAREHOUSE"] == ["A1"] and shared["RES-CUSTOMERS"] == ["A1"]
    assert "RES-LEDGER" not in shared


def test_full_workflow(client, incident, contain, db, tmp_path):
    iid = incident["id"]
    done = contain(iid).json()
    assert done["state"] == "executed" and all(a["status"] == "succeeded" for a in done["actions"])
    assert client.get("/api/overview").json()["posture"] == "critical"  # contained is not claimed before verification
    assert states(client) == {"A1": "healthy", "A2": "healthy", "A3": "revoked", "A4": "suspended", "A5": "healthy", "A6": "suspended", "A7": "suspended"}

    v = verify(client, iid)
    assert v["state"] == "verified", [r for r in v["results"] if not r["passed"]]
    assert {r["category"] for r in v["results"]} == set("ABCDEFG") and len(v["results"]) == 21
    for r in v["results"]:
        if r["category"] in "FG":
            assert r["actual"] == "ALLOWED" and r["side_effect"]
        else:
            assert r["actual"] == "DENIED" and r["target_control"] in r["failed_controls"] and not r["side_effect"]
        if r["category"] in "ABE":
            assert r["baseline"] == "ALLOWED"  # it worked before containment, so containment is what stopped it
    o = client.get("/api/overview").json()
    assert (o["posture"], o["suspended_agents"], o["revoked_credentials"], o["active_delegations"]) == ("contained", 4, 4, 2)

    rep = client.post(f"/api/cascade/incidents/{iid}/report").json()
    assert rep["final_status"] == "CONTAINMENT VERIFIED"
    risks = client.get(f"/api/reports/{rep['id']}").json()["content"]["remaining_risks"]
    assert any("A3 read 565 records" in r for r in risks) and any("1 record(s) written by affected agents are withheld" in r for r in risks)
    assert client.get(f"/api/reports/{rep['id']}/verify").json()["valid"]
    drill = client.get(f"/api/reports/{rep['id']}/tamper-drill").json()
    assert [c["passed"] for c in drill["result"]["checks"]] == [True, False, False, False]
    assert client.get("/api/audit/integrity").json()["valid"]

    path = tmp_path / "r.json"
    path.write_text(json.dumps(client.get(f"/api/cascade/incidents/{iid}/evidence").json()), encoding="utf-8")
    tool = [sys.executable, str(Path(__file__).parent.parent / "tools" / "verify_report.py"), str(path), "--key"]
    assert subprocess.run([*tool, client.get("/api/settings").json()["public_key"]], capture_output=True).returncode == 0
    assert subprocess.run([*tool, "11" * 32], capture_output=True).returncode == 1


def test_a_report_signed_by_someone_else_is_rejected(client, incident, contain):
    from chainward import crypto
    iid = incident["id"]
    contain(iid), verify(client, iid)
    doc = client.get(f"/api/reports/{client.post(f'/api/cascade/incidents/{iid}/report').json()['id']}").json()
    private, public = crypto.generate_keypair()
    doc["integrity"].update(signature=crypto.sign(private, doc["content"]), public_key=public)
    assert not client.post("/api/reports/verify", json=doc).json()["valid"]


def test_partial_failure_then_failed_verification_then_retry(client, incident, contain):
    iid, broken = incident["id"], action(incident, "REVOKE_CREDENTIAL", "A6")
    r = contain(iid, fail_actions=[broken["id"]]).json()
    assert r["state"] == "partial" and r["actions_failed"] == 1

    v = verify(client, iid)
    assert v["state"] == "verification_failed"
    failed = [t for t in v["results"] if not t["passed"]]
    # A6 is suspended, so the request IS denied. The test still fails, because revocation is not what denied it.
    assert [(t["category"], t["agent_id"], t["actual"]) for t in failed] == [("A", "A6", "DENIED")]
    assert client.get("/api/overview").json()["posture"] == "critical"
    assert client.post(f"/api/cascade/incidents/{iid}/report").json()["final_status"] == "CONTAINMENT INCOMPLETE"

    assert contain(iid).json()["state"] == "executed"
    assert verify(client, iid)["state"] == "verified"


@pytest.mark.parametrize("kind", ["REVOKE_CREDENTIAL", "REVOKE_IDENTITY", "SUSPEND_AGENT", "INVALIDATE_DELEGATION", "CANCEL_OPERATION", "GUARD_RESOURCE", "WITHHOLD_DATA"])
def test_an_action_that_silently_did_nothing_is_caught_and_can_be_retried(client, incident, contain, monkeypatch, kind):
    """It reports success, so only checking the outcome can reveal it. Found by tools/evidence.py."""
    iid, broken, real = incident["id"], next(a for a in incident["actions"] if a["kind"] == kind), cascade._apply
    monkeypatch.setattr(cascade, "_apply", lambda db, a: ("active", "done") if a.id == broken["id"] else real(db, a))
    assert contain(iid).json()["state"] == "executed"
    v = verify(client, iid)
    assert v["state"] == ("verification_failed" if kind in ("REVOKE_CREDENTIAL", "REVOKE_IDENTITY", "SUSPEND_AGENT", "WITHHOLD_DATA") else "partial")  # partial: the attacks were refused, but a step is missing
    assert [a["id"] for a in v["actions"] if a["status"] == "failed"] == [broken["id"]]
    monkeypatch.setattr(cascade, "_apply", real)
    assert contain(iid).json()["state"] == "executed" and verify(client, iid)["state"] == "verified"


def test_failed_suspension_is_caught(client, incident, contain):
    iid = incident["id"]
    contain(iid, fail_actions=[action(incident, "SUSPEND_AGENT", "A7")["id"]])
    failed = {(t["category"], t["agent_id"]) for t in verify(client, iid)["results"] if not t["passed"]}
    assert failed == {("B", "A7"), ("C", "A7"), ("E", "A7")}


def test_blocking_a_healthy_agent_fails_verification(client, incident, contain, db):
    iid = incident["id"]
    contain(iid)
    with write_tx(db):
        db.get(Policy, "POL-FIN").blocked_trust_states = ["healthy"]
    v = verify(client, iid)
    assert v["state"] == "verification_failed"
    assert [(t["category"], t["agent_id"]) for t in v["results"] if not t["passed"]] == [("F", "A2")]


def test_queued_work_is_cancelled_only_for_affected_agents(client, incident, contain, db):
    contain(incident["id"])
    ops = {o.agent_id: o.status for o in db.scalars(select(Operation).where(Operation.status != "probe"))}
    assert ops == {"A2": "pending", "A6": "cancelled", "A7": "cancelled"}


def test_execution_needs_matching_confirmation(client, incident):
    r = client.post("/api/cascade/execute", json={"incident_id": incident["id"], "confirmation": "yes"})
    assert r.status_code == 409 and states(client)["A3"] == "compromised"


def test_stale_plan_is_refused(client, incident, contain, db):
    with write_tx(db):  # a healthy agent hands work on; now the plan no longer matches the network
        d, _ = gateway.execute(db, *runtime.signed_request(db, "A1", "delegation.create", None, 0, child_id="A6", scopes=["analytics.read"], ttl_hours=2))
        assert d.allowed
    assert contain(incident["id"]).status_code == 409
    client.post("/api/cascade/analyze", json={"incident_id": incident["id"]})
    client.post("/api/cascade/plan", json={"incident_id": incident["id"]})
    contain(incident["id"])
    assert verify(client, incident["id"])["state"] == "verified"


def test_steps_cannot_run_out_of_order(client, incident, contain):
    ref = {"incident_id": incident["id"]}
    assert client.post("/api/cascade/verify", json=ref).status_code == 409
    assert client.post(f"/api/cascade/incidents/{incident['id']}/report").status_code == 409
    contain(incident["id"])
    assert contain(incident["id"]).status_code == 409
    assert client.post("/api/cascade/analyze", json=ref).status_code == 409


def test_reset_restores_state_keeps_evidence_and_repeats(client, incident, contain, db):
    iid = incident["id"]
    contain(iid), verify(client, iid)
    report = client.post(f"/api/cascade/incidents/{iid}/report").json()["id"]
    old_key = runtime.private_key(db, "A3")
    assert client.post("/api/simulation/reset").status_code == 200
    test_initial_state(client)
    db.rollback()  # drop the snapshot taken before the reset
    assert not any(r.guarded for r in db.scalars(select(Resource).execution_options(populate_existing=True)))
    db.rollback()
    assert runtime.private_key(db, "A3") != old_key
    assert client.get(f"/api/incidents/{iid}").json()["archived"]
    assert client.get(f"/api/reports/{report}/verify").json()["valid"]
    assert contain(iid).status_code == 409
    second = client.post("/api/simulation/attack").json()
    assert second["id"] != iid
    contain(second["id"])
    assert verify(client, second["id"])["state"] == "verified"
    assert client.get("/api/audit/integrity").json()["valid"]


def test_attack_cannot_run_twice_without_reset(client, incident):
    assert client.post("/api/simulation/attack").status_code == 409


def test_auto_suspend_policy(client, contain):
    p = next(x for x in client.get("/api/policies").json() if x["id"] == "POL-DATA")
    body = {k: v for k, v in p.items() if k not in ("id", "updated_at", "agents")}
    assert client.put("/api/policies/POL-DATA", json={**body, "auto_suspend_on_compromise": True}).status_code == 200
    i = client.post("/api/simulation/attack").json()
    assert states(client)["A3"] == "suspended"
    contain(i["id"])
    v = verify(client, i["id"])
    assert v["state"] == "verified" and ("E", "A3") not in {(t["category"], t["agent_id"]) for t in v["results"]}


def test_policy_edit_validation_and_effect(client):
    p = next(x for x in client.get("/api/policies").json() if x["id"] == "POL-DATA")
    body = {k: v for k, v in p.items() if k not in ("id", "updated_at", "agents")}
    put = lambda **c: client.put("/api/policies/POL-DATA", json={**body, **c})  # noqa: E731
    assert put(allowed_permissions=["root"]).status_code == 422
    assert put(max_depth=0).status_code == 422
    assert put(allowed_permissions=["customers.export"]).status_code == 422
    test = {"agent_id": "A3", "operation": "customers.read", "resource_id": "RES-CUSTOMERS", "records": 50}
    assert client.post("/api/policies/test", json=test).json()["decision"] == "ALLOWED"
    assert put(max_records=10).json()["version"] == p["version"] + 1
    assert client.post("/api/policies/test", json=test).json()["deciding_control"] == "VOLUME_LIMIT"
    assert put(max_records=20).status_code == 409  # stale version


def test_policy_tester_leaves_no_trace(client):
    before = client.get("/api/audit/integrity").json()["head_seq"]
    for _ in range(3):
        client.post("/api/policies/test", json={"agent_id": "A5", "operation": "customers.export", "resource_id": "RES-CUSTOMERS", "records": 9999})
    assert client.get("/api/audit/integrity").json()["head_seq"] == before and states(client)["A5"] == "healthy"


def test_restart_during_execution_is_reported_as_partial(client, incident, db):
    with write_tx(db):
        i = cascade.get_incident(db, incident["id"])
        i.state, i.lease_until = "executing", now() + timedelta(seconds=30)
    # A live lease means another instance is still working, so nothing may be declared interrupted.
    assert client.get(f"/api/incidents/{incident['id']}").json()["state"] == "executing"
    with write_tx(db):
        cascade.get_incident(db, incident["id"]).lease_until = now() - timedelta(seconds=1)
    assert client.get(f"/api/incidents/{incident['id']}").json()["state"] == "partial"


@pytest.mark.parametrize("path", ["/api/simulation/attack", "/api/simulation/reset"])
def test_mutations_need_the_same_site_header(client, path):
    assert client.post(path, headers={"X-Chainward": ""}).status_code == 403


def test_event_search_treats_wildcards_literally(client):
    assert client.get("/api/audit/events", params={"q": "%"}).json()["total"] == 0
    assert client.get("/api/audit/events", params={"q": "identity.issued"}).json()["total"] == 7


def test_missing_records_return_404(client):
    for path in ("/api/agents/A99", "/api/incidents/INC-9999", "/api/reports/RPT-9999", "/api/cascade/incidents/INC-9999/evidence"):
        assert client.get(path).status_code == 404
