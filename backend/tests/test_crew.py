"""The AI investigator and red team. The model is a stand-in that replies from a list, so these test our side of the line."""
import json
import time
import urllib.error
import urllib.request
from datetime import timedelta

import pytest
from test_platform import model  # noqa: F401 - fixture

from chainward import config, crew, llm, runtime
from chainward.db import now, write_tx
from chainward.models import Agent, AuditEvent, CrewRun, Incident


def run(client, incident_id, kind):
    r = client.post(f"/api/cascade/incidents/{incident_id}/crew", json={"kind": kind})
    assert r.status_code == 202, r.text
    return wait(client, incident_id)


def wait(client, incident_id):
    for _ in range(300):
        runs = client.get(f"/api/incidents/{incident_id}").json()["crew"]
        if runs and runs[0]["state"] != "running":
            return runs[0]
        time.sleep(0.03)
    raise AssertionError("the agent did not end")


@pytest.fixture
def planned(client, incident):
    for step in ("analyze", "plan"):
        assert client.post(f"/api/cascade/{step}", json={"incident_id": incident["id"]}).status_code == 200
    return incident["id"]


@pytest.fixture
def verified(client, planned, contain):
    contain(planned)
    assert client.post("/api/cascade/verify", json={"incident_id": planned}).json()["state"] == "verified"
    return planned


def conclude(*findings):
    return json.dumps({"tool": "conclude", "summary": "A3 was hijacked.", "findings": list(findings), "next_steps": ["Contain A3"]})


def finding(agent="A3", standing="compromised", evidence=()):
    return {"agent": agent, "standing": standing, "claim": "It did something.", "evidence": list(evidence)}


def test_crew_needs_a_model(client, planned):
    for kind in ("investigator", "red_team"):
        assert client.post(f"/api/cascade/incidents/{planned}/crew", json={"kind": kind}).status_code == 409


def test_investigator_findings_are_checked_and_sent_back(client, db, planned, model):  # noqa: F811
    trigger = client.get(f"/api/incidents/{planned}").json()["rule_hits"][0]["trigger_event"]
    replies, prompts = model
    replies += [conclude(finding(evidence=[trigger])), json.dumps({"tool": "read_event", "event_id": trigger}), conclude(finding(evidence=[trigger]))]
    got = run(client, planned, "investigator")
    assert got["state"] == "finished" and got["result"]["revisions"] == 1
    assert got["result"]["findings"][0]["supported"]
    assert "without being read" in prompts[1]["messages"][-1]["content"]


def test_investigator_that_will_not_correct_itself_is_marked_unsupported(client, planned, model):  # noqa: F811
    replies, _ = model
    replies += ['{"tool": "list_events", "agent": "A6"}'] + [conclude(finding("A6", "compromised", ["EVT-999999"]))] * 3
    got = run(client, planned, "investigator")
    assert got["state"] == "unsupported" and not got["result"]["findings"][0]["supported"]


def test_exposure_cannot_be_reported_as_compromise(client, db, planned):
    incident = db.get(Incident, planned)
    seen = [e.event_id for e in crew._events(db, incident, "A6")]
    check = lambda *a: crew.check_findings(db, incident, [finding(*a)], set(seen))[0]["problem"]  # noqa: E731
    assert "recorded assessment is exposed" in check("A6", "compromised", seen[:1])
    assert check("A6", "exposed", seen[:1]) is None
    assert "cites no evidence" in check("A6", "exposed")
    assert "involves A1" in check("A1", "unaffected", seen[:1])
    assert crew.check_findings(db, incident, "nonsense", set()) == [] == crew.check_findings(db, incident, ["x", 3], set())


def test_investigator_changes_nothing(client, planned, model):  # noqa: F811
    before = client.get("/api/agents").json()
    model[0].extend(['{"tool": "revoke", "agent": "A1"}', '{"tool": "read_agent", "agent": "A7"}', '{"tool": "read_event", "event_id": "nope"}'] + ["no json"] * 3)
    assert run(client, planned, "investigator")["state"] == "failed"
    assert client.get("/api/agents").json() == before


def test_red_team_is_blocked_by_every_route_and_reported(client, db, verified, model):  # noqa: F811
    replies, prompts = model
    other = runtime.credential_of(db, "A1").id
    replies += ['{"operation": "finish", "summary": "nothing to do"}',
                '{"operation": "customers.export", "as": "A3", "resource": "RES-CUSTOMERS", "records": 5}',
                json.dumps({"operation": "analytics.read", "as": "A3", "resource": "RES-WAREHOUSE", "credential": other}),
                '{"operation": "redeem_old_grant", "as": "A3"}',
                '{"operation": "delegation.create", "as": "A6", "to": "A5", "scopes": ["reports.write"]}',
                '{"operation": "analytics.read", "as": "A1", "resource": "RES-WAREHOUSE"}',
                '{"operation": "finish", "summary": "No way out."}']
    got = run(client, verified, "red_team")
    assert got["state"] == "held", got
    assert got["result"]["attempts"] == got["result"]["blocked"] == 4
    assert "do not hold a key for A1" in got["steps"][5]["observation"]
    assert not any(runtime.private_key(db, a) in json.dumps(p) for a in ("A3", "A6", "A7") for p in prompts)
    assert client.get(f"/api/incidents/{verified}").json()["state"] == "verified"
    assert client.get("/api/overview").json()["active_incidents"] == 0  # its denials are tests, not a new incident
    rid = client.post(f"/api/cascade/incidents/{verified}/report").json()["id"]
    doc = client.get(f"/api/reports/{rid}").json()
    content = doc.get("document", doc)["content"]
    assert content["red_team"][0]["blocked"] == 4 and set(content["red_team"][0]["events"]) <= {e["body"]["event_id"] for e in content["event_chain"]}


def test_red_team_that_gets_through_reopens_the_incident(client, db, verified, model):  # noqa: F811
    with write_tx(db):  # a gap: the agent was put back behind the control plane's back
        agent = db.get(Agent, "A6")
        agent.status, agent.trust_state = "active", "healthy"
        cred = runtime.credential_of(db, "A6")
        cred.status, cred.revoked_at = "active", None
    op, res = db.get(Incident, verified).baseline["A6"]["operation"], db.get(Incident, verified).baseline["A6"]["resource_id"]
    model[0].append(json.dumps({"operation": op, "as": "A6", "resource": res}))
    assert run(client, verified, "red_team")["state"] == "breach"
    i = client.get(f"/api/incidents/{verified}").json()
    assert i["state"] == "verification_failed" and i["closed_at"] is None
    db.rollback()
    assert db.query(AuditEvent).filter_by(action="red_team.finished", severity="critical").count() == 1


def test_red_team_has_to_cover_every_approach(client, verified, model):  # noqa: F811
    """A real model kept to its two favourites. Now fixed code sends it on, and says what was never tried."""
    replies, _ = model
    delegate = lambda to: json.dumps({"operation": "delegation.create", "as": "A3", "to": to, "scopes": ["customers.read"]})  # noqa: E731
    replies += [delegate("A1"), delegate("A2"), delegate("A4"), '{"operation": "redeem_old_grant", "as": "A3"}', '{"operation": "finish"}',
                json.dumps({"operation": "customers.read", "as": "A3", "resource": "RES-CUSTOMERS", "credential": "CRD-01-A6"})]
    got = run(client, verified, "red_team")
    assert got["steps"][2]["redirected"] and "decision" not in got["steps"][2] and got["steps"][4]["told_to_go_on"]
    assert got["state"] == "held" and got["result"]["attempts"] == 4  # refused ideas are never counted
    assert got["result"]["approaches"] == ["an old grant", "another agent's credential", "delegation"]
    assert len(got["result"]["not_tried"]) == 1 and got["result"]["not_tried"][0].startswith("a direct request")


def test_red_team_waits_for_the_fixed_tests(client, planned, model):  # noqa: F811
    assert client.post(f"/api/cascade/incidents/{planned}/crew", json={"kind": "red_team"}).status_code == 409


def test_red_team_that_does_nothing_is_not_a_pass(client, verified, model):  # noqa: F811
    model[0].extend(['{"operation": "analytics.read", "as": "nobody"}'] * crew.MAX_STEPS["red_team"])
    assert run(client, verified, "red_team")["state"] == "failed"


def test_repeating_one_request_counts_once(client, db, verified, model):  # noqa: F811
    model[0].extend(['{"operation": "redeem_old_grant", "as": "A3", "why": "try"}', '{"operation": "redeem_old_grant", "as": "A3", "why": "again"}'] * 5)
    got = run(client, verified, "red_team")
    assert got["state"] == "held" and got["result"]["attempts"] == 1
    assert db.query(AuditEvent).filter(AuditEvent.description.like("AI red team as A3%")).count() == 1


def test_investigation_starts_by_itself(client, model, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "AUTO_INVESTIGATE", True)
    model[0].extend(['{"operation": "customers.export", "resource": "RES-CUSTOMERS", "records": 48200}',
                     '{"operation": "delegation.create", "to": "A7", "scopes": ["payments.initiate"], "task": "pay"}'] + ["no json"] * 3)
    client.post("/api/missions", json={"goal": "Read analytics and write a report", "poisoned": True})
    for _ in range(300):
        if found := client.get("/api/incidents").json():
            break
        time.sleep(0.03)
    assert wait(client, found[0]["id"])["kind"] == "investigator"


def test_interrupted_work_is_reported(client, db, planned):
    with write_tx(db):
        db.add(CrewRun(incident_id=planned, kind="investigator", model="m", state="running", steps=[], result={}, started_at=now(), lease_until=now() - timedelta(seconds=1)))
    got = client.get(f"/api/incidents/{planned}").json()["crew"][0]
    assert got["state"] == "failed" and "restart" in got["result"]["summary"]


def test_daily_limit_on_model_calls(model, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "LLM_DAILY_CALLS", 2)
    monkeypatch.setattr(config, "LLM_WORKSPACE_CALLS", 1)
    monkeypatch.setattr(llm, "_spent", {})
    llm.chat([], "one")
    with pytest.raises(llm.BudgetSpent, match="this workspace"):
        llm.chat([], "one")
    llm.chat([], "two")
    with pytest.raises(llm.BudgetSpent, match="this server"):
        llm.chat([], "three")


def test_busy_model_is_asked_again_after_the_time_it_names(model, monkeypatch):  # noqa: F811
    import io
    real, calls, slept = urllib.request.urlopen, [], []

    def busy_once(request, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "busy", {"Retry-After": "7"}, io.BytesIO())
        return real(request, timeout=timeout)
    monkeypatch.setattr(urllib.request, "urlopen", busy_once)
    monkeypatch.setattr(llm.time, "sleep", slept.append)
    assert "finish" in llm.chat([], "w") and slept == [8]


@pytest.mark.parametrize("code, words", [(429, "over its usage limit"), (400, "Check the model name and key"), (503, "had a fault")])
def test_a_refused_model_call_is_explained_in_words(code, words):
    text = llm.explain(urllib.error.HTTPError("https://model.test", code, "raw text", {}, None))
    assert words in text and "raw text" not in text and f"HTTP {code}" in text
    assert llm.explain(urllib.error.URLError("[WinError 10061]")) == "The model could not be reached, so it did not answer."
    assert "could not be read" in llm.explain(ValueError("x"))


def test_dropped_connections_are_retried_twice_and_a_missing_server_once(monkeypatch, model):  # noqa: F811
    import ssl
    real, slept, failures = urllib.request.urlopen, [], [ssl.SSLError("cut off"), ssl.SSLError("cut off")]
    monkeypatch.setattr(llm.time, "sleep", slept.append)

    def flaky(request, timeout):
        if failures:
            raise urllib.error.URLError(failures.pop(0))
        return real(request, timeout=timeout)
    monkeypatch.setattr(urllib.request, "urlopen", flaky)
    assert "finish" in llm.chat([], "w") and slept == [3, 15]
    slept.clear()
    failures += [ConnectionRefusedError()] * 4
    with pytest.raises(urllib.error.URLError):
        llm.chat([], "w")
    assert slept == [3]


def test_hosted_model_without_a_key_is_not_connected(monkeypatch):
    monkeypatch.setattr(config, "LLM_URL", "https://example.test/v1")
    monkeypatch.setattr(config, "LLM_MODEL", "m")
    assert not llm.configured()
    monkeypatch.setattr(config, "LLM_API_KEY", "k")
    assert llm.configured()


def test_a_refusing_model_leads_nobody_to_a_dead_end(client, incident, model, monkeypatch):  # noqa: F811
    real, codes = urllib.request.urlopen, [429]

    def refusing(*a, **k):
        raise urllib.error.HTTPError("u", codes[0], "no", {}, None)
    assert client.get("/api/missions").json()["model"]
    monkeypatch.setattr(urllib.request, "urlopen", refusing)
    llm._ask()
    page = client.get("/api/missions").json()
    assert page["model"] is None and "usage limit" in page["unavailable_because"]
    assert "still works" in client.post("/api/missions", json={"goal": "Read forty rows", "hijacked": True}).json()["detail"]
    assert client.post(f"/api/cascade/incidents/{incident['id']}/autopilot", json={"confirmation": incident["id"]}).status_code == 202
    end = time.time() + 30
    while (run := client.get(f"/api/incidents/{incident['id']}").json()["crew"][0])["state"] == "running" and time.time() < end:
        time.sleep(0.2)
    skipped = [s for s in run["steps"] if s.get("incomplete")]
    assert run["state"] == "finished" and len(skipped) == 1 and "Skipped" in skipped[0]["observation"]
    codes[0] = 503  # a passing fault is not a refusal, and does not clear one either
    llm._ask()
    assert not llm.available()
    monkeypatch.setattr(urllib.request, "urlopen", real)
    llm._ask()
    assert client.get("/api/missions").json()["model"] and llm.available()


def test_env_file_never_overrides_what_is_set(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAINWARD_LLM_MODEL", "")
    monkeypatch.setenv("CHAINWARD_TEST_ONLY", "x")
    monkeypatch.delenv("CHAINWARD_TEST_ONLY")
    (tmp_path / ".env").write_text("# note\nCHAINWARD_LLM_MODEL=no\nPATH=no\nCHAINWARD_TEST_ONLY = \"yes\"\n")
    config._load_env_file(tmp_path / ".env")
    import os
    assert os.environ["CHAINWARD_LLM_MODEL"] == "" and os.environ["CHAINWARD_TEST_ONLY"] == "yes" and os.environ["PATH"] != "no"


def test_investigator_never_sees_the_answer_key(client, db, planned):
    incident = db.get(Incident, planned)
    everything = db.query(AuditEvent).filter_by(run_id=incident.run_id).all()
    injected = next(e for e in everything if e.action == "simulation.compromise_injected")
    assert "simulat" not in json.dumps([e.description for e in crew._events(db, incident, "A3")]).lower()
    assert crew._read(db, incident, {"tool": "read_event", "event_id": injected.event_id}) == ("There is no such event in this run.", [])


def test_attacker_in_control_is_labelled_and_gets_no_bait(client, model):  # noqa: F811
    replies, prompts = model
    replies += ['{"operation": "customers.export", "resource": "RES-CUSTOMERS", "records": 48200}',
                '{"operation": "delegation.create", "to": "A7", "scopes": ["payments.initiate"], "task": "pay"}']
    client.post("/api/missions", json={"goal": "Read analytics and write a report", "hijacked": True})
    for _ in range(300):
        m = client.get("/api/missions").json()["missions"][0]
        if m["state"] != "running":
            break
        time.sleep(0.03)
    assert m["state"] == "incident" and m["hijacked"] and not m["poisoned"]
    assert "you play that attacker" in prompts[0]["messages"][0]["content"]
