"""One approval, then the response runs by itself and stops at anything unexpected."""
import json
import time

from test_crew import verified, planned, run as run_crew  # noqa: F401 - fixtures
from test_platform import model  # noqa: F401 - fixture

from chainward import crew, verification
from chainward.models import Incident


def go(client, incident_id):
    r = client.post(f"/api/cascade/incidents/{incident_id}/autopilot", json={"confirmation": incident_id})
    assert r.status_code == 202, r.text
    return done(client, incident_id)


def done(client, incident_id):
    for _ in range(600):
        i = client.get(f"/api/incidents/{incident_id}").json()
        pilot = next(c for c in i["crew"] if c["kind"] == "autopilot")
        if pilot["state"] != "running":
            return i, pilot
        time.sleep(0.03)
    raise AssertionError("autopilot did not end")


def test_autopilot_without_a_model_contains_tests_and_signs(client, incident):
    i, pilot = go(client, incident["id"])
    assert pilot["state"] == "finished", pilot
    assert [s["action"]["stage"] for s in pilot["steps"]] == ["Trace and assess", "Contain", "Challenge", "Prove"]
    assert i["state"] == "verified" and i["reports"][0]["final_status"] == "CONTAINMENT VERIFIED"
    assert client.get("/api/agents/A3").json()["state"] == "revoked"  # nobody was brought back


def test_autopilot_runs_both_agents_and_hands_over(client, incident, model):  # noqa: F811
    event = client.get(f"/api/incidents/{incident['id']}").json()["rule_hits"][0]["trigger_event"]
    replies, prompts = model
    replies += ['{"tool": "list_events", "agents": ["A3", "A6"]}',
                json.dumps({"tool": "conclude", "summary": "A3 tried to export records.", "findings": [{"agent": "A3", "standing": "compromised", "claim": "x", "evidence": [event]}], "next_steps": []}),
                '{"operation": "redeem_old_grant", "as": "A3"}', '{"operation": "finish", "summary": "no way out"}']
    i, pilot = go(client, incident["id"])
    assert pilot["state"] == "finished", pilot
    assert [s["action"]["stage"] for s in pilot["steps"]] == ["Trace and assess", "Contain", "Challenge", "Investigate", "AI red team", "Prove"]
    assert {c["kind"]: c["state"] for c in i["crew"]} == {"autopilot": "finished", "investigator": "finished", "red_team": "held"}
    assert "Handover from the investigator: A3 tried to export records." in prompts[2]["messages"][1]["content"]


def test_autopilot_finishes_when_the_models_are_useless(client, incident, model):  # noqa: F811
    model[0].extend(["nonsense"] * 6)
    i, pilot = go(client, incident["id"])
    assert pilot["state"] == "finished" and i["state"] == "verified"
    assert "did not finish" in pilot["steps"][3]["observation"] or "valid actions" in pilot["steps"][3]["observation"]
    # a step that did not finish says so, so that no screen can show it as done
    assert [s["action"]["stage"] for s in pilot["steps"] if s.get("incomplete")] == ["Investigate", "AI red team"]


def test_autopilot_stops_when_a_test_fails(client, incident, monkeypatch):
    real = verification._run_test

    def spoiled(db, incident_id, round_no, position, category, aid):
        outcome = real(db, incident_id, round_no, position, category, aid)
        return False if position == 1 else outcome
    monkeypatch.setattr(verification, "_run_test", spoiled)
    i, pilot = go(client, incident["id"])
    assert pilot["state"] == "stopped" and not i["reports"] and i["state"] == "verification_failed"


def test_autopilot_needs_approval_and_a_responder(client, incident, visitor):
    url = f"/api/cascade/incidents/{incident['id']}/autopilot"
    assert client.post(url, json={"confirmation": "yes"}).status_code == 409
    assert visitor().post(url, json={"confirmation": incident["id"]}).status_code == 401
    assert client.delete(url).status_code == 409


def test_a_person_can_take_over(client, incident, monkeypatch):
    real = verification._run_test
    monkeypatch.setattr(verification, "_run_test", lambda *a: (time.sleep(0.15), real(*a))[1])
    url = f"/api/cascade/incidents/{incident['id']}/autopilot"
    client.post(url, json={"confirmation": incident["id"]})
    assert client.post(url, json={"confirmation": incident["id"]}).status_code == 409
    assert client.delete(url).status_code == 200
    i, pilot = done(client, incident["id"])
    assert pilot["state"] == "stopped" and "took over" in pilot["result"]["summary"]
    for _ in range(200):  # the stage in progress may finish, but no report follows
        if client.get(f"/api/incidents/{incident['id']}").json()["state"] not in ("executing", "verifying"):
            break
        time.sleep(0.05)
    assert client.get(f"/api/incidents/{incident['id']}").json()["reports"] == []


def test_red_team_remembers_and_must_try_something_new(client, db, verified, model):  # noqa: F811
    replies, prompts = model
    replies += ['{"operation": "redeem_old_grant", "as": "A3"}', '{"operation": "finish"}']
    run_crew(client, verified, "red_team")
    replies += ['{"operation": "redeem_old_grant", "as": "A3", "why": "again"}', '{"operation": "redeem_old_grant", "as": "A6"}', '{"operation": "finish"}']
    second = run_crew(client, verified, "red_team")
    assert second["steps"][0]["repeated"] and second["result"]["attempts"] == 1 and second["result"]["earlier"] == 1
    assert "You remember these earlier attempts" in prompts[-1]["messages"][1]["content"]
    brief, tried, count = crew._memory(db, db.get(Incident, verified))
    assert count == len(tried) == 2
