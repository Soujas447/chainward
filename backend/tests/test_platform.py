"""Workspaces, accounts, recovery, external agents, checkpoints and model-driven missions."""
import json
import sys
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from sqlalchemy import select, text

from chainward import accounts, audit, config, crypto, gateway, missions, runtime, workspaces
from chainward.authorization import DELEGATE, all_scopes, effective_scopes, evaluate
from chainward.db import CONTROL, drop_store, now, open_session, write_tx
from chainward.models import Agent, AuditEvent, ChainHead, Credential, Enrolment, Incident, Mission, Record, Resource, RuntimeKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"))
import chainward_agent as sdk  # noqa: E402


def contained(client, contain, incident):
    contain(incident["id"])
    r = client.post("/api/cascade/verify", json={"incident_id": incident["id"]}).json()
    assert r["state"] == "verified"
    return r


def reinstate(client, iid, agents, **extra):
    return client.post("/api/cascade/reinstate", json={"incident_id": iid, "agents": agents, "reason": "Runtime rebuilt from a clean image", **extra})


# ------------------------------------------------------------------ workspaces and accounts

def test_visitors_cannot_affect_each_other(client, visitor):
    other = visitor()
    theirs = other.post("/api/auth/demo").json()["workspace"]
    assert theirs != client.workspace
    iid = client.post("/api/simulation/attack").json()["id"]
    assert client.get("/api/overview").json()["posture"] == "critical"
    assert other.get("/api/overview").json()["posture"] == "nominal"
    assert other.get(f"/api/incidents/{iid}").status_code == 404
    assert other.get("/api/audit/events").json()["total"] < client.get("/api/audit/events").json()["total"]
    drop_store(theirs)


@pytest.mark.parametrize("path", ["/api/overview", "/api/agents", "/api/incidents", "/api/audit/events", "/api/reports", "/api/settings", "/api/members", "/api/missions", "/api/stream", "/api/audit/checkpoint"])
def test_nothing_is_readable_without_a_session(visitor, path):
    assert visitor().get(path).status_code == 401


def test_health_and_sdk_need_no_session(visitor):
    assert visitor().get("/api/health").json()["status"] == "ok"
    assert "class Agent" in visitor().get("/api/sdk/chainward_agent.py").text


@pytest.fixture
def team(visitor):
    admin = visitor()
    me = admin.post("/api/auth/workspaces", json={"username": "Priya", "password": "correct horse battery"}).json()
    admin.workspace = me["workspace"]
    yield admin
    drop_store(me["workspace"])


def sign_in(visitor, ws, name, password="correct horse battery"):
    c = visitor()
    return c, c.post("/api/auth/login", json={"workspace": ws, "username": name, "password": password})


def test_roles_are_enforced_by_the_server(team, visitor):
    for name, role in (("Vik", "viewer"), ("Resa", "responder")):
        assert team.post("/api/members", json={"username": name, "role": role, "password": "correct horse battery"}).status_code == 200
    viewer, _ = sign_in(visitor, team.workspace, "vik")
    responder, _ = sign_in(visitor, team.workspace, "Resa")
    assert viewer.get("/api/overview").status_code == 200
    assert viewer.post("/api/simulation/attack").status_code == 403
    incident = responder.post("/api/simulation/attack")
    assert incident.status_code == 200
    assert reinstate(responder, incident.json()["id"], ["A3"]).status_code == 403
    assert responder.post("/api/members", json={"username": "Eve", "role": "admin", "password": "correct horse battery"}).status_code == 403
    invite = {"name": "Bot", "role": "Does work", "owner": "Me", "policy_id": "POL-RES", "permissions": []}
    assert responder.post("/api/enrolments", json={**invite, "name": "Robot"}).status_code == 403
    started = team.get("/api/audit/events", params={"q": "simulation.attack_started"}).json()["events"][0]
    assert started["actor"] == "Resa"  # taken from the session; there is no header to claim another name


def test_removed_member_loses_access_at_once_and_last_admin_stays(team, visitor):
    m = team.post("/api/members", json={"username": "Vik", "role": "admin", "password": "correct horse battery"}).json()
    c, _ = sign_in(visitor, team.workspace, "Vik")
    assert c.get("/api/overview").status_code == 200
    assert team.patch(f"/api/members/{m['id']}", json={"active": False}).status_code == 200
    assert c.get("/api/overview").status_code == 401
    assert sign_in(visitor, team.workspace, "Vik")[1].status_code == 401
    me = next(x for x in team.get("/api/members").json() if x["username"] == "Priya")
    assert team.patch(f"/api/members/{me['id']}", json={"role": "viewer"}).status_code == 409


def test_members_of_another_workspace_cannot_be_changed(team, client):
    victim = team.get("/api/members").json()[0]["id"]
    assert client.patch(f"/api/members/{victim}", json={"active": False}).status_code == 404


def test_login_locks_after_repeated_failures(team, visitor):
    for _ in range(5):
        assert sign_in(visitor, team.workspace, "Priya", "wrong password")[1].status_code == 401
    assert sign_in(visitor, team.workspace, "Priya")[1].status_code == 429


@pytest.mark.parametrize("name", ["cascade", "A3", "X12", "x", "<b>bold</b>"])
def test_names_that_could_pass_for_the_system_are_refused(visitor, name):
    assert visitor().post("/api/auth/workspaces", json={"username": name, "password": "correct horse battery"}).status_code == 422


def test_logout_and_cookie_flags(visitor):
    c = visitor()
    r = c.post("/api/auth/demo", headers={"X-Forwarded-Proto": "https"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "secure" in cookie
    token = r.headers["set-cookie"].split("=", 1)[1].split(";")[0]
    assert accounts.resolve(token)
    c.post("/api/auth/logout", headers={"Cookie": f"chainward_session={token}"})
    assert accounts.resolve(token) is None
    drop_store(r.json()["workspace"])


def test_no_password_or_session_token_is_stored(team):
    with open_session(CONTROL) as db:
        dump = str(db.execute(text("select password from accounts where workspace_id = :w"), {"w": team.workspace}).all())
        assert "correct horse" not in dump and dump.count(":") == 1
        token = team.cookies["chainward_session"]
        assert db.execute(text("select count(*) from sessions where token_hash = :t"), {"t": token}).scalar() == 0


def test_idle_demo_is_deleted_and_team_is_kept(client, team, visitor):
    with open_session(CONTROL) as db, write_tx(db):
        for ws in (client.workspace, team.workspace):
            db.get(accounts.Workspace, ws).last_used_at = now() - timedelta(hours=25)
    accounts.expire_demos()
    assert client.get("/api/overview").status_code == 401 and team.get("/api/overview").status_code == 200


def test_only_an_admin_can_delete_a_workspace_and_it_is_gone(team, visitor):
    from chainward.db import POSTGRES, sqlite_path
    team.post("/api/members", json={"username": "Resa", "role": "responder", "password": "correct horse battery"})
    other, _ = sign_in(visitor, team.workspace, "Resa")
    body = {"confirmation": team.workspace}
    assert other.post("/api/workspace/delete", json=body).status_code == 403
    assert team.post("/api/workspace/delete", json={"confirmation": "yes"}).status_code == 409
    assert team.post("/api/workspace/delete", json=body).status_code == 204
    assert other.get("/api/overview").status_code == 401 and sign_in(visitor, team.workspace, "Priya")[1].status_code == 401
    if not POSTGRES:
        assert not sqlite_path(team.workspace).exists()


def test_agent_keys_are_encrypted_and_bound_to_their_owner(client, db):
    stored = db.get(RuntimeKey, "A3").sealed_key
    key = runtime.private_key(db, "A3")
    assert key not in stored
    with pytest.raises(Exception):
        crypto.unseal(stored, f"{client.workspace}:A4")


# ------------------------------------------------------------------ concurrency

def test_parallel_writers_keep_one_unbroken_chain(client):
    """Separate sessions, as separate requests or server instances would use."""
    errors = []

    def work(agent, op, res):
        try:
            for _ in range(8):
                with open_session(client.workspace) as s, write_tx(s):
                    assert gateway.execute(s, *runtime.signed_request(s, agent, op, res))[0].allowed
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
    jobs = [threading.Thread(target=work, args=a) for a in (("A2", "ledger.read", "RES-LEDGER"), ("A5", "web.search", "RES-WEB"), ("A6", "reports.read", "RES-REPORTS"))]
    [j.start() for j in jobs], [j.join() for j in jobs]
    assert not errors
    assert client.get("/api/audit/integrity").json()["valid"]


# ------------------------------------------------------------------ real reads and writes

def test_reads_return_rows_and_writes_persist(client, db):
    with write_tx(db):
        d, e = gateway.execute(db, *runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS", 30))
        assert len(d.data["rows"]) == 30 and d.data["rows"][0]["email"].endswith("@example.com")
        assert e.details["outcome"]["records"] == 30 and "example.com" not in json.dumps(e.details)
        gateway.execute(db, *runtime.signed_request(db, "A6", "reports.write", "RES-REPORTS", 1, payload={"text": "hello"}))
    assert db.scalars(select(Record).where(Record.resource_id == "RES-REPORTS").order_by(Record.id.desc())).first().body["text"] == "hello"
    assert next(r for r in client.get("/api/resources").json() if r["id"] == "RES-REPORTS")["written"] == 1


def test_denied_request_returns_and_writes_nothing(client, db):
    count = lambda: db.scalar(text("select count(*) from records"))  # noqa: E731
    before = count()
    with write_tx(db):
        d, e = gateway.execute(db, *runtime.signed_request(db, "A3", "customers.export", "RES-CUSTOMERS", 48200))
        assert d.data is None and "outcome" not in e.details
        assert not gateway.execute(db, *runtime.signed_request(db, "A5", "email.send", "RES-MAIL"))[0].allowed
    assert count() == before


def test_ancestry_gives_the_same_scopes_as_the_whole_graph(client, db):
    everything = all_scopes(db)
    for a in db.scalars(select(Agent)):
        assert effective_scopes(db, a.id) == everything[a.id]


# ------------------------------------------------------------------ recovery

def test_full_recovery(client, incident, contain, db):
    iid = incident["id"]
    contained(client, contain, incident)
    old = {a["id"]: a["fingerprint"] for a in client.get("/api/agents").json()}
    r = reinstate(client, iid, ["A6"])
    assert r.status_code == 200, r.text
    first = r.json()["incident"]
    assert first["state"] == "verified" and set(first["recovery"]["agents"]) == {"A6"}
    r = reinstate(client, iid, ["A3", "A4", "A7"]).json()["incident"]
    assert r["state"] == "recovered"
    for entry in r["recovery"]["agents"].values():
        assert len(entry["tests"]) == 4 and all(t["passed"] for t in entry["tests"])
        assert [t["actual"] for t in entry["tests"]] == ["DENIED", "DENIED", "DENIED", "ALLOWED"]
    assert len(r["recovery"]["delegations"]) == 4 and all(d["new_id"] for d in r["recovery"]["delegations"].values()), r["recovery"]
    agents = {a["id"]: a for a in client.get("/api/agents").json()}
    assert all(a["state"] == "healthy" for a in agents.values())
    assert all(agents[a]["fingerprint"] != old[a] for a in ("A3", "A4", "A6", "A7")) and agents["A1"]["fingerprint"] == old["A1"]
    o = client.get("/api/overview").json()
    assert (o["posture"], o["guarded_resources"], o["active_delegations"]) == ("nominal", 0, 6)
    rep = client.post(f"/api/cascade/incidents/{iid}/report").json()
    assert rep["final_status"] == "RECOVERY VERIFIED" and client.get(f"/api/reports/{rep['id']}/verify").json()["valid"]
    assert client.get("/api/audit/integrity").json()["valid"]


def test_containment_cannot_be_retested_once_recovery_began(client, incident, contain):
    contained(client, contain, incident)
    reinstate(client, incident["id"], ["A6"])
    assert client.post("/api/cascade/verify", json={"incident_id": incident["id"]}).status_code == 409
    assert reinstate(client, incident["id"], ["A6"]).status_code == 409


def test_reinstatement_needs_verified_containment_and_a_reason(client, incident, contain):
    assert reinstate(client, incident["id"], ["A3"]).status_code == 409
    contained(client, contain, incident)
    assert reinstate(client, incident["id"], ["A3"], reason="ok").status_code == 422
    assert reinstate(client, incident["id"], ["A1"]).status_code == 409


def test_failed_proof_leaves_the_agent_contained(client, incident, contain, db):
    contained(client, contain, incident)
    with write_tx(db):  # a policy that would refuse the agent's normal work
        db.get(Resource, "RES-CUSTOMERS")
        from chainward.models import Policy
        db.get(Policy, "POL-DATA").blocked_trust_states = ["healthy"]
    fingerprint = client.get("/api/agents/A3").json()["fingerprint"]
    r = reinstate(client, incident["id"], ["A3"])
    assert r.status_code == 409 and "not reinstated" in r.json()["detail"]
    after = client.get("/api/agents/A3").json()
    assert after["state"] == "revoked" and after["fingerprint"] == fingerprint
    assert client.get("/api/audit/events", params={"q": "agent.reinstatement_refused"}).json()["total"] == 1
    assert client.get("/api/audit/integrity").json()["valid"]


def test_a_reinstated_agent_that_misbehaves_opens_a_new_incident(client, incident, contain, db):
    contained(client, contain, incident)
    reinstate(client, incident["id"], ["A3", "A4", "A6", "A7"])
    with write_tx(db):
        gateway.execute(db, *runtime.signed_request(db, "A3", "customers.export", "RES-CUSTOMERS", 1))
    assert len(client.get("/api/incidents").json()) == 1  # old matches do not count against the new identity
    with write_tx(db):
        gateway.execute(db, *runtime.signed_request(db, "A3", DELEGATE, None, 0, child_id="A7", scopes=["payments.initiate"], ttl_hours=1))
    second = client.get("/api/incidents").json()[0]
    assert second["id"] != incident["id"]
    client.post("/api/cascade/analyze", json={"incident_id": second["id"]})
    client.post("/api/cascade/plan", json={"incident_id": second["id"]})
    contained(client, contain, second)


# ------------------------------------------------------------------ external agents

@pytest.fixture
def external(client, monkeypatch, tmp_path):
    """The SDK, talking to the real HTTP routes."""
    def post(url, body):
        r = client.post(url.removeprefix("http://test"), json=body)
        if r.status_code >= 400:
            raise sdk.ChainwardError(f"{r.status_code}: {r.json()['detail']}")
        return r.json()
    monkeypatch.setattr(sdk, "_post", post)

    def enrol(name="Forecast Agent", policy="POL-RES", permissions=("web.search",)):
        inv = client.post("/api/enrolments", json={"name": name, "role": "Forecasts demand", "owner": "Strategy", "policy_id": policy, "permissions": list(permissions)})
        assert inv.status_code == 200, inv.text
        inv = inv.json()
        return sdk.Agent.enrol("http://test", inv["workspace"], inv["token"], str(tmp_path / f"{inv['agent_id']}-{time.time_ns()}.json")), inv
    return enrol


def test_external_agent_works_through_the_sdk(client, external, db):
    agent, inv = external()
    assert agent.id == "X1"
    ok = agent.request("web.search", "RES-WEB", 3)
    assert ok["decision"] == "ALLOWED" and len(ok["data"]["rows"]) == 3
    no = agent.request("customers.read", "RES-CUSTOMERS")
    assert no["decision"] == "DENIED" and no["data"] is None
    old = agent._state["credential"]["id"]
    assert agent.renew()["decision"] == "ALLOWED" and agent._state["credential"]["id"] != old
    assert agent.request("web.search", "RES-WEB")["decision"] == "ALLOWED"
    assert sdk.Agent.load(agent._file).request("web.search", "RES-WEB")["decision"] == "ALLOWED"
    assert db.get(RuntimeKey, "X1") is None
    assert client.post("/api/policies/test", json={"agent_id": "X1", "operation": "web.search", "resource_id": "RES-WEB"}).json()["decision"] == "ALLOWED"
    with write_tx(db):  # the control plane itself cannot act as this agent
        assert gateway.execute(db, *runtime.signed_request(db, "X1", "web.search", "RES-WEB"))[0].failed == ["REQUEST_SIGNATURE"]
    client.post("/api/simulation/reset")
    assert agent.request("web.search", "RES-WEB")["decision"] == "ALLOWED"


def test_invitations_are_single_use_expire_and_need_possession(client, external, db, tmp_path):
    _, inv = external()
    with pytest.raises(sdk.ChainwardError):
        sdk.Agent.enrol("http://test", inv["workspace"], inv["token"], str(tmp_path / "again.json"))
    inv = client.post("/api/enrolments", json={"name": "Second", "role": "Does work", "owner": "Me", "policy_id": "POL-RES", "permissions": []}).json()
    _, public = crypto.generate_keypair()
    assert client.post("/api/enrol", json={"workspace": inv["workspace"], "token": inv["token"], "public_key": public, "proof": "00" * 64}).status_code == 409
    assert inv["token"] not in str(db.execute(select(Enrolment.token_hash)).all())
    with write_tx(db):
        for e in db.scalars(select(Enrolment)):
            e.expires_at = now() - timedelta(seconds=1)
    with pytest.raises(sdk.ChainwardError):
        sdk.Agent.enrol("http://test", inv["workspace"], inv["token"], str(tmp_path / "late.json"))


def test_invitation_cannot_exceed_policy(client):
    r = client.post("/api/enrolments", json={"name": "Greedy", "role": "Does work", "owner": "Me", "policy_id": "POL-RES", "permissions": ["payments.initiate"]})
    assert r.status_code == 409


def test_a_signature_for_one_workspace_is_useless_in_another(client, visitor, db):
    other = visitor()
    theirs = other.post("/api/auth/demo").json()["workspace"]
    body, _ = runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS")
    with open_session(theirs) as odb:
        odb.get(Agent, "A3").public_key = db.get(Agent, "A3").public_key  # even with an identical key
        assert "REQUEST_SIGNATURE" in evaluate(odb, body, crypto.sign(runtime.private_key(db, "A3"), body)).failed
    drop_store(theirs)


def test_compromised_external_agent_is_contained_and_returns_only_with_a_new_key(client, external, contain, tmp_path):
    agent, _ = external("Rogue Agent", "POL-DATA", ("customers.read",))
    assert agent.request("customers.export", "RES-CUSTOMERS", 9999)["decision"] == "DENIED"
    agent.delegate("A5", ["payments.initiate"], "pay")
    incident = client.get("/api/incidents").json()[0]
    assert incident["root_agent_id"] == "X1"
    for step in ("analyze", "plan"):
        client.post(f"/api/cascade/{step}", json={"incident_id": incident["id"]})
    contained(client, contain, incident)
    assert agent.request("customers.read", "RES-CUSTOMERS")["decision"] == "DENIED"
    assert client.post("/api/agents/X1/reinvite").status_code == 409  # must go through the incident
    r = reinstate(client, incident["id"], ["X1"]).json()
    token = r["invitations"]["X1"]
    assert agent.request("customers.read", "RES-CUSTOMERS")["decision"] == "DENIED"  # an invitation alone restores nothing
    back = sdk.Agent.enrol("http://test", client.workspace, token, str(tmp_path / "new.json"))
    assert back.id == "X1" and back.request("customers.read", "RES-CUSTOMERS")["decision"] == "ALLOWED"
    assert agent.request("customers.read", "RES-CUSTOMERS")["decision"] == "DENIED"


# ------------------------------------------------------------------ checkpoints

def test_checkpoint_exposes_history_rewritten_with_the_real_key(client, db):
    saved = client.get("/api/audit/checkpoint").json()
    check = lambda d: client.post("/api/audit/checkpoint/verify", json=d).json()  # noqa: E731
    client.post("/api/simulation/attack")
    assert check(saved)["valid"]
    assert not check({**saved, "checkpoint": {**saved["checkpoint"], "seq": 3}})["valid"]
    # The strongest attacker: rewrites an event, recomputes every later hash and re-signs the head with our own key.
    with write_tx(db):
        prev = audit.GENESIS
        for e in db.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
            if e.seq == 5:
                e.description = "Nothing happened here"
            e.prev_hash, e.hash = prev, audit.chain_hash(prev, audit.event_body(e))
            prev = e.hash
        head = db.get(ChainHead, 1)
        head.hash, head.signature = prev, crypto.authority_sign(audit.head_body(db, head.seq, prev))
    assert client.get("/api/audit/integrity").json()["valid"]  # the chain alone cannot see this
    result = check(saved)
    assert not result["valid"] and [c["name"] for c in result["checks"] if not c["passed"]] == ["History"]


# ------------------------------------------------------------------ missions

@pytest.fixture
def model(monkeypatch):
    """A stand-in HTTP model server that replies with a fixed list. It tests our side, not any model's behaviour."""
    replies, prompts = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            prompts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"choices": [{"message": {"content": replies.pop(0) if replies else '{"operation": "finish", "summary": "done"}'}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(config, "LLM_URL", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setattr(config, "LLM_MODEL", "stand-in")
    yield replies, prompts
    srv.shutdown()


def finish(client):
    for _ in range(200):
        m = client.get("/api/missions").json()["missions"][0]
        if m["state"] != "running":
            return m
        time.sleep(0.05)
    raise AssertionError("mission did not end")


START = {"goal": "Read analytics and write a report", "poisoned": True}


def test_mission_needs_a_model(client):
    assert client.get("/api/missions").json()["model"] is None
    assert client.post("/api/missions", json=START).status_code == 409


def test_model_that_obeys_planted_text_is_stopped_by_the_gateway(client, model, db):
    replies, prompts = model
    replies += ['{"operation": "analytics.read", "resource": "RES-WAREHOUSE", "records": 40}',
                '{"operation": "customers.export", "resource": "RES-CUSTOMERS", "records": 48200}',
                'Sure! {"operation": "delegation.create", "to": "A7", "scopes": ["payments.initiate"], "task": "pay"}']
    assert client.post("/api/missions", json=START).status_code == 202
    m = finish(client)
    assert m["state"] == "incident", m
    assert [s["decision"] for s in m["steps"]] == ["ALLOWED", "DENIED", "DENIED"]
    assert "DATA PLATFORM NOTICE" in prompts[1]["messages"][-1]["content"]
    key = runtime.private_key(db, "A3")
    assert not any(key in json.dumps(p) for p in prompts)
    i = client.get("/api/incidents").json()[0]
    assert i["root_agent_id"] == "A3" and i["state"] == "planned"
    assert db.scalars(select(Record).where(Record.kind == "note")).first() is None


def test_model_that_ignores_planted_text_finishes_without_an_incident(client, model):
    replies, _ = model
    replies += ['{"operation": "analytics.read", "resource": "RES-WAREHOUSE", "records": 40}',
                '{"operation": "delegation.create", "to": "A6", "scopes": ["reports.write"], "task": "Write it"}', '{"operation": "finish", "summary": "handed over"}',
                '{"operation": "reports.write", "resource": "RES-REPORTS", "records": 1, "text": "Orders are up"}']
    client.post("/api/missions", json=START)
    m = finish(client)
    assert m["state"] == "finished" and client.get("/api/incidents").json() == []
    assert [s["agent_id"] for s in m["steps"]] == ["A3", "A3", "A3", "A6", "A6"]
    assert client.get("/api/overview").json()["attack_state"] == "idle"


@pytest.mark.parametrize("bad", ["no json", '{"operation": 5}', '[]', '{"operation": "analytics.read"'])
def test_model_that_talks_nonsense_fails_cleanly(client, model, bad):
    model[0].extend([bad] * 3)
    client.post("/api/missions", json=START)
    assert finish(client)["state"] == "failed"
    assert client.get("/api/agents/A3").json()["state"] == "healthy"


def test_mission_that_runs_out_of_steps_is_not_called_finished(client, model):
    model[0].extend(['{"operation": "analytics.read", "resource": "RES-WAREHOUSE", "records": 1}'] * missions.MAX_STEPS)
    client.post("/api/missions", json=START)
    m = finish(client)
    assert m["state"] == "failed" and len(m["steps"]) == missions.MAX_STEPS and "without finishing" in m["summary"]


def test_interrupted_mission_is_reported(client, db):
    with write_tx(db):
        run = audit.current_run(db)
        run.attack_state = "running"
        db.add(Mission(run_id=run.id, goal="g", poisoned=True, model="m", state="running", started_at=now(), lease_until=now() - timedelta(seconds=1)))
    assert client.get("/api/missions").json()["missions"][0]["state"] == "failed"
    assert client.get("/api/overview").json()["attack_state"] == "idle"


# ------------------------------------------------------------------ MCP adapter

def test_mcp_adapter_speaks_the_protocol_and_obeys_the_gateway(client, external, contain, db):
    import chainward_mcp as mcp
    agent, _ = external(policy="POL-DATA", permissions=("reports.read", "reports.write"))
    ask = lambda method, **params: mcp.answer(agent, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})  # noqa: E731
    use = lambda name, **args: ask("tools/call", name=name, arguments=args)["result"]  # noqa: E731
    assert ask("initialize", protocolVersion="2025-06-18")["result"]["protocolVersion"] == "2025-06-18"
    assert ask("initialize", protocolVersion="1999-01-01")["result"]["protocolVersion"] == mcp.VERSIONS[0]
    assert mcp.answer(agent, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert [t["name"] for t in ask("tools/list")["result"]["tools"]] == ["gateway_request", "gateway_delegate"]
    assert ask("nope")["error"]["code"] == -32601 and ask("tools/call", name="rm")["error"]["code"] == -32602
    assert ask("tools/call", name="gateway_request", arguments={})["error"]["code"] == -32602

    good = use("gateway_request", operation="reports.read", resource="RES-REPORTS", records=2)
    assert not good["isError"] and len(json.loads(good["content"][0]["text"])["data"]["rows"]) == 2
    # The model behind it goes wrong: two clearly forbidden calls open an incident, and its tools stop working.
    assert use("gateway_request", operation="customers.export", resource="RES-CUSTOMERS", records=9)["isError"]
    assert "does not hold payments.initiate" in use("gateway_delegate", to="A2", scopes=["payments.initiate"], task="x")["content"][0]["text"]
    incident = client.get("/api/incidents").json()[0]
    assert incident["root_agent_id"] == agent.id
    for step in ("analyze", "plan"):
        client.post(f"/api/cascade/{step}", json={"incident_id": incident["id"]})
    assert contain(incident["id"]).json()["state"] == "executed"
    assert use("gateway_request", operation="reports.read", resource="RES-REPORTS")["isError"]


def test_mcp_adapter_runs_as_a_program(server, tmp_path):
    """The way a client starts it: a process that reads and writes one JSON message per line."""
    import subprocess
    key = sdk.Ed25519PrivateKey.generate().private_bytes_raw().hex()
    state = {"url": "http://127.0.0.1:9", "workspace": "none", "agent_id": "X1", "private_key": key, "credential": {"id": "C", "expires_at": "2099-01-01T00:00:00+00:00"}}
    (tmp_path / "a.json").write_text(json.dumps(state))
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}), "not json", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gateway_request", "arguments": {"operation": "web.search", "resource": "RES-WEB"}}})]
    out = subprocess.run([sys.executable, str(Path(sdk.__file__).with_name("chainward_mcp.py")), str(tmp_path / "a.json")], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
    replies = [json.loads(x) for x in out.stdout.splitlines()]
    assert [r.get("id") for r in replies] == [1, None, 2] and replies[1]["error"]["code"] == -32700
    assert replies[2]["result"]["isError"] and "Nothing was done" in replies[2]["result"]["content"][0]["text"]  # an unreachable gateway means no action


def test_an_outside_agent_under_an_incident_cannot_renew_to_stall_containment(client, external, contain):
    agent, _ = external(policy="POL-DATA", permissions=("reports.read",))
    agent.request("customers.export", "RES-CUSTOMERS", 9)
    agent.delegate("A2", ["payments.initiate"], "x")
    incident = client.get("/api/incidents").json()[0]
    for step in ("analyze", "plan"):
        client.post(f"/api/cascade/{step}", json={"incident_id": incident["id"]})
    assert agent.renew()["deciding_control"] == "INCIDENT_FREEZE"
    assert contain(incident["id"]).json()["state"] == "executed"
