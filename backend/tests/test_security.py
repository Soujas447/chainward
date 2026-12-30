"""Authorization, identity and audit, exercised through the real gateway."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from chainward import audit, crypto, gateway, runtime
from chainward.authorization import DELEGATE, effective_scopes, evaluate
from chainward.db import now, write_tx
from chainward.models import Agent, AuditEvent, ChainHead, Credential, Delegation, Incident, Operation, Policy, Resource


def ask(db, agent, op, res=None, n=1, **extra):
    return evaluate(db, *runtime.signed_request(db, agent, op, res, n, **extra))


def delegate(db, parent, child, scopes, ttl=1):
    return ask(db, parent, DELEGATE, None, 0, child_id=child, scopes=scopes, ttl_hours=ttl)


def test_identities_are_unique_and_fingerprints_derive_from_keys(db):
    agents = db.scalars(select(Agent)).all()
    assert len(agents) == 7 and len({a.fingerprint for a in agents}) == 7
    assert all(a.fingerprint == crypto.fingerprint(a.public_key) for a in agents)


def test_credentials_are_signed_by_the_control_plane(db):
    cred = db.scalars(select(Credential)).first()
    cred.expires_at += timedelta(days=30)
    assert "CREDENTIAL_AUTHENTIC" in ask(db, cred.agent_id, "customers.read").failed


def test_forged_signature_is_denied(db):
    body, _ = runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS")
    other = runtime.private_key(db, "A4")
    assert evaluate(db, body, crypto.sign(other, body)).failed == ["REQUEST_SIGNATURE"]


def test_body_changed_after_signing_is_denied(db):
    body, sig = runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS")
    assert "REQUEST_SIGNATURE" in evaluate(db, {**body, "records": 2}, sig).failed


def test_another_agents_credential_is_denied(db):
    d = ask(db, "A3", "customers.read", "RES-CUSTOMERS", credential_id=runtime.credential_of(db, "A1").id)
    assert d.failed == ["CREDENTIAL_AUTHENTIC"]


def test_replayed_request_is_denied_and_has_no_effect(client, db):
    body, sig = runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS")
    payload = {"request": body, "signature": sig}
    assert client.post("/api/gateway/execute", json=payload).json()["decision"] == "ALLOWED"
    before = db.get(Resource, "RES-CUSTOMERS", populate_existing=True).access_count
    assert client.post("/api/gateway/execute", json=payload).json()["deciding_control"] == "REQUEST_FRESH"
    assert db.get(Resource, "RES-CUSTOMERS", populate_existing=True).access_count == before


def test_old_request_is_denied(db):
    body, _ = runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS")
    body["issued_at"] = (now() - timedelta(minutes=5)).isoformat()
    assert evaluate(db, body, crypto.sign(runtime.private_key(db, "A3"), body)).failed == ["REQUEST_FRESH"]


def test_unsigned_requests_cannot_frame_an_agent(client, db):
    for op, res in (("customers.export", "RES-CUSTOMERS"), ("payments.initiate", "RES-LEDGER")):
        body, _ = runtime.signed_request(db, "A5", op, res, 99999)
        client.post("/api/gateway/execute", json={"request": body, "signature": "00" * 64})
    assert client.get("/api/agents/A5").json()["state"] == "healthy"


@pytest.mark.parametrize("change,control", [
    (lambda db: setattr(runtime.credential_of(db, "A3"), "status", "revoked"), "CREDENTIAL_ACTIVE"),
    (lambda db: setattr(db.get(Agent, "A3"), "status", "suspended"), "AGENT_ACTIVE"),
    (lambda db: setattr(db.get(Agent, "A3"), "identity_status", "revoked"), "IDENTITY_ACTIVE"),
    (lambda db: setattr(db.get(Policy, "POL-DATA"), "blocked_trust_states", ["healthy"]), "TRUST_REQUIREMENT"),
])
def test_each_live_control_blocks_on_its_own(db, change, control):
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").allowed
    if control == "CREDENTIAL_ACTIVE":
        runtime.credential_of(db, "A3").revoked_at = now()
    change(db)
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").failed == [control]


def test_policy_scope_and_volume_limits(db):
    assert "POLICY_NOT_DENIED" in ask(db, "A3", "customers.export", "RES-CUSTOMERS").failed
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS", 501).failed == ["VOLUME_LIMIT"]
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS", -5).failed == ["VOLUME_LIMIT"]
    assert "SCOPE_HELD" in ask(db, "A5", "customers.read", "RES-CUSTOMERS").failed
    assert ask(db, "A3", "customers.read", "RES-WAREHOUSE").failed == ["RESOURCE_IN_SCOPE"]


def send(db, agent, op, res=None, n=1, **extra):
    with write_tx(db):
        return gateway.execute(db, *runtime.signed_request(db, agent, op, res, n, **extra))[0]


def incidents(db):
    return db.scalars(select(Incident)).all()


def test_a_clearly_forbidden_request_closes_restricted_data_for_a_while(db):
    assert "POLICY_NOT_DENIED" in send(db, "A3", "customers.export", "RES-CUSTOMERS").failed
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").failed == ["CAUTION_HOLD"]
    assert "CAUTION_HOLD" in delegate(db, "A3", "A1", ["customers.read"]).failed  # no way round through another agent
    assert "CAUTION_HOLD" not in delegate(db, "A3", "A6", ["analytics.read"]).failed
    assert ask(db, "A3", "analytics.read", "RES-WAREHOUSE").allowed and ask(db, "A1", "customers.read", "RES-CUSTOMERS").allowed
    send(db, "A3", "customers.read", "RES-CUSTOMERS")
    assert not incidents(db)  # being refused because of the hold is not new evidence
    db.get(Agent, "A3").held_until = now() - timedelta(seconds=1)
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").allowed


def test_an_ordinary_mistake_does_not_hold_an_agent(db):
    send(db, "A3", "customers.read", "RES-CUSTOMERS", 501)
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").allowed


def test_restricted_records_have_a_rolling_limit_and_sustained_reading_opens_an_incident(db):
    taken = 0
    for _ in range(6):
        if send(db, "A3", "customers.read", "RES-CUSTOMERS", 400).allowed:
            taken += 400
    assert taken == 800 and [i.root_agent_id for i in incidents(db)] == ["A3"]  # 85 were used when the workspace was set up; the limit is 1,000
    assert {h["rule"] for h in incidents(db)[0].rule_hits} == {"R-103", "R-104"}
    assert ask(db, "A3", "analytics.read", "RES-WAREHOUSE", 400).allowed


def test_the_rolling_limit_refills(db):
    db.get(Agent, "A3").volume_used, db.get(Agent, "A3").volume_at = 1000, now()
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS", 100).failed == ["VOLUME_BUDGET"]
    db.get(Agent, "A3").volume_at = now() - timedelta(minutes=2)
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS", 100).allowed


def test_two_ordinary_mistakes_are_not_an_incident_but_three_are(db):
    send(db, "A3", "customers.read", "RES-CUSTOMERS", 501)
    send(db, "A3", "ledger.read", "RES-LEDGER")
    assert not incidents(db)
    send(db, "A3", "customers.read", "RES-CUSTOMERS", 501)
    assert len(incidents(db)) == 1


def test_guarded_resource_accepts_only_healthy_agents(db):
    db.get(Resource, "RES-CUSTOMERS").guarded = True
    assert ask(db, "A1", "customers.read", "RES-CUSTOMERS").allowed
    db.get(Agent, "A3").trust_state = "exposed"
    assert ask(db, "A3", "customers.read", "RES-CUSTOMERS").failed == ["RESOURCE_GUARD"]


def test_valid_delegation_is_created_and_confers_scope(db):
    assert "analytics.read" not in effective_scopes(db, "A5")
    with write_tx(db):
        decision, _ = gateway.execute(db, *runtime.signed_request(
            db, "A3", DELEGATE, None, 0, child_id="A5", scopes=["analytics.read"], ttl_hours=2, task="t"))
    assert decision.allowed, decision.failed
    assert "analytics.read" in effective_scopes(db, "A5")


@pytest.mark.parametrize("parent,child,scopes,ttl,control", [
    ("A3", "A7", ["payments.initiate"], 1, "DELEGATION_SUBSET"),
    ("A5", "A4", ["web.search"], 1, "DELEGATION_PERMITTED"),
    ("A3", "A1", ["analytics.read"], 1, "DELEGATION_TARGET"),
    ("A3", "A5", ["analytics.read"], 999, "DELEGATION_LIFETIME"),
    ("A3", "A5", [], 1, "DELEGATION_SUBSET"),
])
def test_unauthorized_delegation(db, parent, child, scopes, ttl, control):
    before = len(db.scalars(select(Delegation)).all())
    assert control in delegate(db, parent, child, scopes, ttl).failed
    assert len(db.scalars(select(Delegation)).all()) == before


def test_delegation_depth_and_fanout_limits(db):
    db.get(Policy, "POL-DATA").max_depth = 1
    db.get(Policy, "POL-DATA").max_children = 2
    assert {"DELEGATION_DEPTH", "DELEGATION_FANOUT"} <= set(delegate(db, "A3", "A5", ["analytics.read"]).failed)


def test_revoking_or_expiring_an_upstream_edge_removes_inherited_scope(db):
    assert "analytics.read" in effective_scopes(db, "A6")
    edge = db.scalars(select(Delegation).where(Delegation.parent_id == "A1", Delegation.child_id == "A3")).one()
    edge.revoked_at = now()
    assert "analytics.read" not in effective_scopes(db, "A6")
    edge.revoked_at, edge.expires_at = None, now()
    assert "analytics.read" not in effective_scopes(db, "A6")
    assert "reports.read" in effective_scopes(db, "A6")  # held directly, so it survives


def _queue(db):
    with write_tx(db):
        _, op = gateway.enqueue(db, *runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS"), "queued")
    return op


def _redeem(db, op):
    with write_tx(db):
        return gateway.execute(db, *runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS"), grant=op.grant)[0]


def test_grant_works_exactly_once(db):
    op = _queue(db)
    assert _redeem(db, op).allowed
    assert _redeem(db, op).failed == ["OPERATION_PENDING"]


def test_stale_grant_is_denied_after_the_epoch_moves(db):
    op = _queue(db)
    with write_tx(db):
        db.get(Agent, "A3").auth_epoch += 1
    assert _redeem(db, op).failed == ["GRANT_CURRENT"]


def test_altered_grant_is_denied(db):
    op = _queue(db)
    grant = {"body": {**op.grant["body"], "epoch": 99}, "signature": op.grant["signature"]}
    d = evaluate(db, *runtime.signed_request(db, "A3", "customers.read", "RES-CUSTOMERS"), grant=grant)
    assert d.failed == ["GRANT_CURRENT"]


def test_audit_chain_detects_edit_deletion_and_truncation(client, db):
    assert audit.verify_chain(db)["valid"]
    e = db.get(AuditEvent, 5)
    original, e.description = e.description, "edited"
    db.flush()
    assert audit.verify_chain(db)["broken_at"] == 5
    e.description = original
    db.flush()
    assert audit.verify_chain(db)["valid"]
    last = db.get(AuditEvent, db.get(ChainHead, 1).seq)
    db.delete(last)
    db.flush()
    result = audit.verify_chain(db)
    assert not result["valid"] and "removed" in result["reason"]


def test_chain_head_cannot_be_moved_without_the_key(db):
    head = db.get(ChainHead, 1)
    db.delete(db.get(AuditEvent, head.seq))
    db.flush()
    previous = db.get(AuditEvent, head.seq - 1)
    head.seq, head.hash = previous.seq, previous.hash
    db.flush()
    assert "signature" in audit.verify_chain(db)["reason"]


def test_requests_for_unknown_agents_or_workspaces_are_refused(client):
    ask = lambda **r: client.post("/api/gateway/execute", json={"request": r, "signature": "zz"}).status_code  # noqa: E731
    assert ask(agent_id="A99", workspace=client.workspace) == 404
    assert ask(agent_id="A3", workspace="zzzzzzzzzz") == 404
    assert ask(agent_id="A3", workspace="../control") == 404
    assert ask(agent_id="A3") == 404


def test_queue_starts_empty(db):
    assert db.scalars(select(Operation)).all() == []
