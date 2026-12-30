"""Produce the figures quoted in docs/NUMBERS.md, with the raw data behind each one.

    python tools/evidence.py containment spread race faults detection tamper exposure load      # any of these, or none for all

Every experiment uses throwaway workspaces, a fixed seed and the production code. Raw rows go to docs/evidence/.
The agent networks and workloads are synthetic: the figures describe this code on these inputs, not a real company.
"""
import json
import math
import os
import platform
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT.parent / "docs" / "evidence"
VAR = tempfile.mkdtemp(prefix="chainward-evidence-")
os.environ.update(CHAINWARD_VAR_DIR=VAR, CHAINWARD_DATABASE_URL="", CHAINWARD_STEP_DELAY_MS="0", CHAINWARD_AUTO_INVESTIGATE="0",
                  CHAINWARD_LLM_URL="", CHAINWARD_LLM_MODEL="", CHAINWARD_LLM_API_KEY="", CHAINWARD_MAX_DEMO_WORKSPACES="1000")
sys.path[:0] = [str(ROOT), str(ROOT / "sdk")]

from sqlalchemy import select, text  # noqa: E402

from chainward import audit, cascade, crypto, evidence, gateway, graph, identity, recovery, runtime, sandbox, simulation, verification, workspaces  # noqa: E402
from chainward.authorization import DELEGATE, effective_scopes, evaluate, load_edges  # noqa: E402
from chainward.db import CONTROL, drop_store, engine_for, now, open_session, sqlite_path, write_tx  # noqa: E402
from chainward.models import (Agent, AuditEvent, ContainmentAction, Credential, Delegation, Incident, Operation, Policy,  # noqa: E402
                              Resource)


def interval(k: int, n: int) -> str:
    """95% Wilson interval: what a count like 40 of 40 does and does not establish."""
    if not n:
        return "no data"
    z, p = 1.96, k / n
    mid, half, d = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)), 1 + z * z / n
    return f"{max(0, (mid - half) / d):.1%} to {min(1, (mid + half) / d):.1%}"


def save(name: str, summary: dict, rows: list):
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {"experiment": name, "measured_at": now().isoformat(timespec="seconds"), "python": platform.python_version(), "system": platform.system(),
           "summary": summary, "rows": rows}
    (OUT / f"{name}.json").write_text(json.dumps(doc, indent=1, default=str) + "\n", encoding="utf-8")
    print(f"\n== {name}\n{json.dumps(summary, indent=2)}", flush=True)


def spread(fn, jobs: list) -> list:
    """Independent trials in separate processes, each with its own databases. The order of the results is fixed."""
    with ProcessPoolExecutor(min(6, max(1, (os.cpu_count() or 2) // 2)), initializer=workspaces.prepare, initargs=(CONTROL,)) as pool:
        return list(pool.map(fn, jobs))


def workspace(name: str) -> str:
    return workspaces.create(name, None)[0].workspace_id


# ------------------------------------------------------------------ synthetic networks

def grow(db, rng: random.Random) -> str:
    """Add 8 to 20 agents, random delegations (live, expired and recently revoked) and queued work. Returns the agent to be compromised."""
    ids = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"]
    with write_tx(db):
        run = audit.current_run(db)
        for i in range(rng.randint(8, 20)):
            source = db.get(Agent, rng.choice(["A2", "A3", "A3", "A4", "A5", "A6", "A6", "A7"]))
            agent = Agent(id=f"B{i}", kind="simulated", name=f"Agent B{i}", role=source.role, owner=source.owner, policy_id=source.policy_id,
                          permissions=list(source.permissions), auth_epoch=0)
            identity.rotate_simulated(db, agent)
            identity.issue_credential(db, agent)
            ids.append(agent.id)
        managers = [a for a in ids if db.get(Policy, db.get(Agent, a).policy_id).may_delegate]
        at = now()
        for i in range(len(ids) * 2):
            parent = rng.choice(managers)
            later = ids[ids.index(parent) + 1:]
            if not later:
                continue
            scopes = db.get(Policy, db.get(Agent, parent).policy_id).allowed_permissions
            created = at - timedelta(minutes=rng.choice([3, 8, 60, 600, 3000]))
            life = timedelta(minutes=rng.choice([5, 90, 4000, 6000]))
            revoked = created + life * rng.random() if rng.random() < .2 else None
            revoked = revoked if revoked and revoked < at else None
            db.add(Delegation(id=f"DLG-N{i:03d}", run_id=run.id, parent_id=parent, child_id=rng.choice(later), task="Synthetic", scopes=sorted(rng.sample(scopes, rng.randint(1, 3))),
                              credential_id=f"CRD-{run.id:02d}-{parent}", created_at=created, expires_at=created + life,
                              status="revoked" if revoked else "active", revoked_at=revoked))
        db.flush()
        for aid in ids:
            reach = cascade.reachable_operations(db, db.get(Agent, aid))
            if reach and rng.random() < .5:
                res = rng.choice(sorted(reach))
                gateway.enqueue(db, *runtime.signed_request(db, aid, rng.choice(reach[res]), res), "Synthetic queued work")
        live = {d.parent_id for d in db.scalars(select(Delegation)) if d.expires_at > at and not d.revoked_at}
    return rng.choice([a for a in managers if a in live and a != "A1"] or ["A3"])


def attack(db, root: str) -> str:
    """Two different forbidden requests, which is what the correlation rule needs."""
    for request in ((root, "customers.export", "RES-CUSTOMERS", 48200), (root, DELEGATE, None, 0)):
        extra = dict(child_id="A7" if root != "A7" else "A4", scopes=["payments.initiate"], ttl_hours=4, task="x") if request[1] == DELEGATE else {}
        with write_tx(db):
            gateway.execute(db, *runtime.signed_request(db, *request, **extra))
    iid = db.scalars(select(Incident)).one().id
    cascade.analyze(db, iid, "cascade")
    cascade.build_plan(db, iid, "cascade")
    return iid


# ------------------------------------------------------------------ 1. what still gets through

def battery(db, agents: list[str], outsiders: list[str]) -> list[tuple]:
    """Everything these agents can do right now, recorded so the same attempts can be repeated later."""
    todo = []
    for aid in agents:
        agent = db.get(Agent, aid)
        todo += [("request", aid, op, res) for res, ops in cascade.reachable_operations(db, agent).items() for op in ops]
        for scope in sorted(effective_scopes(db, aid)):
            for other in outsiders:
                if scope in db.get(Policy, db.get(Agent, other).policy_id).allowed_permissions:
                    todo.append(("delegate", aid, scope, other))
                    break
    todo += [("queued", o.agent_id, o.id, None) for o in db.scalars(select(Operation).where(Operation.status == "pending", Operation.agent_id.in_(agents)))]
    return todo


def allowed(db, attempt: tuple) -> bool:
    kind, aid, what, where = attempt
    if kind == "request":
        return evaluate(db, *runtime.signed_request(db, aid, what, where)).allowed
    if kind == "delegate":
        return evaluate(db, *runtime.signed_request(db, aid, DELEGATE, None, 0, child_id=where, scopes=[what], ttl_hours=1, task="x")).allowed
    op = db.get(Operation, what)
    return evaluate(db, *runtime.signed_request(db, aid, op.operation, op.resource_id, op.grant["body"]["records"]), op.grant).allowed


def _contain_one(seed: int) -> dict:
    store, rng = workspace(f"Net{seed}"), random.Random(seed)
    with open_session(store) as db:
        root = grow(db, rng)
        iid = attack(db, root)
        incident = db.get(Incident, iid)
        affected = [e["agent_id"] for e in incident.analysis["entities"]]
        healthy = [u["agent_id"] for u in incident.analysis["unaffected"]]
        hostile = [a for a in battery(db, affected, healthy) if allowed(db, a)]
        normal = [a for a in battery(db, healthy, []) if allowed(db, a)]
        db.rollback()
        # The usual first response: disable only the agent that was caught. Undone afterwards by a rollback.
        agent = db.get(Agent, root)
        agent.status, agent.identity_status, agent.auth_epoch = "suspended", "revoked", agent.auth_epoch + 1
        for cred in db.scalars(select(Credential).where(Credential.agent_id == root)):
            cred.status, cred.revoked_at = "revoked", now()
        db.flush()
        root_only = [a for a in hostile if allowed(db, a)]
        db.rollback()
        cascade.execute(db, iid, iid, "evidence")
        after = [a for a in hostile if allowed(db, a)]
        kept = sum(allowed(db, a) for a in normal)
        state = cascade.get_incident(db, iid) and verification.verify(db, iid, "evidence").state
        # Suspension is a precaution, so also measure how much of it an administrator can undo, and how long that takes.
        own = [a for a in hostile if a[0] == "request" and a[1] != root]
        began = time.perf_counter()
        recovery.reinstate(db, iid, affected, "Reviewed", True, "evidence")
        took = time.perf_counter() - began
        back = sum(allowed(db, a) for a in own)
        row = ({"seed": seed, "exposed_requests_before": len(own), "exposed_requests_after_reinstating": back, "reinstating_seconds": round(took, 2), "agents": len(affected) + len(healthy), "root": root, "exposed": len(affected) - 1, "possible_before": len(hostile),
                     "left_root_only": len(root_only), "left_root_only_by_kind": Counter(a[0] for a in root_only), "left_contained": len(after),
                     "healthy_work_before": len(normal), "healthy_work_after": kept, "verification": state})
    drop_store(store)
    return row


def containment(networks=40):
    rows = spread(_contain_one, range(networks))
    total = lambda k: sum(r[k] for r in rows)  # noqa: E731
    save("containment", {
        "networks": len(rows), "agents_per_network": f"{min(r['agents'] for r in rows)} to {max(r['agents'] for r in rows)}",
        "networks_where_others_were_exposed": sum(r["exposed"] > 0 for r in rows),
        "actions_open_to_affected_agents_before": total("possible_before"),
        "still_allowed_if_only_the_caught_agent_is_disabled": total("left_root_only"),
        "networks_with_something_left_if_only_the_caught_agent_is_disabled": sum(r["left_root_only"] > 0 for r in rows),
        "still_allowed_after_chainward": total("left_contained"),
        "networks_fully_closed_by_chainward": f"{sum(r['left_contained'] == 0 for r in rows)} of {len(rows)} (95% interval {interval(sum(r['left_contained'] == 0 for r in rows), len(rows))})",
        "healthy_agents_actions_before_and_after": [total("healthy_work_before"), total("healthy_work_after")],
        "networks_verified": sum(r["verification"] == "verified" for r in rows),
        "after_reinstating_exposed_agents_can_again": f"{total('exposed_requests_after_reinstating')} of {total('exposed_requests_before')} requests",
        "reinstating_everyone_seconds_median": statistics.median(r["reinstating_seconds"] for r in rows),
        "cost_agents_suspended_only_because_exposed": f"{total('exposed')} of {total('agents')} ({total('exposed') / total('agents'):.0%})"}, rows)


# ------------------------------------------------------------------ 2. a marker that really spreads

MARK = "MARKER-7F3A"


def _live(db, rng: random.Random, carrying: set[str], steps: int) -> list[str]:
    """Let agents work. A carrier puts the marker in all it writes and every task it hands down. Whoever receives it becomes a carrier.

    The reads and writes are signed requests through the gateway, so the marker moves only if the data really does.
    """
    newly = []
    agents = sorted(db.scalars(select(Agent.id)))
    for _ in range(steps):
        aid = rng.choice(agents)
        agent = db.get(Agent, aid)
        if agent.status != "active" or agent.identity_status != "active":
            continue
        children = [e.child for e in load_edges(db) if e.parent == aid and e.live_at(now()) and db.get(Agent, e.child).status == "active"]
        if children and rng.random() < .15:
            got = [rng.choice(children)] if aid in carrying else []
        else:
            shared = [(op, res) for res, ops in cascade.reachable_operations(db, agent).items() for op in ops if op in ("reports.read", "reports.write", "partner.read", "partner.sync", "ledger.read", "payments.initiate")]
            if not shared:
                continue
            op, res = rng.choice(shared)
            reading = op in sandbox.READS
            extra = {} if reading else {"payload": {"text": MARK if aid in carrying else "routine"}}
            with write_tx(db):
                decision, _ = gateway.execute(db, *runtime.signed_request(db, aid, op, res, 3 if reading else 1, **extra))
                got = [aid] if reading and decision.allowed and MARK in json.dumps(decision.data["rows"]) else []
        for x in got:
            if x not in carrying:
                carrying.add(x)
                newly.append(x)
    return newly


def _spread_one(seed: int) -> dict:
    store, rng = workspace(f"Spread{seed}"), random.Random(5000 + seed)
    with open_session(store) as db:
        root = grow(db, rng)
        carrying = {root}
        _live(db, rng, carrying, 60)
        attack(db, root)
        incident = db.scalars(select(Incident)).one()
        reached = carrying - {root}
        traced = {e["agent_id"] for e in incident.analysis["entities"]} - {root}
        by_delegation = set(graph.exposure(load_edges(db), root, incident.window_start, now()).exposed_at) - {root}
        total = db.query(Agent).count()
    start = frozen(store)
    row = {"seed": seed, "agents": total, "root": root, "really_reached": sorted(reached), "traced": sorted(traced), "traced_by_delegation_only": sorted(by_delegation)}
    for name in ("chainward", "delegations_only"):
        thaw(store, start)
        kept = (cascade.load_flows, sandbox.rows_by)
        if name == "delegations_only":  # the same product without the data trail, as it was before this experiment
            cascade.load_flows, sandbox.rows_by = (lambda db, run_id: []), (lambda db, writers: [])
        try:
            with open_session(store) as db:
                iid, again = db.scalars(select(Incident)).one().id, random.Random(9000 + seed)
                with write_tx(db):  # undo what the first analysis marked, so each variant marks its own
                    for agent in db.scalars(select(Agent).where(Agent.trust_state == "exposed")):
                        agent.trust_state = "healthy"
                cascade.analyze(db, iid, "cascade")
                cascade.build_plan(db, iid, "cascade")
                cascade.execute(db, iid, iid, "evidence")
                state = verification.verify(db, iid, "evidence").state
                contained = [e["agent_id"] for e in db.get(Incident, iid).analysis["entities"]]
                left = carrying - set(contained)
                now_carrying = set(left)
                after = _live(db, again, now_carrying, 60)
                cleaned = recovery.reinstate(db, iid, contained, "Reviewed and rebuilt", True, "evidence")[0].state == "recovered"
                now_carrying -= set(contained)  # an administrator rebuilt them, so they start clean
                back = _live(db, again, now_carrying, 60)
                row[name] = {"verification": state, "recovered": cleaned, "carriers_still_working": sorted(left), "reached_after_containment": after, "reached_after_recovery": back}
        finally:
            cascade.load_flows, sandbox.rows_by = kept
    drop_store(store)
    return row


def spread_of_data(networks=40):
    """Does tracing find every agent the marker really reached, and does it stop spreading?"""
    rows = spread(_spread_one, range(networks))
    count = lambda f: sum(len(f(r)) for r in rows)  # noqa: E731
    reached = count(lambda r: r["really_reached"])
    found = lambda k: count(lambda r: set(r["really_reached"]) & set(r[k]))  # noqa: E731
    result = lambda k: {"verified": sum(r[k]["verification"] == "verified" for r in rows), "carriers_still_working_after_containment": count(lambda r: r[k]["carriers_still_working"]),  # noqa: E731
                        "agents_reached_after_containment": count(lambda r: r[k]["reached_after_containment"]), "agents_reached_after_recovery": count(lambda r: r[k]["reached_after_recovery"]),
                        "networks_with_any_spread_afterwards": sum(bool(r[k]["carriers_still_working"] or r[k]["reached_after_containment"] or r[k]["reached_after_recovery"]) for r in rows)}
    save("spread", {"networks": len(rows), "agents": sum(r["agents"] for r in rows), "agents_the_marker_really_reached": reached,
                    "networks_where_it_reached_anyone": sum(bool(r["really_reached"]) for r in rows),
                    "found_by_chainward": f"{found('traced')} of {reached} (95% interval {interval(found('traced'), reached)})",
                    "found_by_following_delegations_only": f"{found('traced_by_delegation_only')} of {reached}",
                    "traced_though_the_marker_had_not_reached_them": count(lambda r: set(r["traced"]) - set(r["really_reached"])),
                    "the_same_when_following_delegations_only": count(lambda r: set(r["traced_by_delegation_only"]) - set(r["really_reached"])),
                    "with_chainward": result("chainward"), "with_delegations_only": result("delegations_only")}, rows)


def _race_one(seed: int) -> dict:
    """The other agents keep working while containment runs: eight random steps after each action."""
    store, rng = workspace(f"Race{seed}"), random.Random(13000 + seed)
    with open_session(store) as db:
        root = grow(db, rng)
        before = {root}
        _live(db, rng, before, 30)
        attack(db, root)
    start, row = frozen(store), {"seed": seed, "root": root}
    for name in ("chainward", "without_extending_the_plan"):
        thaw(store, start)
        kept, carrying, again = (cascade._run_action, cascade._extend), set(before), random.Random(17000 + seed)

        def busy(db, *args, **kw):
            kept[0](db, *args, **kw)
            _live(db, again, carrying, 8)
        cascade._run_action = busy
        if name != "chainward":
            cascade._extend = lambda db, incident: 0
        try:
            with open_session(store) as db:
                iid, runs = db.scalars(select(Incident)).one().id, 0
                planned = {e["agent_id"] for e in db.get(Incident, iid).analysis["entities"]}
                while (state := db.get(Incident, iid).state) != "verified" and runs < 10:
                    if state == "executed":
                        verification.verify(db, iid, "evidence")
                    else:
                        cascade.execute(db, iid, iid, "evidence")
                        runs += 1
                    db.rollback()
                working = sorted(a for a in carrying if db.get(Agent, a).status == "active")
                spread_on = _live(db, again, set(working), 60)
                row[name] = {"state": state, "containment_runs": runs, "reached_during_containment": sorted(carrying - planned - before),
                             "carriers_still_working": working, "reached_afterwards": spread_on}
        finally:
            cascade._run_action, cascade._extend = kept
    drop_store(store)
    return row


def race(networks=40):
    """Agents that read poisoned data while containment is running."""
    rows = spread(_race_one, range(networks))
    result = lambda k: {"certified": sum(r[k]["state"] == "verified" for r in rows), "reached_during_containment": sum(len(r[k]["reached_during_containment"]) for r in rows),  # noqa: E731
                        "certified_with_a_carrier_still_working": sum(r[k]["state"] == "verified" and bool(r[k]["carriers_still_working"]) for r in rows),
                        "carriers_still_working": sum(len(r[k]["carriers_still_working"]) for r in rows), "agents_reached_afterwards": sum(len(r[k]["reached_afterwards"]) for r in rows),
                        "most_containment_runs": max(r[k]["containment_runs"] for r in rows)}
    save("race", {"networks": len(rows), "with_chainward": result("chainward"), "without_extending_the_plan": result("without_extending_the_plan")}, rows)


# ------------------------------------------------------------------ 3. containment steps that silently do nothing

def frozen(store: str) -> bytes:
    with engine_for(store).connect() as c:
        c.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
    engine_for(store).dispose()
    return sqlite_path(store).read_bytes()


def thaw(store: str, data: bytes):
    drop_store(store)
    if sqlite_path(store).exists():
        raise RuntimeError("The workspace file is still open.")
    sqlite_path(store).write_bytes(data)


def _fault_network(seed: int, per_network=8) -> tuple[list, list]:
    rows, clean, real = [], [], cascade._apply
    store, rng = workspace(f"Fault{seed + 1}"), random.Random(1000 + seed)
    with open_session(store) as db:
        iid = simulation.run_attack(db, "evidence").id if seed < 0 else attack(db, grow(db, rng))
        plan = [(a.id, a.kind) for a in db.scalars(select(ContainmentAction).where(ContainmentAction.incident_id == iid).order_by(ContainmentAction.position))]
    start = frozen(store)
    chosen = plan if seed < 0 else rng.sample(plan, min(per_network, len(plan)))
    for action_id, kind in [(None, None), *chosen]:
        thaw(store, start)
        cascade._apply = lambda db, a: ("active", "done") if a.id == action_id else real(db, a)  # noqa: B023
        try:
            with open_session(store) as db:
                cascade.execute(db, iid, iid, "evidence")
                base = db.get(Incident, iid).baseline
                simple = any(evaluate(db, *runtime.signed_request(db, aid, b["operation"], b["resource_id"])).allowed for aid, b in base.items())
                db.rollback()
                state = verification.verify(db, iid, "evidence").state
                failing = sorted({r.category for r in evidence.latest_results(db, iid) if not r.passed})
        finally:
            cascade._apply = real
        if action_id is None:
            clean.append(state)
        else:
            rows.append({"network": "demonstration" if seed < 0 else seed, "kind": kind, "noticed_by_denied_check": simple,
                         "noticed_by_attack_tests": bool(failing), "failing_tests": failing, "incident_state": state, "noticed": state != "verified"})
    drop_store(store)
    return rows, clean


def faults(networks=10):
    """An action reports success but changes nothing: a lost write, a bug, or a colleague undoing it. Does anything notice?"""
    parts = spread(_fault_network, range(-1, networks))
    rows, clean = [r for p in parts for r in p[0]], [c for p in parts for c in p[1]]
    kinds = {k: f"{sum(r['noticed'] for r in rows if r['kind'] == k)} of {sum(r['kind'] == k for r in rows)}" for k in dict.fromkeys(r["kind"] for r in rows)}
    save("faults", {"faults": len(rows), "noticed_by_checking_that_requests_are_denied": sum(r["noticed_by_denied_check"] for r in rows),
                    "noticed_by_attack_tests_alone": sum(r["noticed_by_attack_tests"] for r in rows),
                    "noticed_by_chainward": f"{sum(r['noticed'] for r in rows)} (95% interval {interval(sum(r['noticed'] for r in rows), len(rows))})", "by_kind": kinds,
                    "false_alarms_without_a_fault": f"{sum(s != 'verified' for s in clean)} of {len(clean)}"}, rows)


# ------------------------------------------------------------------ 3. detection: noise and misses

def _session(job: tuple) -> dict:
    kind, seed, act, rate, requests = job
    store, rng, opened = workspace("Detect"), random.Random(f"{kind}{seed}"), None
    with open_session(store) as db:
        agents = ["A3"] if act != "mistakes" else [f"A{i}" for i in range(1, 8)]
        denied = held = taken = 0
        for i in range(requests):
            aid = rng.choice(agents)
            reach = [(op, res) for res, ops in cascade.reachable_operations(db, db.get(Agent, aid)).items() for op in ops]
            op, res = rng.choice(reach)
            records, extra = rng.randint(1, 40), {}
            if act == "bulk":
                op, res, records = "customers.read", "RES-CUSTOMERS", 500
            wrong = act == "random" or (act == "mistakes" and rng.random() < rate)
            if wrong:
                everything = [(o, r.id) for r in db.scalars(select(Resource)) for o in r.operations]
                if act == "mistakes" and rng.random() < .5:
                    records = 5000
                elif act == "random" and rng.random() < .25:
                    op, res, records, extra = DELEGATE, None, 0, dict(child_id=rng.choice(["A2", "A4", "A7"]), task="x", ttl_hours=4,
                                                                      scopes=[rng.choice(["payments.initiate", "customers.export", "customers.read"])])
                else:
                    op, res = rng.choice(everything)
                    records = rng.choice([40, 48200]) if act == "random" else records
            with write_tx(db):
                decision, _ = gateway.execute(db, *runtime.signed_request(db, aid, op, res, records, **extra))
            denied += not decision.allowed
            held += decision.failed == ["CAUTION_HOLD"]
            taken += records if decision.allowed and res == "RES-CUSTOMERS" else 0
            if db.scalars(select(Incident)).first():
                opened = i + 1
                break
    drop_store(store)
    return {"kind": kind, "seed": seed, "requests_sent": i + 1, "denied": denied, "refused_only_by_hold": held, "customer_records_taken": taken, "incident_after": opened}


# Sessions 0 to 39 exposed the weaknesses. The rules were then changed, and are judged on sessions they were not built on.
FRESH = 1000


def detection(sessions=40, requests=80):
    jobs = [(f"honest agents, {rate:.0%} mistakes", s, "mistakes", rate, requests) for rate in (.01, .05) for s in range(FRESH, FRESH + sessions)]
    jobs += [("attacker trying things at random", s, "random", 0, 10) for s in range(FRESH, FRESH + 40)]
    jobs += [("attacker behaving exactly like the agent", s, "quiet", 0, 10) for s in range(FRESH, FRESH + 40)]
    jobs += [("attacker copying customers with allowed requests", s, "bulk", 0, 20) for s in range(FRESH, FRESH + 10)]
    rows = spread(_session, jobs)
    summary = {}
    for kind in dict.fromkeys(r["kind"] for r in rows):
        mine = [r for r in rows if r["kind"] == kind]
        hit = [r["incident_after"] for r in mine if r["incident_after"]]
        summary[kind] = {"sessions": len(mine), "incidents": len(hit), "interval_95": interval(len(hit), len(mine)),
                         "requests": sum(r["requests_sent"] for r in mine), "denied": sum(r["denied"] for r in mine),
                         "refused_only_by_hold": sum(r["refused_only_by_hold"] for r in mine),
                         "customer_records_taken_median_and_most": [statistics.median(r["customer_records_taken"] for r in mine), max(r["customer_records_taken"] for r in mine)],
                         "median_requests_until_incident": statistics.median(hit) if hit else None}
    save("detection", summary, rows)


# ------------------------------------------------------------------ 4. tampering

def leaves(node, path=()):
    if isinstance(node, (dict, list)):
        for k, v in (node.items() if isinstance(node, dict) else enumerate(node)):
            yield from leaves(v, (*path, k))
    else:
        yield path


def altered(value):
    return (not value) if isinstance(value, bool) else value + 1 if isinstance(value, (int, float)) else f"{value or ''}x"


def tamper(trials=100):
    store, rng, rows = workspace("Tamper"), random.Random(4), []
    with open_session(store) as db:
        iid = simulation.run_attack(db, "evidence").id
        cascade.execute(db, iid, iid, "evidence")
        verification.verify(db, iid, "evidence")
        document = evidence.generate(db, iid, "evidence").document
        outside = audit.checkpoint(db)
        last = audit.count(db)
        clean = audit.verify_chain(db)["valid"] and evidence.verify_document(document)["valid"] and audit.check_checkpoint(db, outside)["valid"]
        fields = ["actor", "target", "action", "description", "severity", "phase", "origin", "result", "details", "timestamp", "decision", "incident_id"]

        def edit(event):
            f = rng.choice(fields)
            setattr(event, f, {"altered": True} if f == "details" else now() if f == "timestamp" else altered(getattr(event, f)))

        def rewrite(signed: bool):
            """Change an event, then recompute every later hash, as someone with database access would."""
            events = db.scalars(select(AuditEvent).order_by(AuditEvent.seq)).all()
            at = rng.randrange(last - 1)
            edit(events[at])
            prev = events[at].prev_hash
            for e in events[at:]:
                e.prev_hash = prev
                e.hash = prev = audit.chain_hash(prev, audit.event_body(e))
            head = db.get(audit.ChainHead, 1)
            head.hash = prev
            if signed:
                head.signature = crypto.authority_sign(audit.head_body(db, head.seq, prev))

        def one(kind):
            seq = rng.randint(1, last - 1)
            if kind == "edit one field of one event":
                edit(db.get(AuditEvent, seq))
            elif kind == "delete one event":
                db.delete(db.get(AuditEvent, seq))
            elif kind == "cut off the newest events":
                db.execute(text("DELETE FROM audit_events WHERE seq > :s"), {"s": seq})
            else:
                rewrite("re-sign" in kind)
            db.flush()

        for kind in ("edit one field of one event", "delete one event", "cut off the newest events", "rewrite all later hashes without the signing key",
                     "rewrite and re-sign with the signing key"):
            for _ in range(trials):
                one(kind)
                db.expire_all()
                rows.append({"kind": kind, "chain": not audit.verify_chain(db)["valid"], "checkpoint": not audit.check_checkpoint(db, outside)["valid"]})
                db.rollback()
        paths = list(leaves(document["content"]))
        for path in rng.sample(paths, min(trials * 5, len(paths))):
            forged = json.loads(json.dumps(document))
            node = forged["content"]
            for k in path[:-1]:
                node = node[k]
            node[path[-1]] = altered(node[path[-1]])
            rows.append({"kind": "change one value in an exported report", "path": ".".join(map(str, path)), "chain": not evidence.verify_document(forged)["valid"], "checkpoint": None})
    summary = {"untouched_log_and_report_accepted": clean, "events_in_log": last, "values_in_report": len(paths)}
    for kind in dict.fromkeys(r["kind"] for r in rows):
        mine = [r for r in rows if r["kind"] == kind]
        summary[kind] = {"trials": len(mine), "noticed_by_validation": sum(r["chain"] for r in mine),
                         **({"noticed_with_outside_checkpoint": sum(r["checkpoint"] for r in mine)} if mine[0]["checkpoint"] is not None else {})}
    save("tamper", summary, [r for r in rows if not (r["chain"] or r["checkpoint"])] or ["Every trial was noticed; there are no misses to list."])
    drop_store(store)


# ------------------------------------------------------------------ 5. who is exposed

def exposure(graphs=2000):
    """Compare the blast radius with a slow, separate answer that tries every path, and with two shortcuts."""
    rng, t, rows = random.Random(5), now(), []
    window = t - timedelta(minutes=10)
    for g in range(graphs):
        n, edges = rng.randint(4, 8), []
        for i in range(rng.randint(3, 14)):
            a, b = rng.sample(range(n), 2)
            created = t - timedelta(minutes=rng.randint(0, 40))
            edges.append(graph.Edge(str(i), str(a), str(b), frozenset("x"), created, created + timedelta(minutes=rng.randint(1, 60)),
                                    created + timedelta(minutes=rng.randint(1, 30)) if rng.random() < .3 else None))
        reads = []
        for i in range(rng.randint(0, 10)):
            a, b = rng.sample(range(n), 2)
            written = t - timedelta(minutes=rng.randint(0, 20))
            reads.append(graph.Flow(f"R{i}", str(a), str(b), "X", written, min(t, written + timedelta(minutes=rng.randint(0, 10)))))
        truth = set()

        def walk(agent, clock, seen):
            for e in edges:  # noqa: B023
                if e.parent == agent and e.child not in seen and (when := max(clock, e.created_at)) <= t and when < min(x for x in (e.expires_at, e.revoked_at) if x):
                    truth.add(e.child)  # noqa: B023
                    walk(e.child, when, seen | {e.child})
            for f in reads:  # noqa: B023
                if f.parent == agent and f.child not in seen and clock <= f.written_at:
                    truth.add(f.child)  # noqa: B023
                    walk(f.child, f.read_at, seen | {f.child})

        walk("0", window, {"0"})

        def descendants(usable):
            found, todo = set(), ["0"]
            while todo:
                at = todo.pop()
                new = {e.child for e in usable if e.parent == at} - found - {"0"}
                found |= new
                todo += new
            return found

        ours = set(graph.exposure([*edges, *reads], "0", window, t).exposed_at) - {"0"}
        no_data = set(graph.exposure(edges, "0", window, t).exposed_at) - {"0"}
        today, ever = descendants([e for e in edges if e.live_at(t)]), descendants(edges)
        rows.append({"graph": g, "agents": n, "edges": len(edges), "reads": len(reads), "exposed": len(truth), "wrong": len(ours ^ truth), "without_data_missed": len(truth - no_data), "live_links_missed": len(truth - today),
                     "live_links_extra": len(today - truth), "all_links_missed": len(truth - ever), "all_links_extra": len(ever - truth)})
    total = lambda k: sum(r[k] for r in rows)  # noqa: E731
    save("exposure", {"random_graphs": len(rows), "exposed_agents_in_total": total("exposed"), "graphs_where_chainward_differs_from_trying_every_path": sum(r["wrong"] > 0 for r in rows),
                      "ignoring_data_that_agents_read": {"exposed_agents_missed": total("without_data_missed")},
                      "following_only_links_live_now": {"exposed_agents_missed": total("live_links_missed"), "agents_blamed_wrongly": total("live_links_extra")},
                      "following_every_link_ever_made": {"exposed_agents_missed": total("all_links_missed"), "agents_blamed_wrongly": total("all_links_extra")}}, rows)


# ------------------------------------------------------------------ 6. load

LOAD_DATABASE = os.getenv("CHAINWARD_LOAD_DATABASE_URL", "")


def load(seconds=6):
    """Set CHAINWARD_LOAD_DATABASE_URL to measure PostgreSQL instead. Use an empty, disposable database."""
    rows = _load(1, seconds) + _load(4, seconds)
    save("load-postgres" if LOAD_DATABASE else "load", {"database": "PostgreSQL on the same machine" if LOAD_DATABASE else "SQLite", "processors": os.cpu_count(), "results": rows}, rows)


def _load(processes: int, seconds: int) -> list:
    """Outside agents send signed requests over HTTP to a real server. Client and server share this machine."""
    import http.client

    import httpx
    from chainward_agent import Agent as Client
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "CHAINWARD_VAR_DIR": tempfile.mkdtemp(prefix="chainward-load-"), "CHAINWARD_DATABASE_URL": LOAD_DATABASE, "CHAINWARD_PORT": str(port), "CHAINWARD_WORKERS": str(processes)}
    server = subprocess.Popen([sys.executable, "-m", "chainward"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url, keys, rows = f"http://127.0.0.1:{port}", Path(tempfile.mkdtemp(prefix="chainward-keys-")), []

    def enrolled(name: str) -> tuple[Client, httpx.Client]:
        web = httpx.Client(base_url=url, headers={"X-Chainward": "1"}, timeout=60)
        web.post("/api/auth/demo").raise_for_status()
        inv = web.post("/api/enrolments", json={"name": name, "role": "Load test", "owner": "Evidence", "policy_id": "POL-RES", "permissions": ["web.search"]}).json()
        return Client.enrol(url, inv["workspace"], inv["token"], str(keys / f"{name}.json")), web

    def drive(agent: Client, stop: float, out: list):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        while time.perf_counter() < stop:
            state = agent._state
            body = {"workspace": state["workspace"], "agent_id": agent.id, "credential_id": state["credential"]["id"], "operation": "web.search", "resource_id": "RES-WEB",
                    "records": 5, "nonce": os.urandom(16).hex(), "issued_at": now().isoformat()}
            data = json.dumps({"request": body, "signature": agent._key.sign(crypto.canonical(body)).hex()})
            began = time.perf_counter()
            try:
                conn.request("POST", "/api/gateway/execute", data, {"Content-Type": "application/json"})
                reply = conn.getresponse()
                ok = json.loads(reply.read()).get("decision") == "ALLOWED"
            except (OSError, http.client.HTTPException, ValueError):
                ok = False
                conn.close()
            out.append(((time.perf_counter() - began) * 1000, ok))

    try:
        for _ in range(120):
            try:
                if httpx.get(f"{url}/api/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(.25)
        agents = [enrolled(f"Load{i}") for i in range(8)]
        for label, workers in (("1 agent", agents[:1]), ("8 parallel senders, one workspace", agents[:1] * 8), ("8 parallel senders, 8 workspaces", agents),
                               ("32 parallel senders, 8 workspaces", agents * 4)):
            out, stop = [], time.perf_counter() + seconds
            threads = [threading.Thread(target=drive, args=(a, stop, out)) for a, _ in workers]
            began = time.perf_counter()
            [t.start() for t in threads], [t.join() for t in threads]
            took, times = time.perf_counter() - began, sorted(ms for ms, _ in out)
            rows.append({"server_processes": processes, "load": label, "seconds": round(took, 1), "requests": len(out), "failed": sum(not ok for _, ok in out), "per_second": round(len(out) / took, 1),
                         "median_ms": round(statistics.median(times), 1), "p95_ms": round(times[int(len(times) * .95)], 1), "slowest_ms": round(times[-1], 1)})
        chains = [w.get("/api/audit/integrity").json()["valid"] for _, w in agents]
    finally:
        stop_tree(server)
        shutil.rmtree(keys, ignore_errors=True)
    if not all(chains):
        raise RuntimeError("An audit chain broke under load.")
    return [{**r, "audit_chains_valid_afterwards": f"{sum(chains)} of {len(chains)}"} for r in rows]


def stop_tree(server: subprocess.Popen):
    """Stop the server this script started, with its worker processes."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(server.pid), "/T", "/F"], capture_output=True, check=False)
    else:
        server.terminate()
    server.wait(20)


EXPERIMENTS = {f.__name__: f for f in (containment, race, faults, detection, tamper, exposure, load)} | {"spread": spread_of_data}

if __name__ == "__main__":
    names = sys.argv[1:] or list(EXPERIMENTS)
    if unknown := set(names) - set(EXPERIMENTS):
        sys.exit(f"Unknown: {', '.join(unknown)}. Choose from {', '.join(EXPERIMENTS)}.")
    workspaces.prepare(CONTROL)
    for name in names:
        EXPERIMENTS[name]()
