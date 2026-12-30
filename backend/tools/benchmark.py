"""Measure the hot paths on this machine. Uses a throwaway database.

    python tools/benchmark.py
"""
import json
import os
import random
import statistics
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

os.environ["CHAINWARD_VAR_DIR"] = tempfile.mkdtemp(prefix="chainward-bench-")
os.environ["CHAINWARD_DATABASE_URL"] = ""
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import insert  # noqa: E402

from chainward import audit, gateway, graph, runtime, workspaces  # noqa: E402
from chainward.authorization import evaluate  # noqa: E402
from chainward.db import CONTROL, now, open_session, write_tx  # noqa: E402
from chainward.models import Agent, Delegation  # noqa: E402


results = []


def report(name, samples):
    samples = sorted(samples)
    results.append({"operation": name, "median_ms": round(statistics.median(samples), 2), "p95_ms": round(samples[int(len(samples) * .95)], 2),
                    "slowest_ms": round(samples[-1], 2), "samples": len(samples)})
    print(f"{name:<72} median {statistics.median(samples):8.2f} ms   p95 {samples[int(len(samples) * .95)]:8.2f} ms   n={len(samples)}")


def timed(fn, n):
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return out


workspaces.prepare(CONTROL)
account, _ = workspaces.create("Benchmark", None)
with open_session(account.workspace_id) as db:
    def decide():
        assert evaluate(db, *runtime.signed_request(db, "A6", "reports.write", "RES-REPORTS")).allowed

    def full():
        with write_tx(db):
            assert gateway.execute(db, *runtime.signed_request(db, "A6", "reports.write", "RES-REPORTS"))[0].allowed

    report("Decision only, 7 agents, SQLite", timed(decide, 300))
    report("Decision, execution and signed audit event, SQLite", timed(full, 300))

    # The same decision with a large registry around it: cost should follow the agent's own chain.
    with write_tx(db):
        run, template = audit.current_run(db).id, db.get(Agent, "A5")
        fields = {c.name: getattr(template, c.name) for c in Agent.__table__.columns}
        db.execute(insert(Agent), [{**fields, "id": f"B{i}"} for i in range(5_000)])
        db.execute(insert(Delegation), [dict(id=f"D{i}", run_id=run, parent_id=f"B{i // 4}", child_id=f"B{i + 1}", task="t", scopes=["web.search"], credential_id="x",
                                            status="active", created_at=now() - timedelta(hours=1), expires_at=now() + timedelta(hours=9)) for i in range(4_999)])
    report("Decision only, 5,007 agents and 5,005 live delegations, SQLite", timed(decide, 300))

random.seed(7)
T = now()
for agents, links in ((1_000, 4_000), (10_000, 40_000)):
    edges = []
    for i in range(links):
        child = random.randrange(1, agents)
        edges.append(graph.Edge(str(i), str(random.randrange(child)), str(child), frozenset(random.sample("abcdefgh", 2)),
                                T - timedelta(hours=random.randint(1, 50)), T + timedelta(hours=random.randint(-20, 50))))
    reached = len(graph.exposure(edges, "0", T - timedelta(minutes=10), T).exposed_at)
    report(f"Blast radius, {agents:,} agents, {links:,} delegations, {reached:,} reached", timed(lambda: graph.exposure(edges, "0", T - timedelta(minutes=10), T), 30))

out = Path(__file__).resolve().parents[2] / "docs" / "evidence" / "latency.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({"experiment": "latency", "measured_at": now().isoformat(timespec="seconds"), "database": "SQLite", "rows": results}, indent=1) + "\n", encoding="utf-8")
