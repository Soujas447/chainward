"""Two real server processes sharing one database, as behind a load balancer."""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def pair():
    var, servers = tempfile.mkdtemp(prefix="chainward-pair-"), []
    for _ in range(2):
        port = free_port()
        env = {**os.environ, "CHAINWARD_VAR_DIR": var, "CHAINWARD_PORT": str(port), "CHAINWARD_STEP_DELAY_MS": "150", "CHAINWARD_LEASE_SECONDS": "3"}
        servers.append((subprocess.Popen([sys.executable, "-m", "chainward"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
                        f"http://127.0.0.1:{port}"))
        for _ in range(150):
            try:
                if httpx.get(f"{servers[-1][1]}/api/health", timeout=2).status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.1)
        else:
            raise AssertionError("server did not start")
    yield servers
    for process, _ in servers:
        process.kill()
        process.wait()


def test_two_instances_share_sessions_writes_events_and_failure_recovery(pair):
    (first, a_url), (_, b_url) = pair
    a = httpx.Client(base_url=a_url, headers={"X-Chainward": "1"}, timeout=60)
    assert a.post("/api/auth/demo").status_code == 200
    b = httpx.Client(base_url=b_url, headers={"X-Chainward": "1"}, cookies={"chainward_session": a.cookies["chainward_session"]}, timeout=60)
    assert b.get("/api/overview").json()["registered_agents"] == 7

    # Writes through both at once must still form one chain.
    def write(client):
        for i in range(10):
            p = next(x for x in client.get("/api/policies").json() if x["id"] == "POL-RES")
            body = {k: v for k, v in p.items() if k not in ("id", "updated_at", "agents")}
            client.put("/api/policies/POL-RES", json={**body, "max_records": 100 + p["version"] + i})  # a version conflict is a valid outcome
    jobs = [threading.Thread(target=write, args=(c,)) for c in (a, b)]
    [j.start() for j in jobs], [j.join() for j in jobs]
    assert a.get("/api/audit/integrity").json()["valid"]

    # A page connected to the second instance hears about a change made through the first.
    with b.stream("GET", "/api/stream") as stream:
        lines = stream.iter_lines()
        before = next(x for x in lines if x.startswith("data:"))
        incident = a.post("/api/simulation/attack").json()
        assert next(x for x in lines if x.startswith("data:")) != before

    # Kill the first instance in the middle of containment.
    def contain():
        try:
            a.post("/api/cascade/execute", json={"incident_id": incident["id"], "confirmation": incident["id"]})
        except httpx.TransportError:
            pass
    job = threading.Thread(target=contain)
    job.start()
    while (now := b.get(f"/api/incidents/{incident['id']}").json())["actions_succeeded"] < 3:
        assert now["state"] in ("planned", "executing")
        time.sleep(0.05)
    first.kill()
    job.join()
    assert b.get(f"/api/incidents/{incident['id']}").json()["state"] == "executing"  # the lease still protects it
    time.sleep(3.5)
    left = b.get(f"/api/incidents/{incident['id']}").json()
    assert left["state"] == "partial" and 3 <= left["actions_succeeded"] < left["actions_total"]
    # The survivor finishes the job and proves it.
    assert b.post("/api/cascade/execute", json={"incident_id": incident["id"], "confirmation": incident["id"]}).json()["state"] == "executed"
    assert b.post("/api/cascade/verify", json={"incident_id": incident["id"]}).json()["state"] == "verified"
    assert b.get("/api/audit/integrity").json()["valid"]


@pytest.mark.skipif(bool(os.getenv("CHAINWARD_TEST_DATABASE_URL")), reason="The collision is particular to SQLite files.")
def test_processes_starting_together_on_an_empty_disk_all_come_up(tmp_path):
    """Found in a container: two workers opened the new database at once, one failed, and the whole server stopped."""
    code = ("import sys, time; from chainward import crypto, workspaces; from chainward.db import CONTROL\n"
            "time.sleep(max(0, float(sys.argv[1]) - time.time())); workspaces.prepare(CONTROL); print(crypto.authority()[1])")
    for n in range(3):
        env = {**os.environ, "CHAINWARD_VAR_DIR": str(tmp_path / str(n)), "CHAINWARD_DATABASE_URL": "", "CHAINWARD_SIGNING_KEY": ""}
        (tmp_path / str(n)).mkdir()
        together = str(time.time() + 4)
        started = [subprocess.Popen([sys.executable, "-c", code, together], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(6)]
        out = [(p.communicate(timeout=60), p.returncode) for p in started]
        assert all(code == 0 for _, code in out), out
        assert len({o for (o, _), _ in out}) == 1  # and they agree on one signing key
