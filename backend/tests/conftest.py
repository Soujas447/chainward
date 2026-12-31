import os
import tempfile

_dir = tempfile.mkdtemp(prefix="chainward-test-")
os.environ.update(CHAINWARD_VAR_DIR=_dir, CHAINWARD_STEP_DELAY_MS="0", CHAINWARD_SIGNING_KEY="", CHAINWARD_RUNTIME_KEY="",
                  CHAINWARD_LLM_URL="", CHAINWARD_LLM_MODEL="", CHAINWARD_LLM_API_KEY="", CHAINWARD_AUTO_INVESTIGATE="0", CHAINWARD_MAX_DEMO_WORKSPACES="500",
                  # A disposable PostgreSQL database runs the same suite there. Schemas are created in it.
                  CHAINWARD_DATABASE_URL=os.getenv("CHAINWARD_TEST_DATABASE_URL", ""))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from chainward.db import drop_store, open_session  # noqa: E402
from chainward.main import app  # noqa: E402

HEADERS = {"X-Chainward": "1"}


@pytest.fixture(scope="session")
def server():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def model_answers(monkeypatch):
    """What one test learns about a model must not reach the next."""
    from chainward import llm
    monkeypatch.setattr(llm, "_refusal", "")


@pytest.fixture
def visitor(server):
    """A browser with no session."""
    return lambda: TestClient(app, headers=HEADERS)


@pytest.fixture
def client(visitor):
    c = visitor()
    me = c.post("/api/auth/demo")
    assert me.status_code == 200, me.text
    c.workspace = me.json()["workspace"]
    yield c
    drop_store(c.workspace)


@pytest.fixture
def db(client):
    with open_session(client.workspace) as session:
        yield session


@pytest.fixture
def incident(client):
    r = client.post("/api/simulation/attack")
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def contain(client):
    def run(incident_id, **extra):
        return client.post("/api/cascade/execute", json={"incident_id": incident_id, "confirmation": incident_id, **extra})
    return run
