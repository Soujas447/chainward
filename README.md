# CHAINWARD

**[Try it live](https://chainward-production.up.railway.app)**: enter the demo, start the attack, and approve the response. Every visitor gets their own workspace. **[Watch the video](https://youtu.be/VlQBml1a58c)** (2 min 44 s, captions, no sound).

**When an AI agent is hijacked, find everyone it reached, cut them off, and prove it held.**

Imagine an office where one worker is secretly working for a thief. Firing them is not enough. They gave jobs to others, and they left a forged note that a colleague has already read. AI agents have the same problem: they hand each other work, and they read what the others write.

CHAINWARD does three things:

1. **Finds everyone the hijacked agent reached**, through the work it handed out and through what it wrote.
2. **Cuts them off**, and locks away what they wrote.
3. **Attacks its own work.** It tries the old keys and permits again, for real. Only if every attempt fails for the right reason does it sign a report that says the danger is contained.

![CHAINWARD live map during an incident](docs/command-centre.png)

In the picture, A3 is hijacked. A6 and A7 took work from it. A4 did not: its delegation from A3 ended days ago. But A4 read a report that A3 had poisoned, so it is in danger too.

## What makes it different

Revoking access is not new, and neither is tracing an attack through agents ([prior work](docs/ARCHITECTURE.md#prior-work)). The contribution is **CASCADE**, a response that does not take its own word for it:

| Stage | What happens |
|---|---|
| **Trace** | Follows influence through time: down delegations, and through data one agent wrote and another read. Anything that ended or was written too early is ruled out, with the reason. |
| **Assess** | Finds who could have been reached, through which paths, with which scopes. Exposed is never reported as compromised. |
| **Contain** | Withholds suspect data, then shuts off access, following a plan the operator can inspect. Each action reports its own result, and a plan is refused if the environment changed after it was made. |
| **Challenge** | Sends signed attacks through the same gateway function that serves live traffic. **A denial passes only if the control under test caused it.** Healthy agents must still be allowed and must not receive withheld data, and every change is read back. |
| **Prove** | Signs a report that can be checked offline, without this application. |
| **Recover** | Returns agents with new keys, while the poisoned data stays withheld until a person releases it. The old key, credential and grant are tried again first; if any still works, the reinstatement is rolled back. |

To see why Challenge matters, choose *force a failure* on A6's credential in the containment dialog. A6 is still suspended, so its request is still denied, and a simple check would pass. CHAINWARD fails the test, because revocation was not what stopped it.

## Measured, with the raw data

| Question | Result |
|---|---|
| Does tracing find everyone who was reached? | We let a marker spread through live requests in 40 networks. Following delegations alone found 36 of the 76 agents it reached; CHAINWARD found all 76. Afterwards the marker was still loose in 18 networks with the first method, and in none with CHAINWARD |
| Is disabling the hacked agent enough? | No: in 40 random networks, 393 of 526 actions stayed open to the agents it could have influenced. After CHAINWARD, none stayed open, and unaffected agents lost nothing |
| Does verification notice a step that silently did nothing? | 101 of 101. Checking only that requests are denied noticed 0 |
| Does it stop a real AI attacker? | Before we added a temporary hold, Gemini playing the attacker got customer data in 15 of 15 trials. Since then, in 0 of 22: 15 on that version and 7 on the version first published. The code has changed since, and our free quota ran out before we could repeat them. [One trial, step by step](docs/AI-TRACE.md) |
| What does it cost? | Agents that did nothing wrong are suspended: 20% in one test. In the marker test, 207 were traced that the marker had not reached |
| What does it miss? | An attacker who behaves exactly like the agent (0 of 40 detected). One who copies records in bulk was stopped after 500 |

Synthetic networks, our own measurements. [Every number, how to reproduce it and what it does not show](docs/NUMBERS.md).

## How it fits together

```mermaid
flowchart TB
  A[AI agents] -->|signed requests| G[Gateway<br/>fixed rules]
  G -->|only if allowed| R[Tools and data]
  G --> L[Signed log]
  G -->|suspicious refusals| I[Incident]
  I --> C[CASCADE<br/>trace, contain, test, report]
  C -->|attacks its own work| G
  M[AI investigator<br/>and red team] -.->|read, and try to escape| G
  P[Person] -->|approves once, reinstates| C
```

State, isolation, several servers and what happens when each part fails are in [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Three AI roles, none with the power to decide

Connect a language model and three model-driven roles join the workflow. Each chooses its own actions, sees the result and adapts. Fixed rules make every security decision.

| Role | What it does | What keeps it honest |
|---|---|---|
| **The agent under attack** | Works towards a goal while its data contains a planted instruction. A good model may ignore that, so a second scenario assumes the attacker got in: the model plays an attacker who controls A3 and picks its own route | Every action is a signed request that the gateway allows or denies |
| **AI investigator** | Starts by itself when an incident opens, reads the evidence, explains what happened and suggests next steps | Its tools can only read, and the simulator's own notes are hidden from it. A finding that cites missing, unread or unrelated events, or contradicts the recorded assessment, is sent back and marked unsupported if not corrected |
| **AI red team** | After containment passes the fixed tests, controls the contained agents and looks for a way out: another credential, an old grant, a free agent | Attempts go through the live gateway. Repeats are not counted. One success reopens the incident |

To connect one, put `CHAINWARD_LLM_URL`, `CHAINWARD_LLM_MODEL` and `CHAINWARD_LLM_API_KEY` in `backend/.env` or the host's settings, then run `python tools/check_model.py` in `backend`. **They work as a team.** With **autopilot**, one human approval runs the whole response: contain, test, investigate, red-team, sign. The investigator works in parallel, so containment never waits for a model. It hands its findings to the red team, which also remembers what earlier runs tried and must find something new. Autopilot stops and calls a person if anything is not as expected, and never brings an agent back by itself.

Every run keeps a trace of each choice, the gateway's answer, time and tokens, which can be downloaded.

Without a model, the scripted attack and everything else still work. If the model service refuses, for example because its quota is used up, the console stops offering AI, says why, and asks again every ten minutes.

## Bring your own agent or model

- **Your agent.** Under More, then Agents, choose *Connect an agent*. It enrols with [one Python file](backend/sdk/chainward_agent.py), generates its own key and never sends it. The control plane cannot sign as it. If it misbehaves, it is contained like any other agent and returns only with a new key.
- **Your assistant.** Anything that speaks the Model Context Protocol can connect through [the MCP adapter](backend/sdk/chainward_mcp.py), one more file. Its tools then go through the gateway, and stop working when it is contained.
- **Your model.** Point `CHAINWARD_LLM_URL` and `CHAINWARD_LLM_MODEL` at any OpenAI-compatible endpoint, such as Ollama or llama.cpp. On the live map or in Missions, the model decides what an agent does, optionally with a malicious instruction planted in the data it reads. The model proposes; the gateway decides.

## Run it

**Docker** (PostgreSQL, one public port):

```
docker compose up --build
```

**Without Docker** (SQLite; needs Python 3.12 and Node 22):

```
cd backend
python -m venv .venv
.venv/Scripts/activate          # macOS or Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m chainward

# in a second terminal
cd frontend
npm ci
npm run build
npm start
```

Open http://localhost:3000 and choose **Open a demo workspace**. Every visitor gets a separate one. API documentation is at http://localhost:8000/docs in the second setup.

## Four-minute demonstration

Choose **Guided demonstration** on the live map, or:

1. **Live map:** seven healthy agents and six live delegations.
2. **Run attack simulation:** A3 is compromised. A6 and A7 took work from it and A4 read its poisoned report, so all three become potentially exposed.
3. **More, then Incidents:** see which rules matched and which gateway decisions triggered them.
4. **Respond, then Confirm containment:** 21 actions run, the first of which withholds the poisoned report, and the breakers open on the graph.
   Or choose **Handle it for me** to let autopilot do steps 4 to 6.
5. **Run verification:** 21 tests. Seventeen attacks must be denied, three healthy agents must be able to work, and one must not receive the poisoned report.
6. **Generate report**, then **Reinstate agents:** each old identity is tried again and refused. The report stays withheld until you release it.
7. **Evidence:** validate a signature, run the tamper drill, save a checkpoint.

## Tests

```
cd backend  && pip install -r requirements-dev.txt && pytest -n 4     # 192 tests; the suite also passes on PostgreSQL
cd frontend && npm test                                               # 8 unit tests
cd frontend && npm run build && npm run e2e:parallel                  # 14 browser scenarios, on separate databases
```

One backend test starts two server processes on a shared database, kills one during containment and has the other finish the job. `backend/tools/benchmark.py` measures latency on your machine. `backend/tools/evaluate_model.py` measures how your model behaves in the AI roles. `backend/tools/verify_report.py` checks an exported report offline.

## Real and simulated

**Real:** Ed25519 identities and signed requests, live revocation, policy evaluation, detection rules, containment, adversarial tests, recovery, sandbox reads and writes and who wrote each row, tracing through data, AI investigator and red team (when a model is connected), accounts and roles, the audit hash chain, signed reports and checkpoints, and any agent or model you connect.

**Simulated:** agents A1 to A7 are run by this system, and their attack is scripted unless a mission lets a model decide. The data is synthetic. Some delegations are dated before the run began.

See [where every number comes from](docs/NUMBERS.md), [architecture and limits](docs/ARCHITECTURE.md), [100 attacks on this project](docs/CRITIQUE.md), [100 complaints about its design](docs/DESIGN-CRITIQUE.md) (both imagined by an AI assistant, not by real people), [the submission](docs/SUBMISSION.md) and [third-party components](THIRD_PARTY.md).
