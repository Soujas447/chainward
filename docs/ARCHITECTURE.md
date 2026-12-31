# Architecture

```mermaid
flowchart LR
  O[Operator] --> C[Console<br/>Next.js]
  C -->|/api, one origin| API[API routes<br/>sessions and roles]
  R[Simulated agents<br/>scripted or model-driven] -->|signed requests| G[Gateway]
  X[External agents<br/>own keys, SDK or MCP] -->|signed requests| G
  API --> CA[CASCADE]
  CA -->|adversarial tests| G
  G --> AZ[Authorization engine]
  G -->|only if allowed| S[Sandboxed resources]
  G --> D[Detection rules]
  D -->|opens incident| CA
  G --> AU[Hash-chained audit log]
  CA --> AU
  AU --> E[Signed reports and checkpoints]
```

Everything right of the console lives in one **workspace**: a PostgreSQL schema or a SQLite file of its own.

| Module (`backend/chainward`) | Responsibility |
|---|---|
| `authorization.py` | The only place a decision is made. Evaluates every control and records every outcome. |
| `gateway.py` | Enforcement: authorizes, executes, delegates, issues grants. |
| `detection.py` | Rules R-101 to R-104 and correlation rule R-200. |
| `graph.py` | Who could have been reached, through delegations and data, and which scopes they hold. Pure functions. |
| `cascade.py`, `verification.py` | Analysis, plan, execution, and the seven categories of test. |
| `recovery.py`, `identity.py` | Reinstatement with proof, key rotation, enrolment, credential renewal. |
| `audit.py`, `evidence.py` | Hash chain, signed head, checkpoints, reports, validation. |
| `db.py`, `workspaces.py`, `migrate.py` | Isolation, cross-instance locking, migrations. |
| `accounts.py`, `routes/deps.py` | Workspaces, members, sessions, roles. |
| `sandbox.py` | Synthetic data behind the resources, and who wrote each row. Only the gateway calls it. |
| `missions.py` | Lets a language model drive agents. |
| `crew.py` | The AI investigator and red team, and the fixed rules that check their work. |
| `autopilot.py` | Runs the whole response after one approval. The order is fixed code. |
| `llm.py` | The one model client: retries and daily limits. |
| `runtime.py`, `simulation.py`, `seed.py` | The simulated agents and the scripted attack. |

## Identity and authorization

Each agent has an Ed25519 key pair and a credential signed by the control plane. Every request carries a signature, a nonce, a timestamp and the workspace it is meant for, so it cannot be replayed later or elsewhere. Write payloads are inside the signature.

The engine never stops at the first failure. It checks signature, freshness, credential, identity, suspension, grant, trust state, policy, scope, resource, volume, temporary holds and incident freezes, and keeps all the results. Verification depends on this: it needs to know *which* control blocked an attempt.

Queued work holds a signed grant stamped with the agent's **authorization epoch**. Suspension and revocation advance the epoch, so a grant issued earlier stops working even though its signature is still valid.

A delegated scope counts only while every link behind it is live and every delegator is active and still holds it. Two agents delegating to each other cannot keep a scope alive. A decision loads only the chain above the requesting agent, so its cost does not grow with the registry.

Simulated agents' keys are encrypted at rest with AES-256-GCM, under a key kept outside the database. External agents never send theirs.

## Workspaces, accounts and roles

Isolation is structural. A database session can see one schema or file, so no query can forget a tenant filter. Demo workspaces need no account and are deleted after a day without use; team workspaces have members with a role:

| Role | May |
|---|---|
| Viewer | Read everything |
| Responder | Also run simulations, containment, verification and reports |
| Admin | Also change policies, reinstate and enrol agents, manage members, delete the workspace |

Passwords use scrypt. Sessions are random tokens stored as hashes and sent in an HttpOnly, SameSite=Strict cookie. Five failed attempts lock an account for a minute. Audit entries take the actor from the session, and names that could pass for a system component or an agent are refused.

## Blast radius

Influence can cross a delegation only while it is live *and* after it has reached the parent. CHAINWARD runs an earliest-arrival search from the root, so a path whose second hop ended before the first began is not counted. The window opens ten minutes before the first rule match, because influence may precede detection. A person can widen it to 30 days, but never narrow it, since that could drop an agent already found.

**Data carries influence too.** The gateway stamps every row with the agent that wrote it and the time. When another agent reads it, the audit event names the writers. The search treats that read as a one-time link: it counts only if the row was written after the writer could have been influenced, and the reader is reached at the moment of reading. Such a link passes on no authority, and there is nothing to revoke, so containment does two things instead: it suspends the reader and withholds the rows.

Withholding is the first containment step, so that nobody new reads the rows while the rest runs. It covers whatever the affected agents wrote up to that moment, and verification checks that nothing written since is readable. The rows stay withheld after the agents return, until an administrator releases them with a reason.

**Whoever reads the data while containment runs is caught as well.** When the last action finishes, the search runs again. Agents reached since the approval are added to the plan, and the incident stays incomplete until a person confirms the additions. Autopilot's approval already covers them.

**Where it began.** The analysis also names the agents that passed work or data to the flagged one inside the window. They are listed for a person to judge, not contained. A person can open an incident for any agent, without a rule.

**An attacker cannot outrun the plan.** A plan is refused if the network changed after it was made. Agents under an open incident therefore cannot delegate or renew a credential, or they could keep every plan out of date.

Listed paths are capped at 200 for readability. Exposure and inherited scopes are calculated separately and are never capped.

## Recovery

Containment that can only be undone by a reset is not usable. Once containment is verified, an admin returns agents with a written reason. In one transaction, CHAINWARD issues a new key and credential, then sends four requests through the gateway: one signed with the old key, one with the revoked credential, one redeeming the grant captured before containment, and one doing normal work. The first three must fail at the matching control and the last must succeed. Otherwise everything rolls back and the refusal is logged.

Delegators then sign their ended delegations again. The gateway decides each one, because policy may have changed. An external agent stays revoked until it proves possession of a key never used before.

## AI investigator and red team

Both run the same loop: ask the model for one action, carry it out, show it the result, repeat up to a fixed number of steps. No lock is held while the model thinks, and every step first checks that the incident has not moved on.

The investigator has three read-only tools. Text in the evidence may have been written by a compromised agent, so an instruction hidden there finds nothing it could use. Its findings are compared with the record: cited events must exist, have been read and involve the agent, and the stated standing must match the assessment. That proves a finding is grounded, not that its wording is right.

The red team signs as the contained agents, so its requests differ from an attacker's only in being logged as verification. Left alone, a model repeats its favourite idea, so fixed code makes it cover every kind of approach (direct request, another agent's credential, old grant, delegation) before it may stop, and lists any it never tried. It complements the fixed tests and cannot replace them: a model that finds nothing proves little, and the number of different attempts is always shown. If a request gets through, the incident returns to "verification failed" and the gap is listed in the signed report.

## Orchestration, memory and latency

```mermaid
sequenceDiagram
  participant P as Person
  participant A as Autopilot (fixed code)
  participant I as AI investigator
  participant G as Gateway
  participant R as AI red team
  P->>A: approves once
  par in parallel
    A->>I: investigate
    I-->>I: read evidence, conclude, correct rejected findings
  and
    A->>G: contain, then the fixed tests
  end
  I->>R: handover of findings
  A->>R: attack the containment
  R->>G: signed requests, adapting to each refusal
  G-->>R: denied, and by which control
  A->>P: signed report, or stops and explains
```

- **State** lives in the database, never in a process: each run stores its steps, result and a lease, so a restart is reported and not lost.
- **Memory** is the red team's earlier attempts in this workspace plus the investigator's findings. An attempt already made on an incident is refused before it reaches the gateway, so a second run must explore.
- **Latency:** containment never waits for a model. The investigator reads several agents in one call.
- **Structured output:** replies must be one JSON object naming a known action. Anything else is returned with the reason, and three in a row end the run.
- **Rate limits and outages:** busy or broken replies are retried up to three times, waiting as long as the service asks, within daily limits.

## Checkpoints

A hash chain exposes edits by anyone without the signing key, but someone with the key could rewrite and re-sign everything. A checkpoint is a signed copy of the chain head that you keep elsewhere. A rewritten event can no longer have the hash in that copy, so comparing them exposes the change. A test performs exactly this attack with the real key.

## Several instances

Writers of one workspace take a database lock, not only a thread lock, so any number of instances can serve it. Long operations hold a lease that they renew. If an instance dies, the lease lapses and another marks the work incomplete and can finish it. A revision number in the database tells every open page to refresh, whichever instance made the change.

## Failure handling

| Situation | Behaviour |
|---|---|
| A containment action fails | The rest still run. The incident is marked incomplete and only unfinished actions are retried. |
| A containment action reports success but did nothing | Verification reads every change back. The action is marked failed and can be retried. |
| An attacker keeps delegating or renewing to make plans stale | Both are refused for agents under an open incident. |
| A healthy agent reads suspect data after planning | The plan is refused until recalculated, which adds that agent. |
| An agent reads it while containment runs | The search runs again at the end and adds that agent to the plan. If it is still not contained, the signed report names it. |
| The graph changes after planning | Execution is refused until the plan is recalculated. |
| Several processes start at once on an empty disk | They wait for each other to create the database and the keys. |
| An instance stops during containment | After its lease lapses, the incident is marked incomplete, never done. Any instance can resume it. |
| A test is denied for the wrong reason | The test fails. |
| A healthy agent is blocked | The test fails. |
| Forged requests name a healthy agent | They are denied and ignored by detection, so an agent cannot be framed. |
| Someone edits, removes or truncates audit events | Chain validation reports it. |
| Someone rewrites the log using the signing key | A checkpoint kept elsewhere reports it. |
| A returning agent's old identity still works | The reinstatement is rolled back. |
| The AI red team gets a request through | The incident reopens and the report lists the gap. |
| An AI finding is not backed by the record | It is sent back, then marked unsupported. |
| A model is down, slow or returns nonsense | That run is recorded as failed. Nothing else depends on it. |
| The model service refuses (bad key, or over its limit) | The console stops offering AI and says why, autopilot marks the AI steps as skipped, and the server asks again every ten minutes. |
| A model obeys instructions planted in data | The gateway denies what policy forbids, and the denials open an incident. |

## Measured latency and load

From `tools/benchmark.py` and `tools/evidence.py load`, on the development laptop with SQLite.

| Operation | Median | p95 | Samples |
|---|---|---|---|
| Authorization decision, 7 agents | 7 ms | 9 ms | 300 |
| Authorization decision, 5,007 agents and 5,005 live delegations | 7 ms | 10 ms | 300 |
| Decision, execution and signed audit event | 14 ms | 17 ms | 300 |
| Blast radius: 1,000 agents, 4,000 delegations | 29 ms | 72 ms | 30 |
| Blast radius: 10,000 agents, 40,000 delegations | 468 ms | 547 ms | 30 |

The graph figures use synthetic random graphs without data reads, and cover the calculation only, not database loading.

| Load over HTTP, about 6 seconds each | 1 server process | 4 server processes |
|---|---|---|
| 1 sender | 59 a second, median 17 ms | 61 a second, median 16 ms |
| 8 senders, one workspace | 53 a second, median 148 ms | 57 a second, median 34 ms, **slowest 6.2 s** |
| 8 senders, 8 workspaces | 50 a second, median 146 ms | **197 a second**, median 35 ms |
| 32 senders, 8 workspaces | 47 a second, median 647 ms | 174 a second, median 99 ms, slowest 4.7 s |

**Processes add throughput across workspaces, not within one.** Each workspace has a single audit chain, so its writes queue, and with SQLite an unlucky request can wait for seconds. `CHAINWARD_WORKERS` sets the number of processes; Docker uses 2. PostgreSQL gave up some speed but had no such waits: 175 a second across 8 workspaces, slowest request 1.3 s ([figures](NUMBERS.md#how-fast-is-it)).

## Measured model behaviour

Trials with Gemini 3.5 Flash-Lite on three versions of the code, including what the attacker achieved before being stopped, are in [NUMBERS.md](NUMBERS.md#how-does-a-real-ai-model-behave).

## Prior work

This field moved fast in 2026, and most of the parts of CHAINWARD exist elsewhere. We read these papers in part, not in full, so "not found" means not found in what we read.

| Work | What it already does | What we did not find in it |
|---|---|---|
| [Airlock](https://arxiv.org/abs/2611.06727) | Traces taint through a record of agents' data and actions, and cuts off as little as possible | Attacking its own containment; bringing agents back |
| [Agent-ZTA](https://arxiv.org/abs/2611.18999) | Spreads security state along delegations and contains branches | Data as a route; testing containment |
| [VERA](https://arxiv.org/abs/2608.30091) | Revokes a delegation with signed evidence that can be checked offline | Data as a route; bringing agents back |
| [Root-scoped quiescence](https://arxiv.org/abs/2609.21284) | Certifies that no later effect depends on a revoked root, and tests that the fence caused the rejection, in a test harness | Doing so against live containment; bringing agents back |
| [SentinelAgent](https://arxiv.org/abs/2604.02767), [Bounded Agents](https://arxiv.org/abs/2608.15888) | Verified delegation chains and shrinking limits at each hop | Testing containment after an incident; bringing agents back |
| [Prompt Infection](https://arxiv.org/abs/2410.07283) | Shows that injected prompts spread from agent to agent | It is about the attack, not the response |

**What we think is new is the combination, and one rule in it:** after containing a live incident, the system attacks itself through the production gateway, and a denial counts only if the control being tested caused it. The same idea covers recovery: an agent returns only after its old identity has been tried and refused. Airlock cuts off fewer agents than we do. We chose the wider cut because it is simpler to check.

## Limits that code cannot remove

- **The control plane is trusted to decide.** Checkpoints expose a rewritten past, but not a dishonest decision made at the time. Production should keep the signing key in an HSM or KMS.
- **Evidence proves integrity, not truth.** It shows records were not altered, not that they were complete or correct.
- **Agents must go through the gateway.** Access that bypasses it is not controlled, and influence that bypasses it (a shared prompt, a chat channel, a file elsewhere) is not traced.
- **Containment cannot recall data already read.** The report states how much was.
- **Reinstatement is a human judgement.** CHAINWARD proves the old identity is dead, not that the agent's software is clean.

## Limits of this version

- Detection uses fixed rules about denied requests. Bulk reading is limited and detected, but an attacker who behaves exactly like the agent cannot be told apart from it, and agents that make many mistakes can still cause false incidents. Both are [measured](NUMBERS.md#does-detection-work).
- Containment suspends every exposed agent as a precaution, including ones that were never influenced. Following data makes this set larger. An attacker who can write where many agents read can get many of them suspended.
- Tracing backward goes one step only, and nobody is contained because of it. A person has to report the earlier agent.
- The first window is ten minutes. Influence older than that is missed until a person looks back further.
- The screen shows the first 200 withheld rows for review.
- Servers sharing one database must agree on the time. The health check turns *degraded* when a server is more than 2 seconds away from the database, but the server keeps working.
- The MCP adapter puts this gateway's resources behind MCP. It does not govern other MCP servers a client uses, and has not been tried with a commercial client.
- The AI roles have been run against two real models: Gemini 3.5 Flash-Lite, measured in [NUMBERS.md](NUMBERS.md), and Qwen2.5-0.5B-Instruct, which is too small to use them well. Automated tests use a stand-in model.
- The free Gemini key we used ran out after 37 full trials in one day. When it runs out, the AI roles stop and say so; containment, the fixed tests and the report do not need them.
- Neither model obeyed the planted instruction. Incidents with a real model came from the scenario where it is told to play the attacker.
- A gap found by the red team stays in the report until the red team runs again, but passing the fixed tests afterwards still marks the incident verified.
- Audit writes within one workspace are serialised, because the chain has one head. Workspaces do not share this lock, but they do share the processor time of one server process.
- The resources are a sandbox. Protecting a real system means calling the gateway in front of it, or replacing `sandbox.perform` with an adapter.
- Sign-in uses passwords. There is no single sign-on or second factor.
- An operator can start a mission only with agent A3 in the lead, and it can involve at most three agents.
- An external agent holds its own key, so CHAINWARD cannot sign as it. Its containment tests are sent unsigned and pass only if the control under test also failed.
