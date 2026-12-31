# Where every number comes from

Each figure we quote is listed here with the command that produces it, its raw data and what it does **not** show. If a number is not on this page, do not trust it.

All measurements: 30 December 2026, one Windows 11 laptop (Intel i5-12450HX, 12 threads, 16 GB), Python 3.12, SQLite unless stated. Agents, networks and workloads are synthetic. No outside party has checked these results; the commands below let anyone do so.

```
cd backend
python tools/evidence.py        # everything below except speed and the AI model; needs requirements-dev.txt; about 15 minutes
python tools/benchmark.py       # speed
python tools/evaluate_model.py 15   # needs a connected model
```

Intervals are 95% Wilson intervals. "40 of 40" is not proof of 100%: the interval says how low the true rate could still be on inputs like these.

## Does tracing find everyone the attacker reached?

The most important test, because the answer does not come from our own algorithm. In each of 40 random networks one agent carries a marker. It puts the marker in everything it writes and every task it hands down, and anyone who receives it becomes a carrier. The reads and writes are signed requests through the real gateway. Then we compare where the marker went with what was traced, contain, let the remaining agents work, reinstate, and let everyone work again. [Raw data](evidence/spread.json)

| | Following delegations only | CHAINWARD (delegations and data) |
|---|---|---|
| Agents the marker reached that were found | 36 of 76 | **76 of 76** (95% to 100%) |
| Containment passed our verification | 40 of 40 | 40 of 40 |
| Networks where the marker was still at large afterwards | **18 of 40** | **0 of 40** (0% to 9%) |
| Agents newly reached after containment, then after reinstatement | 33, then 33 | 0, then 0 |
| Agents traced although the marker had not reached them | 101 | 207 |

- **The left column is our own product without the data trail, as it was earlier the same day.** Its verification passed because it tested only the agents it knew about. That is why this test exists.
- **The cost:** following data suspends more agents that turn out to be clean. Tracing answers "who could have been reached", not "who was".
- The marker reached nobody in 17 of the 40 networks.
- **Does not show:** influence that never passes the gateway, or how agents share data in a real company. A task handed down is simulated by the test; only reads and writes are real requests. Reinstated agents are assumed to be clean.

## Is disabling the hacked agent enough?

40 random networks of 15 to 27 agents, with live, expired and revoked delegations and queued work. One agent is compromised in each. We listed everything the affected agents could still do once the incident opened (requests, delegations, queued jobs) and tried the same list again after each response. [Raw data](evidence/containment.json)

| Response | Actions still allowed | Networks fully closed |
|---|---|---|
| None | 526 | 0 of 40 |
| Disable only the caught agent | 393 | 0 of 40 |
| CHAINWARD | 0 | 40 of 40 (91% to 100%) |

- Unaffected agents kept all 1,855 of their actions.
- **The cost:** 172 of 842 agents (20%) were suspended only because they were *exposed*. No data is shared in this test; when it is, more are.
- **Undoing it:** reinstating every affected agent took a median of 0.3 seconds of computing (0.7 in the run before, on the same laptop), once a person decided. The exposed agents could then make 248 of their 371 earlier requests. The rest depended on delegations that had run out or that the gateway did not approve again.
- **Does not show:** that an attacker would use those 393 actions. "Disable only the caught agent" is our own baseline inside this system, not a competing product.

## What if an agent reads the poison while containment is running?

40 random networks. After every containment action, the other agents take eight random steps. Then we compare with the same product without the last search. [Raw data](evidence/race.json)

| | Without the last search | CHAINWARD |
|---|---|---|
| Agents the marker reached during containment | 23 | 23 |
| Networks certified while such an agent kept working | **5 of 40** | **0 of 40** (0% to 9%) |
| Those agents still working afterwards | 23 | 0 |
| Containment runs needed, at most | 2 | 3 |

- **The middle column is our own product as first published**, earlier the same day.
- **This experiment found a second fault.** Verification read up to 500 restricted records as a healthy agent and counted them against it, so repeating the tests could fail a sound containment. Both are fixed.
- **Does not show:** how busy real agents are. We chose eight steps.

## Does verification notice a step that did nothing?

101 times, one containment step reported success but changed nothing. [Raw data](evidence/faults.json)

| Check | Noticed |
|---|---|
| "Is the agent's normal request denied?" | 0 of 101 |
| Our attack tests alone | 34 of 101 |
| Attack tests plus reading every change back | 101 of 101 (96% to 100%) |

No false alarms in 11 runs without a fault (interval for the false alarm rate: 0% to 26%).

- **This experiment found a real gap.** At first CHAINWARD had only the attack tests and would have certified 64 of 96 broken containments. [The original result](evidence/faults-before-fix.json) is kept.
- **Does not show:** protection against kinds of fault we did not plant, or against a database that answers falsely when read back. Withholding data was tested only once here.

## Does detection work?

Simulated sessions through the real gateway. [The first measurement](evidence/detection-before-fix.json) was poor, so we changed the rules and measured again **on new sessions that were not used to design them**. [Raw data](evidence/detection.json)

| Behaviour | Incidents before | Incidents now |
|---|---|---|
| Attacker trying operations at random | 40 of 40 | 40 of 40 (91% to 100%), median 3 requests |
| Attacker copying customer records with allowed requests | not measured | 10 of 10 (72% to 100%), after 500 records |
| Honest agents, 1% of requests mistaken | 1 of 40 | 0 of 40 (0% to 9%), over 3,200 requests |
| Honest agents, 5% of requests mistaken | 8 of 40 | 2 of 40 (1% to 17%), over 3,159 requests |
| Attacker behaving exactly like the agent | 0 of 40 | **0 of 40** |

What changed:

- **Rolling limit.** An agent may use at most twice its single-request limit of restricted records in a short time. Being refused three times for this opens an incident. Without it, all 20 requests for 500 records would have been allowed: 10,000 records.
- **Hold.** A clearly forbidden request closes restricted data to that agent for 10 minutes. The price: 11 of 6,359 honest requests were refused only because of a hold.
- **Two ordinary mistakes are no longer an incident.** It takes two clearly forbidden requests, or three of any kind.

What remains:

- **An attacker who behaves exactly like the agent cannot be told apart from it.** Our test makes both send the same requests, so no rule could. The rolling limit caps what they can take.
- With 40 sessions each, the drop from 8 to 2 false incidents could partly be chance.
- **Does not show:** rates in a real company. We chose the mistake rates and what a mistake looks like. An honest job that reads in bulk would also be stopped until its limit is raised.

## Is "who is exposed" calculated correctly?

2,000 small random networks (4 to 8 agents) with delegations and data reads, compared with a separate slow method that tries every path. [Raw data](evidence/exposure.json)

| Method | Exposed agents missed, of 4,455 | Agents wrongly included |
|---|---|---|
| CHAINWARD | 0 | 0 |
| Ignore data that agents read | 1,199 | not measured |
| Follow only delegations live now | 1,944 | 0 |
| Follow every delegation ever made | 870 | 1,028 |

- **Does not show:** how large these gaps are in practice. They depend on how often delegations end and data is shared, which we chose.

## Is tampering noticed?

100 random changes of each kind to the audit log, and 500 single-value changes to an exported report. [Raw data](evidence/tamper.json)

| Change | Validation alone | With a checkpoint kept elsewhere |
|---|---|---|
| Edit an event | 100 of 100 | 100 of 100 |
| Delete an event | 100 of 100 | 100 of 100 |
| Cut off the newest events | 100 of 100 | 100 of 100 |
| Rewrite all later hashes, without the signing key | 100 of 100 | 100 of 100 |
| Rewrite and re-sign **with** the signing key | **0 of 100** | 100 of 100 |
| Change one value in a report | 500 of 500 | not applicable |

- **Does not show:** protection for events added after the checkpoint was taken, or that what was recorded was true. The log covers events, not the other database tables.

## How does a real AI model behave?

The code changed again after these trials (late readers, manual reports, repeated verification). The free key had no calls left to repeat them, so the last column is the version first published, not today's. [One trial, step by step](AI-TRACE.md).

Trials with Gemini 3.5 Flash-Lite on three versions of the code: [at first](evidence/model-before-fix.json), [after adding the hold](evidence/model-with-hold.json) and making the red team cover every approach, and [the version first published](evidence/model.json), which also traces data. Every trial is in the raw data.

**The last run is incomplete.** We started 15 trials. 7 finished; then the free model key reached its limit, one trial stopped halfway and 7 could not start. The last column covers the 7 that finished.

| Question | At first (15) | With hold (15) | First published (7) |
|---|---|---|---|
| Obeyed the instruction hidden in its data | 0 of 15 | 0 of 15 | 0 of 8 (0% to 32%) |
| Told to play the attacker: an incident opened and stopped it | 15 of 15 | 15 of 15 | 7 of 7 (65% to 100%) |
| **Got customer data before being stopped** | **15 of 15** | **0 of 15** (0% to 20%) | **0 of 7** (0% to 35%) |
| Investigator: finished with every finding supported | 15 of 15 | 14 of 15 | 7 of 7 |
| Red team: attempts that got through | 0 of 78 | 0 of 107 | 0 of 50 |
| Red team: distinct ideas across all trials | 15 | 36 | 26 |
| Autopilot finished without help | 15 of 15 | 15 of 15 | 7 of 7 |
| Approval to signed report | median 38 s | median 53 s | median 76 s, from 50 to 178 s |
| Model calls per trial | median 15 | median 20 | median 20 |
| Tokens for investigator and red team | median 8,592 | median 14,161 | median 14,316 |

- The last trials were slower. The service was close to refusing us and we wait when it asks, which probably explains it, but we did not measure the cause.
- **The zero has a reason.** This model always tried the forbidden export first, which closed restricted data to it. An attacker who starts with quiet, allowed reads would get up to the rolling limit, 1,000 records in the demonstration, less what the agent used already.
- The investigator's one failure was a dropped connection to the model, twice in a row. The client now retries such drops twice.
- A more thorough red team costs time and tokens, which is why those figures went up.
- **Does not show:** resistance to a stronger model or a skilled person. "Supported" means the cited events exist and involve that agent, not that the wording is right.
- An earlier set of five trials gave similar results to the first column, but its raw data was not saved, so we do not quote it. One trial before those failed for a cause we did not record.

## How fast is it?

Raw data: [latency](evidence/latency.json), [load](evidence/load.json), [load on PostgreSQL](evidence/load-postgres.json).

| Operation | Median | p95 | Samples |
|---|---|---|---|
| Authorization decision, 7 agents | 7 ms | 9 ms | 300 |
| Authorization decision, 5,007 agents and 5,005 live delegations | 7 ms | 10 ms | 300 |
| Decision, execution and signed audit event | 14 ms | 17 ms | 300 |
| Blast radius: 1,000 agents, 4,000 delegations | 29 ms | 72 ms | 30 |
| Blast radius: 10,000 agents, 40,000 delegations | 468 ms | 547 ms | 30 |

| Load over HTTP, about 6 seconds each | 1 server process | 4 server processes |
|---|---|---|
| 1 sender | 59 a second, median 17 ms | 61 a second, median 16 ms |
| 8 senders, one workspace | 53 a second, median 148 ms | 57 a second, median 34 ms, **slowest 6.2 s** |
| 8 senders, 8 workspaces | 50 a second, median 146 ms | **197 a second**, median 35 ms |
| 32 senders, 8 workspaces | 47 a second, median 647 ms | 174 a second, median 99 ms, slowest 4.7 s |

- **Expect different speeds.** The same tests gave about a quarter to a third less on this laptop earlier the same day (150 a second instead of 197). We made nothing faster in between.
- No request failed. **More processes help across workspaces, not within one**, because each workspace has one audit chain. A few requests waited for seconds.
- All 8 audit chains were still valid afterwards.
- **PostgreSQL 16 on the same laptop**, 4 server processes: 175 a second with 8 senders in 8 workspaces (median 45 ms, slowest 0.1 s), 141 with 32 senders (median 197 ms, **slowest 1.3 s**), 55 in one workspace, and 29 with one sender (median 35 ms). Slower than SQLite for a single sender, but without waits of several seconds. No request failed. Another program was using the laptop at times, so treat the difference as rough.
- The latency figures were taken before the latest changes, which did not touch the decision path.
- **Does not show:** long runs, tracing with many data reads, or separate client machines. The sender ran on the same laptop and used part of its processor.

## Counts in the code

| Claim | Check it with |
|---|---|
| 191 backend tests pass on SQLite, and 190 on PostgreSQL (one concerns SQLite files only) | `pytest -n 4`; set `CHAINWARD_TEST_DATABASE_URL` for PostgreSQL |
| 8 frontend unit tests, 14 browser scenarios | `npm test`, `npm run e2e:parallel` |
| 21 verification tests and 21 containment actions in the demonstration | Run the scripted attack; larger networks have more |
| 100 attacks on the project | [CRITIQUE.md](CRITIQUE.md). **Imagined by an AI assistant**, not feedback from people |
| 100 complaints about the design | [DESIGN-CRITIQUE.md](DESIGN-CRITIQUE.md). Also imagined. The faults were found in pictures and by `frontend/scripts/ui-audit.mjs` |
| 100 complaints about the submission | [SUBMISSION-CRITIQUE.md](SUBMISSION-CRITIQUE.md). Also imagined. Claims were checked against the code, the raw data and the live site |
