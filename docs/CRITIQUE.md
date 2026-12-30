# 100 attacks on CHAINWARD

Written to break the project: its concept, its engineering and its story. The attackers are imagined by the AI assistant that built it. No real person is quoted. An earlier round was mostly a checklist; this one goes after the idea.

| Outcome | Meaning | Count |
|---|---|---|
| **Fixed** | The attack was right. The code, the measurements or the wording changed because of it | 23 |
| **Answered** | We think the attack is wrong, and say where to check | 47 |
| **Conceded** | The attack is right and still stands | 30 |

## The five that hurt most

**1. "You follow delegations. Poison travels through data."** (1) It was right, and it broke our main claim. A hijacked agent can write a report with a hidden instruction, and whoever reads it may obey, with no delegation between them. We let a marker spread through live requests in 40 networks. Following delegations found 36 of the 76 agents it reached, **and our own verification still passed all 40 networks while the marker was still at large in 18 of them.** CHAINWARD now records who wrote what each agent reads, and traces that too: 76 of 76, and no spread afterwards.

**2. "You bring an agent back and it reads the same poison again."** (2) Also right. Containment now withholds what affected agents wrote. A healthy agent then tries to read it as part of verification, and only a person can release it.

**3. "I can stall your containment forever."** (41) A plan is refused if the network changed after it was made. So an attacker who kept delegating, or kept renewing a credential, could keep every plan out of date. We reproduced the delegation version in a test before closing both.

**4. "This has been published."** (21) Much of it has. Research from 2026 covers delegation-chain containment, tracing through data and signed revocation evidence. We no longer claim any of those. What we claim is in [Prior work](ARCHITECTURE.md#prior-work).

**5. "You suspend innocent agents."** (6) Yes, and tracing data made it worse: in the marker test, 207 agents were traced that the marker had not reached, against 101 when following delegations only. We chose missing nobody over blaming nobody. It is a real cost, and the answer is fast reinstatement, not a better guess.

## The second round

After publishing, the same 100 imagined critics went through the public version again. Seven points we had conceded are now fixed (10, 12, 13, 40, 50, 63, 67). They also found faults that nobody had listed:

| Fault | What it did | Now |
|---|---|---|
| Recalculating vouched for an old plan | A newly exposed agent could be left out, and the staleness check still passed | The old plan is discarded. Reproduced first |
| Our tests used up a healthy agent's allowance | Repeating verification could fail a sound containment and block that agent's real work | Test reads are not counted, and ask only for what is left |
| On PostgreSQL, one answer could mix two moments | A screen could show a state that never existed | Every read sees one snapshot |
| A one-time enrolment token could vanish | If the incident closed before the reply arrived, the token was never shown | It is kept until the person closes it. The test now forces this order |
| Withheld data was released unread | One button released everything, without showing any of it | Each record is shown, and must be ticked |
| The parallel browser runner could skip a test | A test whose name matched no group did not run, and nothing said so | The run fails if any test is left out |

## The concept

| # | Attack | Outcome | Our answer |
|---|---|---|---|
| 1 | Influence spreads through data, not only through delegations. | **Fixed** | Reads are traced to their writers, transitively and in time order; `graph.py`, `tests/test_data.py` |
| 2 | A returning agent reads the same poisoned data and is infected again. | **Fixed** | Suspect rows are withheld, tested by category G, and released only by a person |
| 3 | If one attacker can fool an agent, they can fool your AI investigator. | Answered | It has read-only tools, and no AI output reaches a decision |
| 4 | Just switch the hacked agent off. | Answered | Measured: 393 of 526 actions stayed open to the agents it could have influenced |
| 5 | Just switch everything off. | Answered | That stops unaffected work. Unaffected agents kept 1,855 of 1,855 actions |
| 6 | You punish agents that did nothing wrong. | Conceded | 20% in one test and more when agents share data. Deliberate, measured and reversible |
| 7 | Exposed is a guess dressed up as a finding. | Answered | It is a statement about possibility, always worded that way, and never reported as compromise |
| 8 | Short-lived tokens make this unnecessary. | Answered | They limit how long access lasts. They do not undo data already poisoned, or tell you who was reached |
| 9 | Least privilege makes this unnecessary. | Answered | It shrinks the damage. The exposed agents were all within policy, and 393 of their actions were still open |
| 10 | If detection fails, none of this runs. | **Fixed** | A person can now report any agent and open the incident. The rest runs as usual |
| 11 | Your detector misses a careful attacker. | Conceded | One who behaves exactly like the agent: 0 of 40. No rule can separate identical behaviour; the rolling limit caps the loss |
| 12 | The first agent flagged may not be the real origin. | **Fixed** | Agents that passed it work or data are now named, one step back. A person decides; none is contained for this alone |
| 13 | Ten minutes before detection is an arbitrary window. | **Fixed** | Ten minutes is only the start. A person can look back up to 30 days, and never less than before |
| 14 | Some influence never touches your gateway. | Conceded | Shared prompts, chat channels and files outside it are invisible to us |
| 15 | Agents that only read are harmless. | Answered | They can still pass on what they read. Reader to writer to reader is followed |
| 16 | Tainted data that was summarised and rewritten loses its trail. | Answered | The rewriter is itself traced as a reader, so what it writes afterwards is suspect |
| 17 | Everything becomes tainted in the end. | Answered | Only what was written after the writer could be influenced counts. Older work stays readable, and is tested |
| 18 | You cannot recall data already stolen. | Conceded | The report says how much was read |
| 19 | Proof is a strong word. | Answered | The report proves the record was not altered and which tests passed. It says so, and lists the remaining risks |
| 20 | Who guards the guard? | Conceded | The control plane is trusted. Outside checkpoints expose a rewritten past, not a dishonest decision |
| 21 | This has been published. | **Fixed** | Prior work is now named and compared, and wider novelty claims were removed |
| 22 | Attacking your own defence is an old idea. | Answered | Breach simulation is. We found no paper that does it to a live containment and counts a denial only if the right control caused it |
| 23 | A denial is a denial. Why care which control caused it? | Answered | Of 101 steps that silently did nothing, checking only for denials noticed 0 |
| 24 | Real companies do not run chains of agents yet. | Conceded | We have no customer evidence. The project is built ahead of that need |
| 25 | A product for one rare bad day. | Answered | The same gateway enforces limits on every request, every day |
| 26 | Vendors will build this in. | Conceded | Possible. An independent check of a vendor's own containment would still have value |
| 27 | Humans will just click approve. | Conceded | The plan is listed before approval, but we have not studied how people use it |
| 28 | Why must a person approve at all? Attacks are fast. | Answered | A clearly forbidden request closes restricted data at once, without waiting for a person |
| 29 | Then your automatic hold is the denial of service. | Answered | It touches restricted data only, for 10 minutes: 11 of 6,359 honest requests were refused only because of it |
| 30 | An attacker could frame a healthy agent to get it suspended. | Answered | Unsigned requests never count. But an agent it can influence can be exposed through data it chooses to read |
| 31 | Poisoning a popular resource could take down the whole fleet. | Conceded | If many agents read it, many are suspended. Withholding the data first limits how many more |
| 32 | Agents could be asked whether they were influenced. | Answered | A hijacked agent's answer is worth nothing |
| 33 | Withholding data destroys good work. | Answered | Nothing is deleted. It can be released with a reason, which is logged |
| 34 | You never check what the poisoned text says. | Answered | Deliberate. Judging text is what attackers are good at fooling. We go by who wrote it and when |
| 35 | What if the person releases poison by mistake? | Conceded | Then it spreads again. The text is now shown, nothing is ticked in advance, and rows are released one by one, but a person can still be wrong |

## The engineering

| # | Attack | Outcome | Our answer |
|---|---|---|---|
| 36 | Your exposure algorithm is checked only by you. | Answered | Against a separate method that tries every path, on 2,000 graphs: 0 differences |
| 37 | Two of your own algorithms agreeing proves little. | **Fixed** | A marker now spreads through real signed requests, and the trace is compared with where it went |
| 38 | Provenance is just a field the agent fills in. | Answered | The gateway stamps the writer. A test tries to forge it |
| 39 | Someone reads the poison between your plan and your containment. | **Fixed** | The plan is refused if a new agent was reached. The data is withheld as the first step |
| 40 | And someone who reads it during containment? | **Fixed** | The search runs again when containment ends, and late readers are contained too. In 40 busy networks the old version certified 5 with poisoned agents still working; now 0 |
| 41 | I can stall containment by changing the network faster than you plan. | **Fixed** | An agent under an open incident can no longer delegate or renew. Reproduced first |
| 42 | I can stall it by writing more poison. | **Fixed** | More rows in the same place do not make the plan stale, and they are withheld too |
| 43 | A small slip could lift that freeze. | **Fixed** | A second violation used to relabel an exposed agent as merely suspicious |
| 44 | Your report counted writes as reads. | **Fixed** | It did, and overstated what was read. Found while adding the data trail |
| 45 | Everything is a sandbox. | Conceded | The decisions, keys and records are real; the systems behind the gateway are not |
| 46 | Nobody will rewrite an agent for your SDK. | **Fixed** | Anything that speaks MCP can connect with one file, `sdk/chainward_mcp.py` |
| 47 | Your MCP adapter covers only your own tools. | Conceded | It does not govern the other MCP servers a client uses |
| 48 | Tested with a real MCP client? | Conceded | The protocol messages and the running program are tested, not a commercial client |
| 49 | One audit chain per workspace is a bottleneck. | Conceded | About 57 requests a second in one workspace, however many processes |
| 50 | Some requests take six seconds. | **Fixed** | With SQLite. PostgreSQL is now load tested: slowest 1.3 s, at slightly lower speed |
| 51 | The gateway adds a delay to every call. | Answered | 14 ms median for decision, work and signed log entry |
| 52 | If the gateway is down, all agents stop. | Conceded | By design it fails closed. Several instances can share the work |
| 53 | SQLite is not a serious choice. | Answered | It is for trying the product. The same tests pass on PostgreSQL |
| 54 | The signing key sits beside the database. | Conceded | Production needs a hardware key. An outside checkpoint limits the harm |
| 55 | An insider can rewrite the log and sign it again. | Answered | Validation alone catches 0 of 100 of these; a checkpoint kept elsewhere catches 100 of 100 |
| 56 | A lying containment step fools you. | Answered | Every change is read back: 101 of 101 noticed |
| 57 | Reading back uses the same database that lied. | Conceded | It catches lost or undone changes, not a database that answers falsely |
| 58 | You planted the faults you knew how to catch. | Conceded | Partly true, and stated beside the figure |
| 59 | Your red team is a small, cheap model. | Conceded | Its failure shows little about a skilled attacker. The fixed tests carry the weight |
| 60 | The red team could do nothing and pass. | Answered | No attempts means "did not finish", never "held" |
| 61 | AI findings can be invented. | Answered | Each must cite events that exist, were read and involve that agent |
| 62 | Then the investigator only repeats what the rules found. | Conceded | Largely. It explains, and it cannot overrule the assessment |
| 63 | Clocks differ between servers, and your trace depends on time. | **Fixed** | Each server compares its clock with the shared database, and its health check says so when they differ by more than 2 seconds |
| 64 | It works on your laptop. Does it start on an empty server? | **Fixed** | Not always: two processes could collide creating the database, and the container stopped. Five of five fresh starts work now, and a test starts six at once |
| 65 | Does the trace scale? | Answered | 10,000 agents and 40,000 delegations: 468 ms median, calculation only, no data trails |
| 66 | Schema changes will break old workspaces. | Answered | Each workspace is migrated when opened |
| 67 | Did continuous integration ever run? | **Fixed** | Yes. All four jobs passed on the first public run, and it runs on every push |
| 68 | 4,500 lines in days, written by an AI. Who understands it? | Conceded | Fair. AI help is disclosed, and the team must be able to explain every module |
| 69 | The tests were written by the author of the code. | Conceded | Yes. The experiments use separate methods where possible, and raw data is published |
| 70 | No outside security review. | Conceded | None. Do not use it to protect real systems yet |

## The story

| # | Attack | Outcome | Our answer |
|---|---|---|---|
| 71 | "Control the chain" is not true if poison skips the chain. | **Fixed** | The story now says influence travels two ways, and the demo shows both |
| 72 | You say "every agent it reached". Every? | **Fixed** | Now: every agent it could have reached through the gateway |
| 73 | Your best numbers come from networks you made up. | Answered | Yes, and it says so beside them. The seeds and code are published |
| 74 | 0 of 22 sounds like a guarantee. | Answered | It is reported by version, with ranges as wide as 0% to 35%, and the reason it could be higher |
| 75 | 40 of 40 is a suspicious result. | Answered | Its range starts at 91%. We also publish where we score 0 of 40 |
| 76 | You hide your failures. | Answered | The runs from before each fix are kept in `docs/evidence`, and so is the comparison where our own earlier method passed 18 unsafe networks |
| 77 | The attack in the demo is scripted. | Answered | Labelled as scripted. With a model connected, the model picks its own moves |
| 78 | The model ignored your poison, so where is the threat? | Answered | That run shows one model resisting one text. The next model or text may differ, so we also start with the attacker inside |
| 79 | Telling a model to play the attacker is theatre. | Answered | It tests the controls, not whether models can be hijacked. We never mix the two |
| 80 | The email agent does nothing wrong in the demo, yet is suspended. | Answered | That is the point: possible influence, no evidence of harm, and a person can bring it back in seconds |
| 81 | Too many concepts for three minutes. | **Fixed** | The video script now follows one poisoned report from start to finish |
| 82 | Six stage names is jargon. | Answered | The screens ask plain questions. The names are only labels |
| 83 | What is the one sentence? | **Fixed** | "When an AI agent is hijacked, find everyone it reached, cut them off, and prove it held." |
| 84 | Who buys this? | Conceded | Teams running several agents on shared data. That is a hypothesis; nobody has been interviewed |
| 85 | What does it cost them? | Conceded | No price or running cost is claimed |
| 86 | Name a real incident it would have stopped. | Conceded | We do not claim one |
| 87 | Is it agents, or a dashboard with agents painted on? | Answered | The network under protection is agents. Two more work on the response |
| 88 | "Self-attacking" oversells seven kinds of test. | Answered | The seven are listed. The AI adds attempts of its own, and each is counted |
| 89 | You compare yourself only with doing less. | Conceded | No comparison with a competing product was run |
| 90 | Elite design cannot hide a prototype. | Answered | It is a prototype, and the limits are listed in the architecture notes |
| 91 | Why should anyone trust an AI-built security tool? | Answered | Trust the parts you can check: `verify_report.py` runs without us |
| 92 | If a stranger ran it, would the numbers hold? | Answered | Three commands repeat every experiment. Speeds will differ by machine |
| 93 | Your speeds changed between two runs on one laptop. | **Fixed** | They did, by about a third. `NUMBERS.md` now says so |
| 94 | Is it legal to call it proof in court? | Conceded | No such claim is made |
| 95 | Does it meet a compliance standard? | Conceded | None is claimed |
| 96 | English only. | Conceded | Yes |
| 97 | A judge has four minutes. | Answered | One button starts the attack and one approval runs the response |
| 98 | What if the model is down on the day? | Answered | It happened to us: the free key ran out during our last run. The scripted attack and the whole response work without one |
| 99 | What would make you say it failed? | Answered | One marker reaching a new agent after containment, or one allowed attack. Both are checked by script |
| 100 | What is the honest summary? | Answered | The method is tested on synthetic networks. It has not met a real company, a real attacker or an outside reviewer |
